import type { ParsedElfFile } from '../../core/elf';
import { safeToNumber, vaddrToOffset } from '../../core/elf';
import type { GoStructField, GoStructType, GoTypesParseResult } from '../types';

const KIND_MASK = 0x1f;
const KIND_STRUCT = 25;
const KIND_PTR = 22;
const KIND_SLICE = 23;
const KIND_ARRAY = 17;
const KIND_MAP = 21;
const KIND_CHAN = 18;
const KIND_FUNC = 19;
const KIND_INTERFACE = 20;

const TFLAG_UNCOMMON = 1 << 0;
const TFLAG_EXTRA_STAR = 1 << 1;

const KIND_NAMES: Record<number, string> = {
  1: 'bool',
  2: 'int',
  3: 'int8',
  4: 'int16',
  5: 'int32',
  6: 'int64',
  7: 'uint',
  8: 'uint8',
  9: 'uint16',
  10: 'uint32',
  11: 'uint64',
  12: 'uintptr',
  13: 'float32',
  14: 'float64',
  15: 'complex64',
  16: 'complex128',
  17: 'array',
  18: 'chan',
  19: 'func',
  20: 'interface',
  21: 'map',
  22: 'ptr',
  23: 'slice',
  24: 'string',
  25: 'struct',
  26: 'unsafe.Pointer',
};

const MAX_STRUCTS = 10_000;
const MAX_FIELDS_PER_STRUCT = 256;
const textDecoder = new TextDecoder('utf-8', { fatal: false });

function readUvarint(
  bytes: Uint8Array,
  offset: number,
  limit: number,
): { value: number; next: number } | null {
  let x = 0;
  let s = 0;
  for (let i = 0; i < 6; i++) {
    const idx = offset + i;
    if (idx >= limit || idx >= bytes.length) return null;
    const b = bytes[idx];
    if (b < 0x80) {
      return { value: (x | (b << s)) >>> 0, next: idx + 1 };
    }
    x |= (b & 0x7f) << s;
    s += 7;
  }
  return null;
}

interface DecodedAbiName {
  name: string;
  tag: string;
  jsonTag: string;
  pkgPath: string;
}

function extractJsonTag(tag: string): string {
  if (!tag) return '';
  const m = /\bjson:"([^"]*)"/.exec(tag);
  if (!m) return '';
  return m[1].split(',')[0] ?? m[1];
}

/**
 * Decode Go internal/abi.Name encoding (Go 1.17–1.26):
 * - +0: nameOff flags (bit 0: exported, bit 1: hasTag, bit 2: hasPkgPath)
 * - +1..: uvarint nameLen + UTF-8 bytes
 * - optional: uvarint tagLen + UTF-8 tag bytes
 * - optional: int32 pkgPath nameOff (skipped here; resolved at struct level)
 */
function readAbiNameAtVaddr(
  elf: ParsedElfFile,
  vaddr: number,
  typesBaseVaddr: number,
): DecodedAbiName | null {
  if (vaddr <= 0) return null;
  const off = vaddrToOffset(vaddr, elf.programHeaders, elf.sections);
  if (off === null || off < 0 || off + 2 >= elf.bytes.length) return null;

  const { bytes } = elf;
  const flags = bytes[off];
  const hasTag = (flags & 0x02) !== 0;
  const hasPkgPath = (flags & 0x04) !== 0;

  const limit = Math.min(bytes.length, off + 4096);
  const nameLenRes = readUvarint(bytes, off + 1, limit);
  if (!nameLenRes || nameLenRes.value > 512) return null;
  const nameStart = nameLenRes.next;
  const nameEnd = nameStart + nameLenRes.value;
  if (nameEnd > bytes.length) return null;

  const name = textDecoder.decode(bytes.subarray(nameStart, nameEnd));
  let cursor = nameEnd;
  let tag = '';
  if (hasTag && cursor < limit) {
    const tagLenRes = readUvarint(bytes, cursor, limit);
    if (tagLenRes && tagLenRes.value <= 1024 && tagLenRes.next + tagLenRes.value <= bytes.length) {
      tag = textDecoder.decode(bytes.subarray(tagLenRes.next, tagLenRes.next + tagLenRes.value));
      cursor = tagLenRes.next + tagLenRes.value;
    }
  }

  let pkgPath = '';
  if (hasPkgPath && cursor + 4 <= bytes.length && typesBaseVaddr > 0) {
    const pkgOff = elf.view.getInt32(cursor, elf.header.littleEndian);
    if (pkgOff > 0) {
      const pkgDecoded = readAbiNameAtVaddr(elf, typesBaseVaddr + pkgOff, 0);
      if (pkgDecoded) pkgPath = pkgDecoded.name;
    }
  }

  return {
    name,
    tag,
    jsonTag: extractJsonTag(tag),
    pkgPath,
  };
}

function readTypeHeader(
  elf: ParsedElfFile,
  typeVaddr: number,
  typesBaseVaddr: number,
): { size: number; kind: number; tflag: number; name: string; pkgPath: string } | null {
  const off = vaddrToOffset(typeVaddr, elf.programHeaders, elf.sections);
  if (off === null || off < 0 || off + 48 > elf.bytes.length) return null;

  const le = elf.header.littleEndian;
  const size = safeToNumber(elf.view.getBigUint64(off, le));
  const tflag = elf.bytes[off + 20];
  const kind = elf.bytes[off + 23] & KIND_MASK;
  const strOff = elf.view.getInt32(off + 40, le);

  if (size < 0 || size > 64 * 1024 * 1024) return null;

  let name = KIND_NAMES[kind] ?? `kind_${kind}`;
  let pkgPath = '';
  if (strOff > 0 && typesBaseVaddr > 0) {
    const decoded = readAbiNameAtVaddr(elf, typesBaseVaddr + strOff, typesBaseVaddr);
    if (decoded && decoded.name) {
      name = (tflag & TFLAG_EXTRA_STAR) !== 0 && decoded.name.startsWith('*')
        ? decoded.name.slice(1)
        : decoded.name;
      pkgPath = decoded.pkgPath;
    }
  }

  return { size, kind, tflag, name, pkgPath };
}

function readFriendlyTypeName(
  elf: ParsedElfFile,
  typeVaddr: number,
  typesBaseVaddr: number,
  depth = 0,
): { name: string; isStruct: boolean; structVaddr: number } {
  if (depth > 4 || typeVaddr <= 0) return { name: 'unknown', isStruct: false, structVaddr: 0 };
  const hdr = readTypeHeader(elf, typeVaddr, typesBaseVaddr);
  if (!hdr) return { name: 'unknown', isStruct: false, structVaddr: 0 };

  const off = vaddrToOffset(typeVaddr, elf.programHeaders, elf.sections);
  if (off === null || off + 56 > elf.bytes.length) {
    return { name: hdr.name, isStruct: hdr.kind === KIND_STRUCT, structVaddr: hdr.kind === KIND_STRUCT ? typeVaddr : 0 };
  }
  const le = elf.header.littleEndian;

  if (hdr.kind === KIND_STRUCT) {
    return { name: hdr.name, isStruct: true, structVaddr: typeVaddr };
  }
  if (hdr.kind === KIND_PTR) {
    const elem = safeToNumber(elf.view.getBigUint64(off + 48, le));
    const inner = readFriendlyTypeName(elf, elem, typesBaseVaddr, depth + 1);
    return { name: `*${inner.name}`, isStruct: inner.isStruct, structVaddr: inner.structVaddr };
  }
  if (hdr.kind === KIND_SLICE) {
    const elem = safeToNumber(elf.view.getBigUint64(off + 48, le));
    const inner = readFriendlyTypeName(elf, elem, typesBaseVaddr, depth + 1);
    return { name: `[]${inner.name}`, isStruct: inner.isStruct, structVaddr: inner.structVaddr };
  }
  if (hdr.kind === KIND_ARRAY) {
    const elem = safeToNumber(elf.view.getBigUint64(off + 48, le));
    const len = off + 64 <= elf.bytes.length ? safeToNumber(elf.view.getBigUint64(off + 56, le)) : 0;
    const inner = readFriendlyTypeName(elf, elem, typesBaseVaddr, depth + 1);
    return { name: `[${len}]${inner.name}`, isStruct: inner.isStruct, structVaddr: inner.structVaddr };
  }
  if (hdr.kind === KIND_MAP) {
    const kPtr = safeToNumber(elf.view.getBigUint64(off + 48, le));
    const vPtr = off + 64 <= elf.bytes.length ? safeToNumber(elf.view.getBigUint64(off + 56, le)) : 0;
    const k = readFriendlyTypeName(elf, kPtr, typesBaseVaddr, depth + 1);
    const v = readFriendlyTypeName(elf, vPtr, typesBaseVaddr, depth + 1);
    return { name: `map[${k.name}]${v.name}`, isStruct: v.isStruct, structVaddr: v.structVaddr };
  }
  if (hdr.kind === KIND_CHAN) {
    return { name: hdr.name || 'chan', isStruct: false, structVaddr: 0 };
  }
  if (hdr.kind === KIND_FUNC) {
    return { name: hdr.name || 'func', isStruct: false, structVaddr: 0 };
  }
  if (hdr.kind === KIND_INTERFACE) {
    return { name: hdr.name || 'interface{}', isStruct: false, structVaddr: 0 };
  }
  return { name: hdr.name, isStruct: false, structVaddr: 0 };
}

/**
 * Parse Go runtime type metadata (`_type`, `structtype`, `structfield`) via
 * `runtime.firstmoduledata` (when present) or `.typelink` section fallback.
 * Never throws: returns informative warning/error on unsupported or stripped layouts.
 */
export function parseGoRuntimeTypes(
  elf: ParsedElfFile,
  symbols: ReadonlyArray<{ fullName: string; address: number }>,
): GoTypesParseResult {
  try {
    const { bytes, view, header, sections, programHeaders, sectionByName } = elf;
    const le = header.littleEndian;

    let typesBaseVaddr = 0;
    let etypesVaddr = 0;
    let typelinkOffsets: number[] = [];

    // Locate .rodata or .typelink as baseline hints.
    const rodataSec = sectionByName.get('.rodata');
    if (rodataSec && rodataSec.addr > 0) {
      typesBaseVaddr = rodataSec.addr;
      etypesVaddr = rodataSec.addr + rodataSec.size;
    }

    const typelinkSec = sectionByName.get('.typelink');
    if (typelinkSec && typelinkSec.size >= 4 && typelinkSec.offset + 4 <= bytes.length) {
      const count = Math.min(Math.floor(typelinkSec.size / 4), 200_000);
      for (let i = 0; i < count; i++) {
        const off = typelinkSec.offset + i * 4;
        if (off + 4 > bytes.length) break;
        typelinkOffsets.push(view.getInt32(off, le));
      }
    }

    // Check runtime.firstmoduledata if symbol exists (more accurate types/etypes/typelinks).
    const mdSym = symbols.find((s) => s.fullName === 'runtime.firstmoduledata');
    if (mdSym && mdSym.address > 0) {
      const mdOff = vaddrToOffset(mdSym.address, programHeaders, sections);
      if (mdOff !== null && mdOff + 320 <= bytes.length) {
        // Best-effort scan for plausible {types, etypes} and typelink slice in firstmoduledata.
        // We keep .typelink section offsets if already populated; otherwise attempt safe extraction.
        if (typesBaseVaddr === 0) {
          for (let pos = mdOff + 160; pos + 16 <= Math.min(bytes.length, mdOff + 420); pos += 8) {
            const a = safeToNumber(view.getBigUint64(pos, le));
            const b = safeToNumber(view.getBigUint64(pos + 8, le));
            if (a > 0x1000 && b > a && b - a < 64 * 1024 * 1024) {
              const testOff = vaddrToOffset(a, programHeaders, sections);
              if (testOff !== null && testOff + 48 <= bytes.length) {
                typesBaseVaddr = a;
                etypesVaddr = b;
                break;
              }
            }
          }
        }
      }
    }

    if (typesBaseVaddr === 0 || typelinkOffsets.length === 0) {
      return {
        found: false,
        structs: [],
        typelinkCount: typelinkOffsets.length,
        warning:
          'Metadata runtime type Go (.typelink / runtime.firstmoduledata) tidak ditemukan atau ter-strip pada biner ini. Daftar struct tidak tersedia.',
      };
    }

    const structsByAddr = new Map<number, GoStructType>();
    const seenNames = new Set<string>();

    for (const relOff of typelinkOffsets) {
      if (structsByAddr.size >= MAX_STRUCTS) break;
      if (relOff <= 0) continue;
      const typeVaddr = typesBaseVaddr + relOff;
      if (etypesVaddr > 0 && typeVaddr >= etypesVaddr) continue;

      const hdr = readTypeHeader(elf, typeVaddr, typesBaseVaddr);
      if (!hdr || hdr.kind !== KIND_STRUCT) continue;

      const off = vaddrToOffset(typeVaddr, programHeaders, sections);
      if (off === null || off + 80 > bytes.length) continue;

      // structtype: _type (48) + pkgPath (8) + fields.array (8) + fields.len (8) + fields.cap (8)
      const pkgPathPtr = safeToNumber(view.getBigUint64(off + 48, le));
      const fieldsArrPtr = safeToNumber(view.getBigUint64(off + 56, le));
      const fieldsLen = safeToNumber(view.getBigUint64(off + 64, le));

      if (fieldsLen < 0 || fieldsLen > MAX_FIELDS_PER_STRUCT) continue;

      let pkgPath = hdr.pkgPath;
      if (!pkgPath && pkgPathPtr > 0) {
        const pDec = readAbiNameAtVaddr(elf, pkgPathPtr, typesBaseVaddr);
        if (pDec) pkgPath = pDec.name;
      }

      const fullName = pkgPath && !hdr.name.includes('.') ? `${pkgPath}.${hdr.name}` : hdr.name;
      if (!fullName || seenNames.has(fullName)) continue;

      const fields: GoStructField[] = [];
      let hasJsonTag = false;

      if (fieldsLen > 0 && fieldsArrPtr > 0) {
        const fBaseOff = vaddrToOffset(fieldsArrPtr, programHeaders, sections);
        if (fBaseOff !== null && fBaseOff + fieldsLen * 24 <= bytes.length) {
          for (let i = 0; i < fieldsLen; i++) {
            const fOff = fBaseOff + i * 24;
            const namePtr = safeToNumber(view.getBigUint64(fOff, le));
            const typPtr = safeToNumber(view.getBigUint64(fOff + 8, le));
            const rawFieldOffset = safeToNumber(view.getBigUint64(fOff + 16, le));
            const fieldOffset =
              rawFieldOffset > hdr.size && (rawFieldOffset >>> 1) <= hdr.size
                ? rawFieldOffset >>> 1
                : rawFieldOffset;

            const nameDec = readAbiNameAtVaddr(elf, namePtr, typesBaseVaddr);
            if (!nameDec || !nameDec.name) continue;
            if (nameDec.jsonTag) hasJsonTag = true;

            const typInfo = readFriendlyTypeName(elf, typPtr, typesBaseVaddr);
            fields.push({
              name: nameDec.name,
              typName: typInfo.name,
              typOffset: typInfo.structVaddr,
              offset: Math.max(0, fieldOffset),
              tag: nameDec.tag,
              jsonTag: nameDec.jsonTag,
              isStructRef: typInfo.isStruct && typInfo.structVaddr > 0,
            });
          }
        }
      }

      // Skip anonymous empty structs if no useful fields/name.
      if (fullName === 'struct' && fields.length === 0) continue;

      seenNames.add(fullName);
      structsByAddr.set(typeVaddr, {
        name: hdr.name,
        fullName,
        pkgPath: pkgPath || 'builtin',
        size: hdr.size,
        typeOffset: typeVaddr,
        hasJsonTag,
        fields,
      });
    }

    const structs = Array.from(structsByAddr.values()).sort((a, b) =>
      a.fullName.localeCompare(b.fullName),
    );

    if (structs.length === 0) {
      return {
        found: false,
        structs: [],
        typelinkCount: typelinkOffsets.length,
        warning:
          'Tidak ada definisi struct yang berhasil di-decode dari metadata .typelink pada versi Go ini.',
      };
    }

    void TFLAG_UNCOMMON;
    return {
      found: true,
      structs,
      typelinkCount: typelinkOffsets.length,
    };
  } catch (err) {
    return {
      found: false,
      structs: [],
      typelinkCount: 0,
      error: `Gagal mem-parse Go runtime type metadata: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
