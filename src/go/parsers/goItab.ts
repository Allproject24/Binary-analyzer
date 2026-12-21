import type { ParsedElfFile } from '../../core/elf';
import type { UnifiedSymbol } from '../../core/types/elf';
import type {
  GoItabAndExtrasResult,
  GoItabEntry,
  GoItabSourceStats,
  GoNonStructType,
  GoTypesParseResult,
} from '../types';
import { GoMemory, PF_R, buildPieRelocMap } from './goReloc';
import { inspectType } from './goRuntimeLocate';

const KIND_FUNC = 19;
const KIND_INTERFACE = 20;
const KIND_STRUCT = 25;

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

// High caps so multi-protocol binaries (e.g. libaio.so) do not silently drop
// itabs or non-struct types belonging to later packages.
const MAX_ITABS = 50_000;
const MAX_NON_STRUCT_TYPES = 40_000;
const MAX_STRUCTURAL_SCAN_BYTES = 32 * 1024 * 1024;

function isExecAddr(elf: ParsedElfFile, addr: number): boolean {
  if (addr <= 0 || addr % 4 !== 0) return false;
  for (const ph of elf.programHeaders) {
    // PT_LOAD = 1, PF_X = 1
    if (ph.type === 1 && (ph.flags & 0x1) !== 0) {
      if (addr >= ph.vaddr && addr < ph.vaddr + ph.filesz) return true;
    }
  }
  return false;
}

function validateAndDecodeItab(
  elf: ParsedElfFile,
  mem: GoMemory,
  typesBase: number,
  etypes: number,
  itabPtr: number,
  source: GoItabEntry['source'],
  requireExecFun = false,
): GoItabEntry | null {
  if (itabPtr <= 0 || !mem.isIn(itabPtr, PF_R)) return null;
  const interPtr = mem.ptr(itabPtr);
  const typPtr = mem.ptr(itabPtr + 8);
  const hash = mem.u32(itabPtr + 16);
  const fun0 = mem.ptr(itabPtr + 24);
  if (
    interPtr === null ||
    typPtr === null ||
    interPtr < typesBase ||
    interPtr >= etypes ||
    typPtr < typesBase ||
    typPtr >= etypes
  ) {
    return null;
  }

  const interInsp = inspectType(mem, typesBase, interPtr, false);
  const typInsp = inspectType(mem, typesBase, typPtr, false);
  if (interInsp.failure || typInsp.failure || interInsp.kind !== KIND_INTERFACE) {
    return null;
  }

  if (requireExecFun) {
    if (fun0 === null || !isExecAddr(elf, fun0)) return null;
  }

  // Count interface methods from interfacetype.methods slice header (offset +56 + 8)
  const mLen = mem.rawU64(interPtr + 56 + 8);
  const methodCount = mLen !== null && mLen >= 0 && mLen <= 256 ? mLen : fun0 && isExecAddr(elf, fun0) ? 1 : 0;

  return {
    addr: itabPtr,
    interfaceName: interInsp.name || `iface_${(interPtr - typesBase).toString(16)}`,
    concreteType: typInsp.name || `type_${(typPtr - typesBase).toString(16)}`,
    hash: hash !== null ? `0x${hash.toString(16).padStart(8, '0')}` : '0x00000000',
    methodCount,
    source,
  };
}

/**
 * Generic 3-source Go itab recovery:
 *  1. Primary (Go 1.20+): `runtime.itabTable` symbol -> *itabTableType { size, entries[] }
 *  2. Fallback A: `itablinks` slice inside `moduledata`
 *  3. Fallback B: bounded structural scan of readable data sections (.data.rel.ro / .rodata)
 * Also extracts non-struct named/alias/func types from typelinks when available.
 */
export function extractGoItabAndNonStructTypes(
  elf: ParsedElfFile,
  goTypes: GoTypesParseResult,
  symbols?: UnifiedSymbol[],
): GoItabAndExtrasResult {
  const diag = goTypes.diagnostics;
  if (!diag || !diag.typesVaddr || !diag.etypesVaddr) {
    const stats: GoItabSourceStats = {
      itabTableFound: 0,
      itabTableReason: 'base types belum ditemukan',
      itablinksFound: 0,
      itablinksReason: 'moduledata tidak tersedia',
      structuralScanFound: 0,
      structuralScanReason: 'base types belum ditemukan',
    };
    return {
      itabs: [],
      nonStructTypes: [],
      itabAvailable: false,
      truncated: false,
      limit: MAX_ITABS,
      totalFound: 0,
      sourceStats: stats,
      warning: 'itab tidak tersedia: metadata types/moduledata belum ditemukan.',
    };
  }

  const reloc = buildPieRelocMap(elf);
  const mem = new GoMemory(elf, reloc.map);
  const typesBase = diag.typesVaddr;
  const etypes = diag.etypesVaddr;

  const itabs: GoItabEntry[] = [];
  let totalFound = 0;
  const seenItab = new Set<number>();

  // --- Source 1: runtime.itabTable (Go 1.20+) ---
  let itabTableFound = 0;
  let itabTableReason = 'runtime.itabTable tidak ditemukan di tabel simbol';
  const itabTableSym = (symbols ?? []).find((s) => s.fullName === 'runtime.itabTable');
  if (itabTableSym && itabTableSym.address > 0 && mem.isIn(itabTableSym.address, PF_R)) {
    const tblPtr = mem.ptr(itabTableSym.address);
    if (tblPtr && tblPtr > 0 && mem.isIn(tblPtr, PF_R)) {
      const tblSize = mem.rawU64(tblPtr);
      if (tblSize !== null && tblSize > 0 && tblSize <= 65536) {
        const cap = Math.min(tblSize, MAX_ITABS);
        for (let i = 0; i < cap; i++) {
          const entryPtr = mem.ptr(tblPtr + 8 + i * 8);
          if (!entryPtr || entryPtr <= 0 || seenItab.has(entryPtr)) continue;
          const decoded = validateAndDecodeItab(elf, mem, typesBase, etypes, entryPtr, 'runtime.itabTable', false);
          if (decoded) {
            seenItab.add(entryPtr);
            itabs.push(decoded);
            totalFound++;
            itabTableFound++;
          }
        }
        itabTableReason =
          itabTableFound > 0
            ? `${itabTableFound} entri dari runtime.itabTable (size=${tblSize})`
            : 'runtime.itabTable ditemukan tetapi belum terisi (null/kosong di berkas statis)';
      } else {
        itabTableReason = 'runtime.itabTable size null/tidak valid di berkas statis';
      }
    } else {
      itabTableReason = 'pointer runtime.itabTable null/belum diinisialisasi di berkas statis';
    }
  }

  // --- Source 2: moduledata.itablinks (Fallback A) ---
  let itablinksFound = 0;
  let itablinksReason = diag.moduledataVaddr
    ? 'slice itablinks tidak valid atau tidak ditemukan di moduledata'
    : 'moduledata tidak tersedia';
  if (diag.moduledataVaddr > 0) {
    const modVa = diag.moduledataVaddr;
    const maxModScan = 80;
    for (let slot = 16; slot < maxModScan; slot++) {
      const sliceVa = modVa + slot * 8;
      const ptr = mem.ptr(sliceVa);
      const len = mem.rawU64(sliceVa + 8);
      const cap = mem.rawU64(sliceVa + 16);
      if (
        ptr === null ||
        len === null ||
        cap === null ||
        ptr <= 0 ||
        len < 4 ||
        len > 20000 ||
        cap < len ||
        cap > 40000 ||
        !mem.isIn(ptr, PF_R)
      ) {
        continue;
      }

      const probeCount = Math.min(len, 6);
      let validProbes = 0;
      for (let i = 0; i < probeCount; i++) {
        const itabPtr = mem.ptr(ptr + i * 8);
        if (!itabPtr) break;
        if (validateAndDecodeItab(elf, mem, typesBase, etypes, itabPtr, 'moduledata.itablinks', false)) {
          validProbes++;
        } else {
          break;
        }
      }

      if (validProbes >= Math.min(3, probeCount)) {
        const take = Math.min(len, MAX_ITABS - itabs.length);
        for (let i = 0; i < take; i++) {
          const itabPtr = mem.ptr(ptr + i * 8);
          if (!itabPtr || seenItab.has(itabPtr)) continue;
          const decoded = validateAndDecodeItab(elf, mem, typesBase, etypes, itabPtr, 'moduledata.itablinks', false);
          if (decoded) {
            seenItab.add(itabPtr);
            itabs.push(decoded);
            totalFound++;
            itablinksFound++;
          }
        }
        if (itablinksFound > 0) {
          itablinksReason = `${itablinksFound} entri dari slice itablinks`;
        }
        break;
      }
    }
  }

  // --- Source 3: bounded structural scan of .data.rel.ro / .rodata (Fallback B) ---
  let structuralScanFound = 0;
  let structuralScanReason = 'pemindaian struktural 0 kandidat';
  if (itabs.length < 16) {
    const scanSecs = elf.sections.filter(
      (s) => (s.name === '.data.rel.ro' || s.name === '.rodata') && s.size >= 32 && s.addr > 0,
    );
    let scannedBytes = 0;
    for (const sec of scanSecs) {
      if (itabs.length >= MAX_ITABS || scannedBytes >= MAX_STRUCTURAL_SCAN_BYTES) break;
      const limit = Math.min(sec.size - 32, MAX_STRUCTURAL_SCAN_BYTES - scannedBytes);
      for (let off = 0; off <= limit; off += 8) {
        if (itabs.length >= MAX_ITABS) break;
        const candVa = sec.addr + off;
        if (seenItab.has(candVa)) continue;
        // Quick pre-filter: inter and typ must fall within [typesBase, etypes)
        const interPtr = mem.ptr(candVa);
        if (interPtr === null || interPtr < typesBase || interPtr >= etypes) continue;
        const typPtr = mem.ptr(candVa + 8);
        if (typPtr === null || typPtr < typesBase || typPtr >= etypes) continue;
        const decoded = validateAndDecodeItab(elf, mem, typesBase, etypes, candVa, 'structural-scan', true);
        if (decoded) {
          seenItab.add(candVa);
          itabs.push(decoded);
          totalFound++;
          structuralScanFound++;
        }
      }
      scannedBytes += limit;
    }
    if (structuralScanFound > 0) {
      structuralScanReason = `${structuralScanFound} kandidat lolos validasi struktural`;
    }
  } else {
    structuralScanReason = 'dilewati (itab sudah ditemukan dari sumber primer)';
  }

  // --- Extract non-struct named/alias/func types from typelinks (+ Go 1.27+ fallback scan) ---
  const nonStructTypes: GoNonStructType[] = [];
  const seenType = new Set<number>();

  const tryPushNonStruct = (typeVa: number, requireNamed: boolean): void => {
    if (nonStructTypes.length >= MAX_NON_STRUCT_TYPES) return;
    if (typeVa < typesBase || typeVa >= etypes || seenType.has(typeVa)) return;
    const insp = inspectType(mem, typesBase, typeVa, false);
    if (insp.failure || insp.kind === KIND_STRUCT) return;
    if (requireNamed && !insp.name) return;
    if (!insp.name && insp.kind < 17) return;

    const kindName = KIND_NAMES[insp.kind] ?? `kind_${insp.kind}`;
    let detail = kindName;
    if (insp.kind === KIND_FUNC) {
      const inCount = mem.u16(typeVa + 48);
      const outCount = mem.u16(typeVa + 50);
      if (inCount !== null && outCount !== null && inCount <= 64 && outCount <= 64) {
        const variadic = (outCount & 0x8000) !== 0;
        const outReal = outCount & 0x7fff;
        detail = `func(in=${inCount}, out=${outReal}${variadic ? ', variadic' : ''})`;
      }
    }

    const rawName = insp.name || (KIND_NAMES[insp.kind] ?? `kind_${insp.kind}`);
    const cleanForSplit = rawName.replace(/^(\*|\[\d*\])+/, '');
    let bDepth = 0;
    let dotIdx = -1;
    for (let k = cleanForSplit.length - 1; k >= 0; k--) {
      const ch = cleanForSplit[k];
      if (ch === ']') bDepth++;
      else if (ch === '[' && bDepth > 0) bDepth--;
      else if (ch === '.' && bDepth === 0) {
        dotIdx = k;
        break;
      }
    }
    const rawPkg = dotIdx > 0 ? cleanForSplit.slice(0, dotIdx) : 'builtin';
    const pkgPath = rawPkg.replace(/^\*+/, '') || 'builtin';
    seenType.add(typeVa);
    nonStructTypes.push({
      name: dotIdx > 0 ? cleanForSplit.slice(dotIdx + 1) : cleanForSplit,
      fullName: rawName,
      pkgPath,
      kind: kindName,
      size: insp.size,
      typeOffset: typeVa - typesBase,
      detail,
    });
  };

  const tlVa = diag.typelinksVaddr;
  const tlCount = diag.typelinkEntries;
  if (tlVa > 0 && tlCount > 0 && mem.isIn(tlVa, PF_R)) {
    const limit = Math.min(tlCount, 40_000);
    for (let i = 0; i < limit; i++) {
      if (nonStructTypes.length >= MAX_NON_STRUCT_TYPES) break;
      const rel = mem.i32(tlVa + i * 4);
      if (rel === null) continue;
      tryPushNonStruct(typesBase + rel, false);
    }
  }

  // Fallback for Go 1.27+ binaries where moduledata.typelinks layout shifted or yields <= 10 entries
  if (nonStructTypes.length <= 10 && typesBase > 0 && etypes > typesBase) {
    const maxSpan = Math.min(etypes - typesBase, MAX_STRUCTURAL_SCAN_BYTES);
    for (let off = 0; off + 48 <= maxSpan; off += 8) {
      if (nonStructTypes.length >= MAX_NON_STRUCT_TYPES) break;
      tryPushNonStruct(typesBase + off, true);
    }
  }

  const sourceStats: GoItabSourceStats = {
    itabTableFound,
    itabTableReason,
    itablinksFound,
    itablinksReason,
    structuralScanFound,
    structuralScanReason,
  };

  const itabAvailable = itabs.length > 0;
  const truncated = itabs.length >= MAX_ITABS;
  return {
    itabs,
    nonStructTypes,
    itabAvailable,
    truncated,
    limit: MAX_ITABS,
    totalFound,
    sourceStats,
    warning: itabAvailable
      ? undefined
      : `itab tidak tersedia (${itabTableReason}; ${itablinksReason}; ${structuralScanReason}).`,
  };
}
