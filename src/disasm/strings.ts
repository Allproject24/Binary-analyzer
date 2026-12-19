import type { IndexedStringHit } from '../types/worker';
import type { ParsedElfFile } from '../parsers/elfParser';
import { findSectionByVaddr, PT_LOAD, vaddrToOffset } from '../parsers/elfParser';
import type { InsnDetail } from './capstoneBridge';

const textDecoder = new TextDecoder('utf-8', { fatal: false });

const MAX_STRING_HEADER_LEN = 8192;
const MIN_EXPLICIT_LEN = 3;
/** Di bawah ini panjang eksplisit wajib 100% printable (string pendek seperti "Ptrs:"). */
const STRICT_PRINTABLE_BELOW = 8;
const MAX_EXPLICIT_LEN = 4096;
const MAX_RAW_LEN = 32;

function isVaddrInPtLoad(elf: ParsedElfFile, vaddr: number): boolean {
  for (const ph of elf.programHeaders) {
    if (ph.type !== PT_LOAD) continue;
    if (vaddr >= ph.vaddr && vaddr < ph.vaddr + ph.filesz) return true;
  }
  return false;
}

function isMostlyPrintable(slice: Uint8Array): boolean {
  if (slice.length === 0) return false;
  let printable = 0;
  let i = 0;
  while (i < slice.length) {
    const b = slice[i];
    if (isPrintableByte(b)) {
      printable++;
      i++;
      continue;
    }
    // Valid UTF-8 multi-byte sequence counts as printable.
    let seqLen = 0;
    if (b >= 0xc2 && b <= 0xdf) seqLen = 2;
    else if (b >= 0xe0 && b <= 0xef) seqLen = 3;
    else if (b >= 0xf0 && b <= 0xf4) seqLen = 4;
    if (seqLen > 0 && i + seqLen <= slice.length) {
      let valid = true;
      for (let k = 1; k < seqLen; k++) {
        if ((slice[i + k] & 0xc0) !== 0x80) {
          valid = false;
          break;
        }
      }
      if (valid) {
        printable += seqLen;
        i += seqLen;
        continue;
      }
    }
    i++;
  }
  return printable >= Math.ceil(slice.length * 0.8);
}

/**
 * Go string values are StringHeader { Data uintptr, Len int } (16 bytes, little-endian).
 * An ADRP+ADD pair in a Go binary usually points at the header, not at the characters.
 * Read dataPtr (u64 @ +0) and len (u64 @ +8), validate them, then read exactly `len`
 * bytes from dataPtr (never up to NUL). Returns null when the header is not plausible.
 */
function resolveGoStringHeader(
  elf: ParsedElfFile,
  vaddr: number,
  maxLen: number,
): ResolvedDataValue | null {
  const off = vaddrToOffset(vaddr, elf.programHeaders, elf.sections);
  if (off === null || off < 0 || off + 16 > elf.bytes.length) return null;

  const le = elf.header.littleEndian;
  const dataPtr = Number(elf.view.getBigUint64(off, le));
  const len = Number(elf.view.getBigUint64(off + 8, le));

  if (!Number.isFinite(dataPtr) || !Number.isFinite(len)) return null;
  if (dataPtr <= 0 || len <= 0 || len > MAX_STRING_HEADER_LEN) return null;
  if (!isVaddrInPtLoad(elf, dataPtr)) return null;

  const dataOff = vaddrToOffset(dataPtr, elf.programHeaders, elf.sections);
  if (dataOff === null || dataOff < 0 || dataOff + len > elf.bytes.length) return null;

  const slice = elf.bytes.subarray(dataOff, dataOff + len);
  if (!isMostlyPrintable(slice)) return null;

  const decoded = textDecoder.decode(slice);
  const { text, truncated } = sanitizePrintable(decoded, maxLen);
  const sec = findSectionByVaddr(dataPtr, elf.sections);
  return {
    value: text,
    encoding: 'utf8',
    section: sec?.name || '.rodata/.data',
    truncated,
  };
}

export interface ResolvedDataValue {
  value: string;
  encoding: 'ascii' | 'utf8' | 'hex';
  section: string;
  truncated: boolean;
  /** true when neither StringHeader nor an explicit length was available (capped at 32 chars). */
  raw?: boolean;
  /**
   * Set when the target is NOT a string: 'zero' (all-zero bytes) or 'binary' (non-printable data).
   * `value` then holds an inline label such as "(zero)" / "(raw .data.rel.ro)"; callers must not
   * treat it as a string reference (no Referensi String / strings_xref entry).
   */
  nonString?: 'zero' | 'binary';
}

function isPrintableByte(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
}

function sanitizePrintable(str: string, maxLen: number): { text: string; truncated: boolean } {
  const cleaned = str
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
  if (cleaned.length > maxLen) {
    return { text: `${cleaned.slice(0, maxLen)}…`, truncated: true };
  }
  return { text: cleaned, truncated: false };
}

function toHexPreview(bytes: Uint8Array, maxBytes = 12): string {
  const len = Math.min(bytes.length, maxBytes);
  const parts: string[] = [];
  for (let i = 0; i < len; i++) {
    parts.push(bytes[i].toString(16).padStart(2, '0'));
  }
  return `0x${parts.join('')}${bytes.length > maxBytes ? '…' : ''}`;
}

/**
 * Resolve string/data at virtual address.
 * 1. StringHeader {dataPtr u64 @+0, len u64 @+8} when plausible.
 * 2. Else explicitLen (0 < len <= 4096, from nearby MOVZ/MOV #imm): read exactly `len` bytes.
 * 3. Else at most 32 chars, returned with raw=true (packed .rodata table, boundaries unknown).
 * The result is never unbounded.
 */
export function resolveDataAtVaddr(
  elf: ParsedElfFile,
  vaddr: number,
  maxLen = 120,
  explicitLen?: number,
): ResolvedDataValue | null {
  const sec = findSectionByVaddr(vaddr, elf.sections);
  const secName = sec?.name || '';
  if (sec && (sec.flags & 0x4) !== 0 && secName === '.text') {
    return null;
  }

  const off = vaddrToOffset(vaddr, elf.programHeaders, elf.sections);
  if (off === null || off < 0 || off >= elf.bytes.length) return null;

  // Bug 2 fix: in Go binaries ADRP+ADD usually points at a StringHeader
  // {Data uintptr, Len int}, not at the characters. Resolve it first.
  const headerResolved = resolveGoStringHeader(elf, vaddr, maxLen);
  if (headerResolved) return headerResolved;

  // 2) Exact length from the Go (ptr, len) pair seen in nearby instructions (MOVZ/MOV #imm).
  if (
    typeof explicitLen === 'number' &&
    Number.isInteger(explicitLen) &&
    explicitLen >= MIN_EXPLICIT_LEN &&
    explicitLen <= MAX_EXPLICIT_LEN
  ) {
    const sliceEnd = Math.min(elf.bytes.length, off + explicitLen);
    const slice = elf.bytes.subarray(off, sliceEnd);
    let printable = 0;
    let hasHighUtf8 = false;
    for (let i = 0; i < slice.length; i++) {
      const b = slice[i];
      if (isPrintableByte(b)) printable++;
      else if (b >= 0xc2 && b <= 0xf4) hasHighUtf8 = true;
    }
    const strict = explicitLen < STRICT_PRINTABLE_BELOW;
    const okBytes = strict
      ? slice.length === explicitLen && printable === slice.length
      : slice.length >= 1 && (printable >= Math.ceil(slice.length * 0.7) || hasHighUtf8);
    if (okBytes) {
      const decoded = textDecoder.decode(slice);
      // Packed-table look ("Ints:Ptrs:pmull…"): several ':' with no space or '/' => not a sentence.
      // Hanya relevan untuk panjang besar; string pendek eksplisit ("Ptrs:") sudah pasti tepat.
      const colons = (decoded.match(/:/g) ?? []).length;
      const looksLikeTable = !strict && colons >= 2 && !/[\s/]/.test(decoded);
      if (!looksLikeTable) {
        const { text, truncated } = sanitizePrintable(decoded, maxLen);
        return {
          value: text,
          encoding: hasHighUtf8 ? 'utf8' : 'ascii',
          section: secName || '.rodata/.data',
          truncated: truncated || slice.length < explicitLen,
        };
      }
    }
  }

  // 3) No header and no explicit length: this is most likely a packed Go string table in
  //    .rodata (no NULs). Never read to the end: take at most 32 chars and flag it as raw.
  const rawLimit = Math.min(elf.bytes.length, off + MAX_RAW_LEN);
  let end = off;
  let printableCount = 0;
  let hasHighUtf8 = false;

  while (end < rawLimit) {
    const b = elf.bytes[end];
    if (b === 0) break;
    if (isPrintableByte(b)) {
      printableCount++;
    } else if (b >= 0xc2 && b <= 0xf4) {
      hasHighUtf8 = true;
    } else if (b >= 0x80 && b <= 0xbf && hasHighUtf8) {
      // UTF-8 continuation byte
    } else {
      break;
    }
    end++;
  }

  const rawLen = end - off;
  if (rawLen >= 3 && (printableCount >= Math.floor(rawLen * 0.8) || hasHighUtf8)) {
    const decoded = textDecoder.decode(elf.bytes.subarray(off, end));
    const { text } = sanitizePrintable(decoded, MAX_RAW_LEN);
    if (text.length >= 2) {
      return {
        value: `${text}…`,
        encoding: hasHighUtf8 ? 'utf8' : 'ascii',
        section: secName || '.rodata/.data',
        truncated: true,
        raw: true,
      };
    }
  }

  // Bukan string: nol semua atau data biner. Jangan pernah tampil sebagai string.
  const hexEnd = Math.min(elf.bytes.length, off + 8);
  const probe = elf.bytes.subarray(off, hexEnd);
  if (probe.length > 0) {
    let allZero = true;
    for (let i = 0; i < probe.length; i++) {
      if (probe[i] !== 0) {
        allZero = false;
        break;
      }
    }
    const where = secName || 'mem';
    return {
      value: allZero ? '(zero)' : `(raw ${where})`,
      encoding: 'hex',
      section: where,
      truncated: false,
      nonString: allZero ? 'zero' : 'binary',
    };
  }

  return null;
}

export function extractStringsIndex(
  elf: ParsedElfFile,
  query = '',
  limit = 400,
): IndexedStringHit[] {
  const results: IndexedStringHit[] = [];
  const q = query.trim().toLowerCase();
  const targetSections = elf.sections.filter(
    (s) =>
      s.size > 0 &&
      s.addr > 0 &&
      (s.name === '.rodata' ||
        s.name === '.data' ||
        s.name === '.data.rel.ro' ||
        s.name === '.go.buildinfo'),
  );

  const minLen = 4;
  const maxStrLen = 120;

  for (const sec of targetSections) {
    const scanSize = Math.min(sec.size, 6 * 1024 * 1024);
    const start = sec.offset;
    const end = Math.min(elf.bytes.length, start + scanSize);

    let runStart = -1;
    for (let i = start; i <= end; i++) {
      const b = i < end ? elf.bytes[i] : 0;
      const ok = b >= 0x20 && b <= 0x7e;
      if (ok) {
        if (runStart < 0) runStart = i;
      } else if (runStart >= 0) {
        const len = i - runStart;
        if (len >= minLen) {
          const cappedEnd = Math.min(i, runStart + maxStrLen);
          const rawStr = textDecoder.decode(elf.bytes.subarray(runStart, cappedEnd));
          const val = len > maxStrLen ? `${rawStr}…` : rawStr;
          if (!q || val.toLowerCase().includes(q)) {
            results.push({
              address: sec.addr + (runStart - sec.offset),
              value: val,
              section: sec.name,
              encoding: 'ascii',
            });
            if (results.length >= limit) return results;
          }
        }
        runStart = -1;
      }
    }
  }

  return results;
}

/**
 * Immediate konstanta ke register umum dari operand Capstone (insn.detail.op), bukan regex op_str.
 * Mencakup MOVZ / MOVN / MOV / ORR(alias mov #imm): Capstone merender semuanya sebagai
 * `mov xN, #imm` dengan op[1].imm = nilai penuh. MOVK sengaja TIDAK dihitung (hanya mengubah
 * sebagian bit register; pemanggil memperlakukannya sebagai penulisan biasa).
 */
export function movImmFromDetail(d: InsnDetail): { rd: number; imm: number } | null {
  const mn = d.mnemonic;
  if (mn !== 'mov' && mn !== 'movz' && mn !== 'movn' && mn !== 'orr') return null;
  if (d.ops.length !== 2) return null;
  const dst = d.ops[0];
  const src = d.ops[1];
  if (dst.type !== 'reg' || dst.reg < 0 || dst.reg >= 31) return null;
  if (src.type !== 'imm') return null;
  return { rd: dst.reg, imm: src.imm };
}

/**
 * Target ADRP/ADR dari operand Capstone: op[0] = register tujuan, op[1].imm = alamat absolut
 * (ADRP: alamat halaman 4 KiB; ADR: alamat byte). `page` true untuk ADRP.
 */
export function adrTargetFromDetail(
  d: InsnDetail,
): { rd: number | null; target: number; page: boolean } | null {
  if (d.mnemonic !== 'adrp' && d.mnemonic !== 'adr') return null;
  if (d.ops.length < 2 || d.ops[0].type !== 'reg' || d.ops[1].type !== 'imm') return null;
  const rd = d.ops[0].reg >= 0 && d.ops[0].reg < 31 && d.ops[0].width === 64 ? d.ops[0].reg : null;
  return { rd, target: d.ops[1].imm, page: d.mnemonic === 'adrp' };
}
