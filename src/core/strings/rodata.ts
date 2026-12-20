import type { IndexedStringHit } from '../types/elf';
import type { ParsedElfFile } from '../elf';
import { findSectionByVaddr, vaddrToOffset } from '../elf';
import type { InsnDetail } from '../disasm/capstoneBridge';

const textDecoder = new TextDecoder('utf-8', { fatal: false });

export const MIN_EXPLICIT_LEN = 3;
/** Di bawah ini panjang eksplisit wajib 100% printable (string pendek seperti "Ptrs:"). */
export const STRICT_PRINTABLE_BELOW = 8;
export const MAX_EXPLICIT_LEN = 4096;
export const MAX_RAW_LEN = 32;

export interface ResolvedDataValue {
  value: string;
  encoding: 'ascii' | 'utf8' | 'hex';
  section: string;
  truncated: boolean;
  /** true when neither StringHeader nor an explicit length was available (capped at 32 chars). */
  raw?: boolean;
  /**
   * Set when the target is NOT a string: 'zero' (all-zero bytes) or 'binary' (non-printable data).
   * `value` then holds an inline label such as "(zero)" / "(raw .data.rel.ro)".
   */
  nonString?: 'zero' | 'binary';
}

export function isPrintableByte(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
}

export function isMostlyPrintable(slice: Uint8Array): boolean {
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

export function sanitizePrintable(
  str: string,
  maxLen: number,
): { text: string; truncated: boolean } {
  const cleaned = str
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
  if (cleaned.length > maxLen) {
    return { text: `${cleaned.slice(0, maxLen)}…`, truncated: true };
  }
  return { text: cleaned, truncated: false };
}

/**
 * Resolve raw C-string / `.rodata` bytes at a virtual address.
 * Supports optional explicitLen (when caller knows the exact length).
 * Returns `(zero)` or `(raw <section>)` for non-string data.
 */
export function resolveRawRodataAtVaddr(
  elf: ParsedElfFile,
  vaddr: number,
  maxLen = 120,
  explicitLen?: number,
  rawCap = MAX_RAW_LEN,
): ResolvedDataValue | null {
  const sec = findSectionByVaddr(vaddr, elf.sections);
  const secName = sec?.name || '';
  if (sec && (sec.flags & 0x4) !== 0 && secName === '.text') {
    return null;
  }

  const off = vaddrToOffset(vaddr, elf.programHeaders, elf.sections);
  if (off === null || off < 0 || off >= elf.bytes.length) return null;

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

  // Raw C-string / bounded .rodata read (capped at MAX_RAW_LEN when no NUL terminator).
  const rawLimit = Math.min(elf.bytes.length, off + maxLen);
  let end = off;
  let printableCount = 0;
  let hasHighUtf8 = false;
  let hitNul = false;

  while (end < rawLimit) {
    const b = elf.bytes[end];
    if (b === 0) {
      hitNul = true;
      break;
    }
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
    const cappedLen = hitNul ? maxLen : rawCap;
    const decoded = textDecoder.decode(elf.bytes.subarray(off, Math.min(end, off + cappedLen)));
    const { text, truncated } = sanitizePrintable(decoded, cappedLen);
    if (text.length >= 2) {
      return {
        value: hitNul ? text : `${text}…`,
        encoding: hasHighUtf8 ? 'utf8' : 'ascii',
        section: secName || '.rodata/.data',
        truncated: !hitNul || truncated,
        raw: !hitNul ? true : undefined,
      };
    }
  }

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

export function extractRawStringsIndex(
  elf: ParsedElfFile,
  sectionNames: ReadonlyArray<string>,
  query = '',
  limit = 400,
  maxStrLen = 120,
): IndexedStringHit[] {
  const results: IndexedStringHit[] = [];
  const q = query.trim().toLowerCase();
  const targetSet = new Set(sectionNames);
  const targetSections = elf.sections.filter(
    (s) => s.size > 0 && s.addr > 0 && targetSet.has(s.name),
  );

  const minLen = 4;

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

export function adrTargetFromDetail(
  d: InsnDetail,
): { rd: number | null; target: number; page: boolean } | null {
  if (d.mnemonic !== 'adrp' && d.mnemonic !== 'adr') return null;
  if (d.ops.length < 2 || d.ops[0].type !== 'reg' || d.ops[1].type !== 'imm') return null;
  const rd = d.ops[0].reg >= 0 && d.ops[0].reg < 31 && d.ops[0].width === 64 ? d.ops[0].reg : null;
  return { rd, target: d.ops[1].imm, page: d.mnemonic === 'adrp' };
}
