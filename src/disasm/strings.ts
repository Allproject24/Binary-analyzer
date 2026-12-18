import type { IndexedStringHit } from '../types/worker';
import type { ParsedElfFile } from '../parsers/elfParser';
import { findSectionByVaddr, vaddrToOffset } from '../parsers/elfParser';

const textDecoder = new TextDecoder('utf-8', { fatal: false });

export interface ResolvedDataValue {
  value: string;
  encoding: 'ascii' | 'utf8' | 'hex';
  section: string;
  truncated: boolean;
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
 * - If explicitLen (from Go string header / MOVZ len pair) is provided and plausible,
 *   slice exact byte length to avoid concatenating adjacent packed .rodata strings.
 * - Otherwise stop at NUL, non-printable byte, or maxLen (marking truncated=true).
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

  // Prefer exact length from Go (ptr, len) string pair when plausible
  if (typeof explicitLen === 'number' && explicitLen >= 1 && explicitLen <= 512) {
    const sliceEnd = Math.min(elf.bytes.length, off + explicitLen);
    const slice = elf.bytes.subarray(off, sliceEnd);
    let printable = 0;
    let hasHighUtf8 = false;
    for (let i = 0; i < slice.length; i++) {
      const b = slice[i];
      if (isPrintableByte(b)) printable++;
      else if (b >= 0xc2 && b <= 0xf4) hasHighUtf8 = true;
      else if (b >= 0x80 && b <= 0xbf && hasHighUtf8) { /* cont */ }
    }
    if (slice.length >= 1 && (printable >= Math.ceil(slice.length * 0.7) || hasHighUtf8)) {
      const decoded = textDecoder.decode(slice);
      const { text, truncated } = sanitizePrintable(decoded, maxLen);
      return {
        value: text,
        encoding: hasHighUtf8 ? 'utf8' : 'ascii',
        section: secName || '.rodata/.data',
        truncated: truncated || sliceEnd - off < explicitLen,
      };
    }
  }

  const cappedMax = Math.min(maxLen, 160);
  const limit = Math.min(elf.bytes.length, off + cappedMax + 1);
  let end = off;
  let printableCount = 0;
  let hasHighUtf8 = false;
  let hitBoundary = false;

  while (end < limit) {
    const b = elf.bytes[end];
    if (b === 0) {
      hitBoundary = true;
      break;
    }
    if (isPrintableByte(b)) {
      printableCount++;
    } else if (b >= 0xc2 && b <= 0xf4) {
      hasHighUtf8 = true;
    } else if (b >= 0x80 && b <= 0xbf && hasHighUtf8) {
      // UTF-8 continuation byte
    } else {
      hitBoundary = true;
      break;
    }
    end++;
  }

  const rawLen = end - off;
  const reachedMax = !hitBoundary && rawLen >= cappedMax;

  if (rawLen >= 3 && (printableCount >= Math.floor(rawLen * 0.8) || hasHighUtf8)) {
    const slice = elf.bytes.subarray(off, Math.min(end, off + cappedMax));
    const decoded = textDecoder.decode(slice);
    const { text, truncated } = sanitizePrintable(decoded, cappedMax);
    if (text.length >= 2) {
      const isTruncated = truncated || reachedMax;
      return {
        value: isTruncated && !text.endsWith('…') ? `${text}…` : text,
        encoding: hasHighUtf8 ? 'utf8' : 'ascii',
        section: secName || '.rodata/.data',
        truncated: isTruncated,
      };
    }
  }

  const hexEnd = Math.min(elf.bytes.length, off + 8);
  const hexSlice = elf.bytes.subarray(off, hexEnd);
  if (hexSlice.length > 0) {
    return {
      value: toHexPreview(hexSlice, 8),
      encoding: 'hex',
      section: secName || 'mem',
      truncated: false,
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
