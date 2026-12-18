import type { IndexedStringHit } from '../types/worker';
import type { ParsedElfFile } from '../parsers/elfParser';
import { findSectionByVaddr, vaddrToOffset } from '../parsers/elfParser';

const textDecoder = new TextDecoder('utf-8', { fatal: false });

export interface ResolvedDataValue {
  value: string;
  encoding: 'ascii' | 'utf8' | 'hex';
  section: string;
}

function isPrintableByte(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
}

function sanitizePrintable(str: string, maxLen = 120): string {
  const cleaned = str
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned;
}

function toHexPreview(bytes: Uint8Array, maxBytes = 16): string {
  const len = Math.min(bytes.length, maxBytes);
  const parts: string[] = [];
  for (let i = 0; i < len; i++) {
    parts.push(bytes[i].toString(16).padStart(2, '0'));
  }
  return `0x${parts.join('')}${bytes.length > maxBytes ? '…' : ''}`;
}

export function resolveDataAtVaddr(
  elf: ParsedElfFile,
  vaddr: number,
  maxLen = 128,
): ResolvedDataValue | null {
  const sec = findSectionByVaddr(vaddr, elf.sections);
  const secName = sec?.name || '';
  if (sec && (sec.flags & 0x4) !== 0 && secName === '.text') {
    return null;
  }

  const off = vaddrToOffset(vaddr, elf.programHeaders, elf.sections);
  if (off === null || off < 0 || off >= elf.bytes.length) return null;

  const limit = Math.min(elf.bytes.length, off + maxLen);
  let end = off;
  let printableCount = 0;
  let hasHighUtf8 = false;

  while (end < limit && elf.bytes[end] !== 0) {
    const b = elf.bytes[end];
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
  if (rawLen >= 3 && (printableCount >= Math.floor(rawLen * 0.75) || hasHighUtf8)) {
    const slice = elf.bytes.subarray(off, end);
    const decoded = textDecoder.decode(slice);
    const clean = sanitizePrintable(decoded, maxLen);
    if (clean.length >= 2) {
      return {
        value: clean,
        encoding: hasHighUtf8 ? 'utf8' : 'ascii',
        section: secName || '.rodata/.data',
      };
    }
  }

  // Fallback to hex preview of up to 8–16 bytes
  const hexEnd = Math.min(elf.bytes.length, off + 8);
  const hexSlice = elf.bytes.subarray(off, hexEnd);
  if (hexSlice.length > 0) {
    return {
      value: toHexPreview(hexSlice, 8),
      encoding: 'hex',
      section: secName || 'mem',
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
  const maxStrLen = 160;

  for (const sec of targetSections) {
    // Cap scan per section for ultra-fast interactive search on 50MB binaries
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
          const str = textDecoder.decode(elf.bytes.subarray(runStart, cappedEnd));
          if (!q || str.toLowerCase().includes(q)) {
            results.push({
              address: sec.addr + (runStart - sec.offset),
              value: str,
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
