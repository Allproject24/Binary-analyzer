import type { IndexedStringHit } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { findSectionByVaddr, isVaddrInPtLoad, vaddrToOffset } from '../../core/elf';
import {
  extractRawStringsIndex,
  isMostlyPrintable,
  resolveRawRodataAtVaddr,
  sanitizePrintable,
  type ResolvedDataValue,
} from '../../core/strings/rodata';

const textDecoder = new TextDecoder('utf-8', { fatal: false });
export const MAX_GO_STRING_LEN = 4096;
const MAX_STRING_HEADER_LEN = 8192;

/**
 * Go string values are StringHeader { Data uintptr, Len int } (16 bytes, little-endian).
 * An ADRP+ADD pair in a Go binary usually points at the header, not at the characters.
 */
export function resolveGoStringHeader(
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
  if (!isVaddrInPtLoad(dataPtr, elf.programHeaders)) return null;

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

/**
 * Resolve Go string/data at virtual address:
 * 1. StringHeader {dataPtr u64 @+0, len u64 @+8} when plausible.
 * 2. Else explicitLen / bounded raw fallback via core/strings/rodata (capped at 4096 bytes).
 */
export function resolveGoDataAtVaddr(
  elf: ParsedElfFile,
  vaddr: number,
  maxLen = MAX_GO_STRING_LEN,
  explicitLen?: number,
): ResolvedDataValue | null {
  const headerResolved = resolveGoStringHeader(elf, vaddr, maxLen);
  if (headerResolved) return headerResolved;
  return resolveRawRodataAtVaddr(elf, vaddr, maxLen, explicitLen, Math.min(maxLen, 512));
}

export function extractGoStringsIndex(
  elf: ParsedElfFile,
  query = '',
  limit = 400,
): IndexedStringHit[] {
  return extractRawStringsIndex(
    elf,
    ['.rodata', '.data', '.data.rel.ro', '.go.buildinfo'],
    query,
    limit,
    MAX_GO_STRING_LEN,
  );
}
