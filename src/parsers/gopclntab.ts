import type { GopclntabMeta } from '../types/elf';
import type { ParsedElfFile } from './elfParser';
import { readCString, safeToNumber } from './elfParser';

export interface GopclntabSymbolEntry {
  entryAddr: number;
  endAddr: number;
  fullName: string;
  pkgName: string;
  funcName: string;
}

export interface GopclntabParseResult {
  meta: GopclntabMeta;
  entries: GopclntabSymbolEntry[];
  warnings: string[];
}

// Go 1.20+ uses 0xfffffff1, Go 1.18–1.19 uses 0xfffffff0
const MAGIC_GO120 = 0xfffffff1;
const MAGIC_GO118 = 0xfffffff0;

export function splitGoSymbolName(fullName: string): {
  pkgName: string;
  funcName: string;
} {
  if (!fullName) return { pkgName: 'unknown', funcName: 'unknown' };

  // Handle Go compiler generated prefixes
  if (fullName.startsWith('type:.') || fullName.startsWith('go:.')) {
    return { pkgName: 'runtime/type', funcName: fullName };
  }

  // Find last '/' to keep module path intact, then find first '.' after '/'
  const lastSlash = fullName.lastIndexOf('/');
  const searchStart = lastSlash >= 0 ? lastSlash + 1 : 0;
  const dotIdx = fullName.indexOf('.', searchStart);

  if (dotIdx > 0) {
    return {
      pkgName: fullName.slice(0, dotIdx),
      funcName: fullName.slice(dotIdx + 1),
    };
  }

  if (fullName.startsWith('main.')) {
    return { pkgName: 'main', funcName: fullName.slice(5) };
  }

  if (fullName.startsWith('runtime.')) {
    return { pkgName: 'runtime', funcName: fullName.slice(8) };
  }

  return { pkgName: 'global', funcName: fullName };
}

function isPlausiblePcHeader(
  bytes: Uint8Array,
  view: DataView,
  off: number,
  littleEndian: boolean,
): boolean {
  if (off < 0 || off + 64 > bytes.length) return false;
  const magic = view.getUint32(off, littleEndian);
  if (magic !== MAGIC_GO120 && magic !== MAGIC_GO118) return false;

  const pad1 = bytes[off + 4];
  const pad2 = bytes[off + 5];
  if (pad1 !== 0 || pad2 !== 0) return false;

  const minLC = bytes[off + 6];
  const ptrSize = bytes[off + 7];
  // ARM64 uses minLC=4, ptrSize=8 (allow 1/2/4 and 4/8 broadly)
  if ((minLC !== 1 && minLC !== 2 && minLC !== 4) || (ptrSize !== 4 && ptrSize !== 8)) {
    return false;
  }

  const nfunc =
    ptrSize === 8
      ? safeToNumber(view.getBigUint64(off + 8, littleEndian))
      : view.getUint32(off + 8, littleEndian);

  if (nfunc <= 0 || nfunc > 2_000_000) return false;

  const hdrBase = off + 8;
  const funcnameOffset =
    ptrSize === 8
      ? safeToNumber(view.getBigUint64(hdrBase + 3 * ptrSize, littleEndian))
      : view.getUint32(hdrBase + 3 * ptrSize, littleEndian);
  const pclnOffset =
    ptrSize === 8
      ? safeToNumber(view.getBigUint64(hdrBase + 7 * ptrSize, littleEndian))
      : view.getUint32(hdrBase + 7 * ptrSize, littleEndian);

  if (
    funcnameOffset <= 0 ||
    funcnameOffset >= bytes.length - off ||
    pclnOffset <= 0 ||
    pclnOffset >= bytes.length - off
  ) {
    return false;
  }

  return true;
}

function emptyMeta(): GopclntabMeta {
  return {
    found: false,
    source: 'none',
    offset: 0,
    size: 0,
    magic: '0x00000000',
    goFormat: 'unknown',
    minLC: 0,
    ptrSize: 0,
    nfunc: 0,
    nfiles: 0,
    textStart: 0,
    funcnameOffset: 0,
    cuOffset: 0,
    filetabOffset: 0,
    pctabOffset: 0,
    pclnOffset: 0,
  };
}

export function parseGopclntab(elf: ParsedElfFile): GopclntabParseResult {
  const { bytes, view } = elf;
  const le = elf.header.littleEndian;
  const warnings: string[] = [];

  let baseOffset = -1;
  let tableSize = 0;
  let source: 'section' | 'magic-scan' | 'none' = 'none';

  const sec = elf.sectionByName.get('.gopclntab');
  if (sec && sec.size >= 64 && sec.offset + 64 <= bytes.length) {
    if (isPlausiblePcHeader(bytes, view, sec.offset, le)) {
      baseOffset = sec.offset;
      tableSize = sec.size;
      source = 'section';
    } else {
      warnings.push('Section .gopclntab ditemukan tetapi header tidak cocok; mencoba scan magic.');
    }
  }

  if (baseOffset < 0) {
    // Magic scan across 4-byte aligned offsets (fast for 10-50 MB)
    const limit = bytes.length - 64;
    for (let off = 0; off <= limit; off += 4) {
      const val = view.getUint32(off, le);
      if (val === MAGIC_GO120 || val === MAGIC_GO118) {
        if (isPlausiblePcHeader(bytes, view, off, le)) {
          baseOffset = off;
          tableSize = bytes.length - off;
          source = 'magic-scan';
          break;
        }
      }
    }
  }

  if (baseOffset < 0) {
    return { meta: emptyMeta(), entries: [], warnings };
  }

  const magic = view.getUint32(baseOffset, le);
  const goFormat =
    magic === MAGIC_GO120
      ? 'go1.20+'
      : magic === MAGIC_GO118
        ? 'go1.18-1.19'
        : 'unknown';
  const minLC = bytes[baseOffset + 6];
  const ptrSize = bytes[baseOffset + 7];

  const readPtr = (pos: number): number => {
    if (ptrSize === 8) {
      return safeToNumber(view.getBigUint64(pos, le));
    }
    return view.getUint32(pos, le);
  };

  // pcHeader layout (Go 1.18–1.26):
  // +0:  uint32 magic
  // +4:  uint8  pad1, pad2, minLC, ptrSize
  // +8:  uintptr nfunc
  // +8+1p: nfiles
  // +8+2p: textStart
  // +8+3p: funcnameOffset
  // +8+4p: cuOffset
  // +8+5p: filetabOffset
  // +8+6p: pctabOffset
  // +8+7p: pclnOffset
  const p = ptrSize;
  const nfunc = readPtr(baseOffset + 8);
  const nfiles = readPtr(baseOffset + 8 + p);
  let textStart = readPtr(baseOffset + 8 + 2 * p);
  const funcnameOffset = readPtr(baseOffset + 8 + 3 * p);
  const cuOffset = readPtr(baseOffset + 8 + 4 * p);
  const filetabOffset = readPtr(baseOffset + 8 + 5 * p);
  const pctabOffset = readPtr(baseOffset + 8 + 6 * p);
  const pclnOffset = readPtr(baseOffset + 8 + 7 * p);

  // If textStart in pcHeader is 0 (common in PIE / Go 1.20+ with runtime relocation),
  // fall back to .text section virtual address if available.
  if (textStart === 0) {
    const textSec = elf.sectionByName.get('.text');
    if (textSec && textSec.addr > 0) {
      textStart = textSec.addr;
    }
  }

  const funcnameBase = baseOffset + funcnameOffset;
  const pclnBase = baseOffset + pclnOffset;

  // In Go 1.18–1.26 (both 0xfffffff0 and 0xfffffff1), functab is at pclnOffset
  // and each entry is two uint32s: (entryOff, funcOff), followed by a sentinel entryOff at index nfunc.
  const entryStride = 8;
  const entries: GopclntabSymbolEntry[] = [];
  const maxEntries = Math.min(nfunc, 500_000);

  if (nfunc > maxEntries) {
    warnings.push(`nfunc sangat besar (${nfunc}); dibatasi ke ${maxEntries} entri.`);
  }

  for (let i = 0; i < maxEntries; i++) {
    const ftPos = pclnBase + i * entryStride;
    if (ftPos + 16 > bytes.length) break;

    const entryOff = view.getUint32(ftPos, le);
    const funcOff = view.getUint32(ftPos + 4, le);
    const nextEntryOff = view.getUint32(ftPos + 8, le);

    const funcDataPos = pclnBase + funcOff;
    if (funcDataPos + 8 > bytes.length) continue;

    // _func begins with entryOff (uint32) and nameOff (int32)
    const _funcEntryOff = view.getUint32(funcDataPos, le);
    const nameOff = view.getInt32(funcDataPos + 4, le);

    let fullName = '';
    if (nameOff >= 0 && funcnameBase + nameOff < bytes.length) {
      fullName = readCString(bytes, funcnameBase + nameOff, 512);
    }

    const effectiveEntryOff = entryOff || _funcEntryOff;
    const entryAddr = textStart + effectiveEntryOff;
    const endAddr =
      nextEntryOff > effectiveEntryOff
        ? textStart + nextEntryOff
        : entryAddr;

    if (!fullName) {
      fullName = `sub_${entryAddr.toString(16)}`;
    }

    const { pkgName, funcName } = splitGoSymbolName(fullName);
    entries.push({
      entryAddr,
      endAddr,
      fullName,
      pkgName,
      funcName,
    });
  }

  const meta: GopclntabMeta = {
    found: true,
    source,
    offset: baseOffset,
    size: tableSize,
    magic: `0x${magic.toString(16).padStart(8, '0')}`,
    goFormat,
    minLC,
    ptrSize,
    nfunc,
    nfiles,
    textStart,
    funcnameOffset,
    cuOffset,
    filetabOffset,
    pctabOffset,
    pclnOffset,
  };

  return { meta, entries, warnings };
}
