import type { GopclntabMeta } from '../types';
import type { ParsedElfFile } from '../../core/elf';
import { PT_LOAD, SHT_DYNSYM, readCString, safeToNumber, vaddrToOffset } from '../../core/elf';
import { parseElfSymTable } from '../../core/elf/symbolBase';
import { buildPieRelocMap } from './goReloc';

export interface GopclntabSymbolEntry {
  entryAddr: number;
  endAddr: number;
  fullName: string;
  pkgName: string;
  funcName: string;
  sourceFile: string;
  lineStart: number;
  lineEnd: number;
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

  if (fullName.startsWith('type:.') || fullName.startsWith('go:.')) {
    return { pkgName: 'runtime/type', funcName: fullName };
  }

  // Track generic bracket depth [...] so '/' and '.' inside type parameters
  // never split a generic instantiation into a fake package name.
  let depth = 0;
  let lastSlash = -1;
  for (let i = 0; i < fullName.length; i++) {
    const ch = fullName[i];
    if (ch === '[') depth++;
    else if (ch === ']' && depth > 0) depth--;
    else if (ch === '/' && depth === 0) lastSlash = i;
  }

  const searchStart = lastSlash >= 0 ? lastSlash + 1 : 0;
  depth = 0;
  let dotIdx = -1;
  for (let i = searchStart; i < fullName.length; i++) {
    const ch = fullName[i];
    if (ch === '[') depth++;
    else if (ch === ']' && depth > 0) depth--;
    else if (ch === '.' && depth === 0) {
      dotIdx = i;
      break;
    }
  }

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

function zigzagDecode(u: number): number {
  return (u >>> 1) ^ -(u & 1);
}

function sanitizeSourcePath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 2 || trimmed.length > 260) return '';
  // Reject non-printable control characters
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return '';
  }
  if (
    trimmed.includes('.go') ||
    trimmed.includes('.s') ||
    trimmed.includes('.c') ||
    trimmed.includes('/')
  ) {
    return trimmed;
  }
  return '';
}

/**
 * Decode a Go pc-value table (pctab) entry at `off` for the function starting at
 * `entryPc`. Mirrors debug/gosym.LineTable.step/pcvalue:
 *   uvdelta = uvarint; if uvdelta&1 != 0 -> ^(uvdelta>>1) else uvdelta>>1
 *   pcdelta = uvarint * quantum
 * Returns the value in effect at the first pc range (the function entry), or -1.
 */
function decodePcValueAtEntry(
  bytes: Uint8Array,
  pctabBase: number,
  off: number,
  limit: number,
  quantum: number,
): number {
  if (off <= 0) return -1;
  let cursor = pctabBase + off;
  if (cursor < pctabBase || cursor >= limit) return -1;

  let val = -1;
  let steps = 0;
  while (cursor < limit && steps < 256) {
    steps++;
    const vd = readUvarint(bytes, cursor, limit);
    if (!vd) break;
    if (vd.value === 0 && steps > 1) break;
    cursor = vd.next;
    val += zigzagDecode(vd.value);
    const pd = readUvarint(bytes, cursor, limit);
    if (!pd) break;
    cursor = pd.next;
    // pcdelta is in units of quantum; we only need the first range's value.
    if (pd.value > 0 || quantum > 0) {
      return val;
    }
  }
  return val;
}

/**
 * Decode the full line-number range for a function from its pcln pctab.
 */
function decodePcTableLineRange(
  bytes: Uint8Array,
  pctabBase: number,
  pclnOff: number,
  limit: number,
  quantum: number,
): { lineStart: number; lineEnd: number } {
  if (pclnOff <= 0) return { lineStart: 0, lineEnd: 0 };
  let cursor = pctabBase + pclnOff;
  if (cursor < pctabBase || cursor >= limit) return { lineStart: 0, lineEnd: 0 };

  let val = -1;
  let lineStart = 0;
  let lineEnd = 0;
  let steps = 0;
  while (cursor < limit && steps < 4096) {
    steps++;
    const vd = readUvarint(bytes, cursor, limit);
    if (!vd) break;
    if (vd.value === 0 && steps > 1) break;
    cursor = vd.next;
    val += zigzagDecode(vd.value);
    const pd = readUvarint(bytes, cursor, limit);
    if (!pd) break;
    cursor = pd.next;
    if (val > 0 && val < 2_000_000) {
      if (lineStart === 0 || val < lineStart) lineStart = val;
      if (val > lineEnd) lineEnd = val;
    }
    if (pd.value === 0) break;
  }
  return { lineStart, lineEnd };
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
    functionsWithSourceInfo: 0,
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
  const quantum = minLC > 0 ? minLC : 1;

  const readPtr = (pos: number): number => {
    if (ptrSize === 8) {
      return safeToNumber(view.getBigUint64(pos, le));
    }
    return view.getUint32(pos, le);
  };

  // pcHeader layout (Go 1.18/1.19 and Go 1.20+):
  // +0  magic (u32), +4 pad1, +5 pad2, +6 minLC, +7 ptrSize
  // +8  nfunc, nfiles, textStart, funcnameOffset, cuOffset,
  //     filetabOffset, pctabOffset, pclnOffset  (each ptrSize bytes)
  const p = ptrSize;
  const nfunc = readPtr(baseOffset + 8);
  const nfiles = readPtr(baseOffset + 8 + p);
  let textStart = readPtr(baseOffset + 8 + 2 * p);
  const rawTextStartFieldOff = baseOffset + 8 + 2 * p;
  let textStartRelocResolved = false;

  // Layer 1: Apply PIE relocation (R_AARCH64_RELATIVE / etc.) to pcHeader.textStart
  try {
    let fieldVaddr = 0;
    for (const s of elf.sections) {
      if (s.addr > 0 && rawTextStartFieldOff >= s.offset && rawTextStartFieldOff < s.offset + s.size) {
        fieldVaddr = s.addr + (rawTextStartFieldOff - s.offset);
        break;
      }
    }
    if (fieldVaddr === 0) {
      for (const ph of elf.programHeaders) {
        if (ph.type === PT_LOAD && rawTextStartFieldOff >= ph.offset && rawTextStartFieldOff < ph.offset + ph.filesz) {
          fieldVaddr = ph.vaddr + (rawTextStartFieldOff - ph.offset);
          break;
        }
      }
    }
    if (fieldVaddr > 0) {
      const reloc = buildPieRelocMap(elf);
      const relocated = reloc.map.get(fieldVaddr);
      if (relocated !== undefined && relocated > 0) {
        textStart = relocated;
        textStartRelocResolved = true;
      }
    }
  } catch {
    // Non-fatal: fall through to dynsym / prologue validation
  }
  const funcnameOffset = readPtr(baseOffset + 8 + 3 * p);
  const cuOffset = readPtr(baseOffset + 8 + 4 * p);
  const filetabOffset = readPtr(baseOffset + 8 + 5 * p);
  const pctabOffset = readPtr(baseOffset + 8 + 6 * p);
  const pclnOffset = readPtr(baseOffset + 8 + 7 * p);

  if (textStart === 0) {
    const textSec = elf.sectionByName.get('.text');
    if (textSec && textSec.addr > 0) {
      textStart = textSec.addr;
    }
  }

  const funcnameBase = baseOffset + funcnameOffset;
  const cuBase = baseOffset + cuOffset;
  const filetabBase = baseOffset + filetabOffset;
  const pctabBase = baseOffset + pctabOffset;
  const pclnBase = baseOffset + pclnOffset;
  const tableEnd = Math.min(bytes.length, baseOffset + tableSize);

  // Layer 2: Authoritative .dynsym cross-check (exact Go symbol match -> dynsym.addr - entryOff)
  let textStartFromDynsym = false;
  if (nfunc > 0 && pclnBase < tableEnd && funcnameBase < tableEnd) {
    const dyns = parseElfSymTable(elf, SHT_DYNSYM, 'dynsym', undefined, {
      includeAllTypes: false,
    });
    const dynByName = new Map<string, number>();
    for (const d of dyns) {
      if (d.fullName && d.address > 0 && d.elfType === 2) {
        dynByName.set(d.fullName, d.address);
      }
    }
    if (dynByName.size > 0) {
      const deltaVotes = new Map<number, number>();
      const checkLimit = Math.min(nfunc, 20_000);
      for (let i = 0; i < checkLimit; i++) {
        const ftPos = pclnBase + i * 8;
        if (ftPos + 8 > tableEnd) break;
        const entryOff = view.getUint32(ftPos, le);
        const funcOff = view.getUint32(ftPos + 4, le);
        const funcDataPos = pclnBase + funcOff;
        if (funcDataPos + 8 > tableEnd) continue;
        const nameOff = view.getInt32(funcDataPos + 4, le);
        if (nameOff < 0 || funcnameBase + nameOff >= tableEnd) continue;
        const name = readCString(bytes, funcnameBase + nameOff, 256);
        const dynAddr = dynByName.get(name);
        if (dynAddr !== undefined && dynAddr > entryOff) {
          const candBase = dynAddr - entryOff;
          if (candBase > 0 && candBase % 4 === 0) {
            deltaVotes.set(candBase, (deltaVotes.get(candBase) ?? 0) + 1);
          }
        }
      }
      let topBase = 0;
      let topVotes = 0;
      for (const [base, votes] of deltaVotes.entries()) {
        if (votes > topVotes) {
          topVotes = votes;
          topBase = base;
        }
      }
      if (topBase > 0 && topVotes >= 1) {
        textStart = topBase;
        textStartFromDynsym = true;
      }
    }
  }

  // Layer 3: Improved ARM64 prologue & function-boundary verification
  // Only emits a warning if pcHeader was neither relocated cleanly nor confirmed by dynsym,
  // or if heuristic calibration genuinely had to override a mismatched textStart.
  if (!textStartFromDynsym) {
    const sampleEntries: Array<{ off: number; size: number }> = [];
    const scanMax = Math.min(nfunc, 2000);
    for (let i = 0; i < scanMax && sampleEntries.length < 96; i++) {
      const ftPos = pclnBase + i * 8;
      if (ftPos + 12 > tableEnd) break;
      const off = view.getUint32(ftPos, le);
      const nextOff = view.getUint32(ftPos + 8, le);
      const sz = nextOff > off ? nextOff - off : 0;
      // Prefer non-leaf functions (>= 32B) so prologue checks aren't skewed by tiny atomic stubs
      if (sz >= 32) {
        sampleEntries.push({ off, size: sz });
      }
    }
    if (sampleEntries.length === 0) {
      for (let i = 0; i < Math.min(nfunc, 64); i++) {
        const ftPos = pclnBase + i * 8;
        if (ftPos + 8 > tableEnd) break;
        sampleEntries.push({ off: view.getUint32(ftPos, le), size: 0 });
      }
    }

    const isGoPrologueWord = (w: number): boolean => {
      // LDR X16/X17, [X28, #imm] (stackguard0 load)
      if ((w & 0xffc003fe) === 0xf9400390) return true;
      // SUB X16/X17, SP, #imm or SUB SP, SP, #imm
      if ((w & 0xff0003fe) === 0xd10003f0 || (w & 0xff0003ff) === 0xd10003ff) return true;
      // STR X30, [SP, #-imm]! (pre-indexed frame save)
      if ((w & 0xffc00fff) === 0xf8000ffe) return true;
      // STP X29, X30, [SP, #-imm]!
      if ((w & 0xffc07fff) === 0xa9807bfd) return true;
      // BTI / PACIBSP / AUTIBSP hints
      if ((w & 0xfffff01f) === 0xd503201f) return true;
      // MOV X16, SP / MOV X29, SP / CMP SP, X16
      if (w === 0x910003f0 || w === 0x910003fd || w === 0xeb1003ff) return true;
      return false;
    };

    const scoreCandidate = (candTextStart: number): { score: number; matches: number; udfHits: number } => {
      let score = 0;
      let matches = 0;
      let udfHits = 0;
      for (const ent of sampleEntries) {
        const va = candTextStart + ent.off;
        if (va <= 0 || va % 4 !== 0) continue;
        let inExec = false;
        for (const ph of elf.programHeaders) {
          if (ph.type === PT_LOAD && (ph.flags & 0x1) !== 0 && va >= ph.vaddr && va < ph.vaddr + ph.filesz) {
            inExec = true;
            break;
          }
        }
        if (!inExec) continue;
        const fOff = vaddrToOffset(va, elf.programHeaders, elf.sections);
        if (fOff === null || fOff < 0 || fOff + 8 > bytes.length) continue;
        const w0 = view.getUint32(fOff, le) >>> 0;
        const prevW = fOff >= 4 ? view.getUint32(fOff - 4, le) >>> 0 : -1;
        if (w0 === 0) {
          udfHits++;
          score -= 4;
          continue;
        }
        const hasPrologue = isGoPrologueWord(w0);
        const hasBoundary = prevW === 0 || prevW === 0xd65f03c0; // preceded by UDF #0 padding or RET
        if (hasPrologue) {
          matches++;
          score += 3;
        }
        if (hasBoundary) {
          if (!hasPrologue) matches++;
          score += 2;
        }
        if (va % 16 === 0) score += 1;
      }
      return { score, matches, udfHits };
    };

    const deltaSet = new Set<number>([0, -0x100, 0x100]);
    const textSec = elf.sectionByName.get('.text');
    if (textSec && textSec.addr > 0) {
      deltaSet.add(textSec.addr - textStart);
    }
    for (const ph of elf.programHeaders) {
      if (ph.type === PT_LOAD && (ph.flags & 0x1) !== 0 && ph.vaddr > 0) {
        deltaSet.add(ph.vaddr - textStart);
      }
    }

    let bestDelta = 0;
    let best = scoreCandidate(textStart);
    for (const d of deltaSet) {
      if (d === 0) continue;
      const cand = textStart + d;
      if (cand <= 0) continue;
      const res = scoreCandidate(cand);
      if (res.score > best.score + 4 || (best.udfHits > 0 && res.udfHits === 0 && res.matches > best.matches)) {
        best = res;
        bestDelta = d;
      }
    }

    if (bestDelta !== 0) {
      textStart += bestDelta;
      const sign = bestDelta >= 0 ? '+' : '-';
      warnings.push(
        `textStart dikalibrasi sebesar ${sign}0x${Math.abs(bestDelta).toString(16)} (${bestDelta} byte); match prolog/batas: ${best.matches}/${sampleEntries.length}, udf0: ${best.udfHits}.`,
      );
    } else if (!textStartRelocResolved && sampleEntries.length > 0 && best.matches === 0) {
      warnings.push(
        'Kalibrasi textStart tidak menemukan kecocokan prolog Go yang meyakinkan; nilai asli pcHeader dipertahankan.',
      );
    }
  }

    const canReadFileLine =
    cuOffset > 0 &&
    filetabOffset > 0 &&
    pctabOffset > 0 &&
    cuBase < tableEnd &&
    filetabBase < tableEnd &&
    pctabBase < tableEnd &&
    pclnBase < tableEnd;

  const entryStride = 8;
  const entries: GopclntabSymbolEntry[] = [];
  const maxEntries = Math.min(nfunc, 500_000);
  let functionsWithSourceInfo = 0;

  if (nfunc > maxEntries) {
    warnings.push(`nfunc sangat besar (${nfunc}); dibatasi ke ${maxEntries} entri.`);
  }

  // Go 1.20+ _func layout (44 bytes):
  // +0  entryOff (uint32)
  // +4  nameOff  (int32)
  // +8  args     (int32)
  // +12 deferreturn (uint32)
  // +16 pcsp     (uint32)
  // +20 pcfile   (uint32)
  // +24 pcln     (uint32)
  // +28 npcdata  (uint32)
  // +32 cuOffset (uint32)
  // +36 startLine (int32)
  for (let i = 0; i < maxEntries; i++) {
    const ftPos = pclnBase + i * entryStride;
    if (ftPos + 16 > tableEnd) break;

    const entryOff = view.getUint32(ftPos, le);
    const funcOff = view.getUint32(ftPos + 4, le);
    const nextEntryOff = view.getUint32(ftPos + 8, le);

    const funcDataPos = pclnBase + funcOff;
    if (funcDataPos + 8 > tableEnd) continue;

    const _funcEntryOff = view.getUint32(funcDataPos, le);
    const nameOff = view.getInt32(funcDataPos + 4, le);

    let fullName = '';
    if (nameOff >= 0 && funcnameBase + nameOff < tableEnd) {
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

    let sourceFile = '';
    let lineStart = 0;
    let lineEnd = 0;

    if (canReadFileLine && funcDataPos + 40 <= tableEnd) {
      try {
        const pcfileOff = view.getUint32(funcDataPos + 20, le);
        const pclnFieldOff = view.getUint32(funcDataPos + 24, le);
        const funcCuIdx = view.getUint32(funcDataPos + 32, le);
        const startLine = view.getInt32(funcDataPos + 36, le);

        // functab -> _func -> pcfile pctab -> cutab[cuOffset + val] -> filetab[offset]
        const fileIdx = decodePcValueAtEntry(
          bytes,
          pctabBase,
          pcfileOff,
          tableEnd,
          quantum,
        );
        if (fileIdx >= 0) {
          const cutabPos = cuBase + (funcCuIdx + fileIdx) * 4;
          if (cutabPos >= cuBase && cutabPos + 4 <= tableEnd) {
            const fileNameOff = view.getUint32(cutabPos, le);
            if (
              fileNameOff !== 0xffffffff &&
              filetabBase + fileNameOff < tableEnd
            ) {
              const rawPath = readCString(bytes, filetabBase + fileNameOff, 260);
              sourceFile = sanitizeSourcePath(rawPath);
            }
          }
        }

        const lr = decodePcTableLineRange(
          bytes,
          pctabBase,
          pclnFieldOff,
          tableEnd,
          quantum,
        );
        lineStart = lr.lineStart || (startLine > 0 ? startLine : 0);
        lineEnd = lr.lineEnd || lineStart;

        if (sourceFile || lineStart > 0) {
          functionsWithSourceInfo++;
        }
      } catch {
        sourceFile = '';
        lineStart = 0;
        lineEnd = 0;
      }
    }

    const { pkgName, funcName } = splitGoSymbolName(fullName);
    entries.push({
      entryAddr,
      endAddr,
      fullName,
      pkgName,
      funcName,
      sourceFile,
      lineStart,
      lineEnd,
    });
  }

  console.debug('[gopclntab]', {
    goFormat,
    magic: `0x${magic.toString(16).padStart(8, '0')}`,
    source,
    offset: `0x${baseOffset.toString(16)}`,
    textStart: `0x${textStart.toString(16)}`,
    nfunc,
    nfiles,
    funcnameOffset: `0x${funcnameOffset.toString(16)}`,
    cuOffset: `0x${cuOffset.toString(16)}`,
    filetabOffset: `0x${filetabOffset.toString(16)}`,
    pctabOffset: `0x${pctabOffset.toString(16)}`,
    pclnOffset: `0x${pclnOffset.toString(16)}`,
    functionsWithSourceInfo,
  });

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
    functionsWithSourceInfo,
  };

  return { meta, entries, warnings };
}
