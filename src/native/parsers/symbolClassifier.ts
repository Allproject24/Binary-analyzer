import type { ElfProgramHeader, SymbolKind, UnifiedSymbol } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { PT_LOAD, findSectionByVaddr, readCString, vaddrToOffset } from '../../core/elf';

export const PF_X = 0x1;
export const PF_W = 0x2;
export const PF_R = 0x4;

export const EM_AARCH64 = 183;

const STT_NOTYPE = 0;
const STT_OBJECT = 1;
const STT_FUNC = 2;
const STT_SECTION = 3;
const STT_FILE = 4;
const STT_COMMON = 5;
const STT_TLS = 6;
const STT_GNU_IFUNC = 10;

export interface SymbolClassificationCounts {
  func: number;
  data: number;
  impor: number;
  meta: number;
  invalidFunc: number;
  sttFuncCount: number;
  dataSkippedDisasm: number;
  fallbackRejected: number;
}

export interface ExecSegment {
  vaddr: number;
  endVaddr: number;
  filesz: number;
  memsz: number;
  offset: number;
  flags: number;
}

export function getExecSegments(programHeaders: ElfProgramHeader[]): ExecSegment[] {
  const out: ExecSegment[] = [];
  for (const ph of programHeaders) {
    if (ph.type === PT_LOAD && (ph.flags & PF_X) !== 0 && ph.memsz > 0) {
      out.push({
        vaddr: ph.vaddr,
        endVaddr: ph.vaddr + ph.memsz,
        filesz: ph.filesz,
        memsz: ph.memsz,
        offset: ph.offset,
        flags: ph.flags,
      });
    }
  }
  return out;
}

export function findPtLoadSegment(
  addr: number,
  programHeaders: ElfProgramHeader[],
): ElfProgramHeader | null {
  for (const ph of programHeaders) {
    if (ph.type !== PT_LOAD) continue;
    if (addr >= ph.vaddr && addr < ph.vaddr + ph.memsz) {
      return ph;
    }
  }
  return null;
}

export function isAddrInExecSegment(
  addr: number,
  programHeaders: ElfProgramHeader[],
): boolean {
  for (const ph of programHeaders) {
    if (ph.type === PT_LOAD && (ph.flags & PF_X) !== 0) {
      if (addr >= ph.vaddr && addr < ph.vaddr + ph.memsz) return true;
    }
  }
  return false;
}

export function isAddrAlignedForArch(addr: number, eMachine: number): boolean {
  if (eMachine === EM_AARCH64) return addr % 4 === 0;
  return addr % 4 === 0;
}

export function formatSegmentFlags(flags: number): string {
  const parts: string[] = [];
  if ((flags & PF_R) !== 0) parts.push('PF_R');
  if ((flags & PF_W) !== 0) parts.push('PF_W');
  if ((flags & PF_X) !== 0) parts.push('PF_X');
  return parts.length > 0 ? parts.join('|') : '0';
}

const DATA_MANGLING_PREFIX_RE =
  /^(?:_ZTS|_ZTI|_ZTV|_ZTT|_ZGV|_ZTC|_ZThn|_ZTv|__llvm_|_ZNSt6__ndk1|_ZNSt3__1)/;

export function hasDataManglingPrefix(name: string): boolean {
  return DATA_MANGLING_PREFIX_RE.test(name);
}

/**
 * Decoder ringan Itanium C++ ABI untuk menghasilkan hint nama ter-demangle
 * tanpa ketergantungan library eksternal.
 */
function decodeItaniumNameFragment(raw: string): string {
  const parts: string[] = [];
  let i = 0;
  const s = raw.replace(/^_+/, '');

  const readLenName = (): string | null => {
    let digits = '';
    while (i < s.length && s[i] >= '0' && s[i] <= '9') {
      digits += s[i];
      i++;
    }
    if (!digits) return null;
    const len = Number.parseInt(digits, 10);
    if (!Number.isFinite(len) || len <= 0 || i + len > s.length) return null;
    const name = s.slice(i, i + len);
    i += len;
    return name;
  };

  if (s.startsWith('St')) {
    parts.push('std');
    i = 2;
    const next = readLenName();
    if (next) parts.push(next);
  } else if (s.startsWith('N')) {
    i = 1;
    let guard = 0;
    while (i < s.length && s[i] !== 'E' && guard < 12) {
      guard++;
      if (s.startsWith('St', i)) {
        parts.push('std');
        i += 2;
        continue;
      }
      const seg = readLenName();
      if (!seg) break;
      if (seg === '__ndk1' || seg === '__1') continue;
      parts.push(seg);
    }
  } else {
    const first = readLenName();
    if (first) parts.push(first);
  }

  return parts.join('::');
}

export function demangleHintCpp(name: string): string {
  if (!name) return '';
  if (name.startsWith('_ZTS')) {
    const inner = decodeItaniumNameFragment(name.slice(4));
    return inner ? `typeinfo name for ${inner}` : `typeinfo name (${name.slice(4)})`;
  }
  if (name.startsWith('_ZTI')) {
    const inner = decodeItaniumNameFragment(name.slice(4));
    return inner ? `typeinfo for ${inner}` : `typeinfo (${name.slice(4)})`;
  }
  if (name.startsWith('_ZTV')) {
    const inner = decodeItaniumNameFragment(name.slice(4));
    return inner ? `vtable for ${inner}` : `vtable (${name.slice(4)})`;
  }
  if (name.startsWith('_ZTT')) {
    const inner = decodeItaniumNameFragment(name.slice(4));
    return inner ? `VTT for ${inner}` : `VTT (${name.slice(4)})`;
  }
  if (name.startsWith('_ZGV')) {
    const inner = decodeItaniumNameFragment(name.slice(4));
    return inner ? `guard variable for ${inner}` : `guard variable (${name.slice(4)})`;
  }
  if (name.startsWith('_ZTC')) {
    const inner = decodeItaniumNameFragment(name.slice(4));
    return inner ? `construction vtable for ${inner}` : `construction vtable (${name.slice(4)})`;
  }
  if (name.startsWith('_ZThn') || name.startsWith('_ZTv')) {
    return 'C++ virtual/non-virtual thunk';
  }
  if (name.startsWith('__llvm_')) {
    return 'LLVM compiler metadata';
  }
  if (name.startsWith('_ZN')) {
    const inner = decodeItaniumNameFragment(name.slice(2));
    if (inner) return inner;
  }
  return '';
}

function isPrintableByte(b: number): boolean {
  return b >= 0x20 && b <= 0x7e;
}

export function bytesToHexPreview(bytes: Uint8Array, start: number, len: number): string {
  const end = Math.min(bytes.length, start + len);
  const parts: string[] = [];
  for (let i = Math.max(0, start); i < end; i++) {
    parts.push(bytes[i].toString(16).padStart(2, '0').toUpperCase());
  }
  return parts.join(' ');
}

export interface DataPreviewResult {
  ascii: string;
  hex: string;
  isAscii: boolean;
  neighbors: string[];
  fileOffset: number;
}

export function extractSymbolDataPreview(
  elf: ParsedElfFile,
  vaddr: number,
  size: number,
  maxBytes = 64,
  symName = '',
): DataPreviewResult {
  const off = vaddrToOffset(vaddr, elf.programHeaders, elf.sections);
  if (off === null || off < 0 || off >= elf.bytes.length) {
    return { ascii: '', hex: '', isAscii: false, neighbors: [], fileOffset: -1 };
  }

  const readLen = Math.min(Math.max(size > 0 ? size : maxBytes, 16), maxBytes, elf.bytes.length - off);
  const hex = bytesToHexPreview(elf.bytes, off, readLen);

  // Special handling for _ZTS* typeinfo name strings
  if (symName.startsWith('_ZTS')) {
    const ztsStr = readCString(elf.bytes, off, 128);
    if (ztsStr && ztsStr.length >= 2) {
      const neighbors = readNeighborStrings(elf.bytes, off, ztsStr.length);
      return { ascii: ztsStr, hex, isAscii: true, neighbors, fileOffset: off };
    }
  }

  // Check leading printable ASCII run
  let asciiRun = '';
  for (let i = 0; i < Math.min(120, elf.bytes.length - off); i++) {
    const b = elf.bytes[off + i];
    if (b === 0) break;
    if (!isPrintableByte(b)) {
      asciiRun = '';
      break;
    }
    asciiRun += String.fromCharCode(b);
  }

  if (asciiRun.length >= 4) {
    const neighbors = readNeighborStrings(elf.bytes, off, asciiRun.length);
    return { ascii: asciiRun, hex, isAscii: true, neighbors, fileOffset: off };
  }

  return { ascii: '', hex, isAscii: false, neighbors: [], fileOffset: off };
}

function readNeighborStrings(bytes: Uint8Array, offset: number, len: number): string[] {
  const out: string[] = [];
  let pos = offset + len + 1;
  let guard = 0;
  while (pos < bytes.length && out.length < 3 && guard < 256) {
    guard++;
    while (pos < bytes.length && bytes[pos] === 0) pos++;
    if (pos >= bytes.length) break;
    const s = readCString(bytes, pos, 96);
    if (!s || s.length < 3) break;
    let printable = true;
    for (let i = 0; i < s.length; i++) {
      if (!isPrintableByte(s.charCodeAt(i))) {
        printable = false;
        break;
      }
    }
    if (printable) {
      out.push(s);
    }
    pos += s.length + 1;
  }
  return out;
}

export function classifyNativeSymbolKind(
  elf: ParsedElfFile,
  sym: UnifiedSymbol,
): { kind: SymbolKind; reason: string } {
  if (sym.shndx === 0 || sym.address === 0) {
    return { kind: 'IMPOR', reason: 'SHN_UNDEF / alamat 0' };
  }

  const elfType = sym.elfType;
  if (elfType === STT_OBJECT) {
    return { kind: 'DATA', reason: 'STT_OBJECT' };
  }
  if (
    elfType === STT_SECTION ||
    elfType === STT_FILE ||
    elfType === STT_COMMON ||
    elfType === STT_TLS
  ) {
    return { kind: 'META', reason: sym.elfTypeName || `STT_${elfType}` };
  }

  const inExec = isAddrInExecSegment(sym.address, elf.programHeaders);
  const aligned = isAddrAlignedForArch(sym.address, elf.header.eMachine);
  const hasDataPrefix = hasDataManglingPrefix(sym.fullName);

  // Prefix hint mangling C++
  if (hasDataPrefix) {
    if (elfType === STT_FUNC && inExec && aligned) {
      return { kind: 'FUNC', reason: 'STT_FUNC di PF_X & 4-byte aligned (method C++ valid)' };
    }
    return {
      kind: 'DATA',
      reason: `prefix mangling/metadata C++ (${sym.fullName.slice(0, 12)})`,
    };
  }

  // STT_FUNC / STT_GNU_IFUNC
  if (elfType === STT_FUNC || elfType === STT_GNU_IFUNC) {
    if (inExec && aligned) {
      return { kind: 'FUNC', reason: sym.elfTypeName || 'STT_FUNC' };
    }
    const reasons: string[] = [];
    if (!inExec) reasons.push('alamat di luar segmen PT_LOAD PF_X');
    if (!aligned) reasons.push('alamat tidak 4-byte aligned');
    return { kind: 'INVALID_FUNC', reason: reasons.join(', ') };
  }

  // STT_NOTYPE atau simbol sintetis (plt/unwind/bl-target)
  if (sym.source === 'plt' || sym.source === 'unwind' || sym.source === 'bl-target') {
    if (inExec && aligned) {
      return { kind: 'FUNC', reason: `${sym.source} di PF_X & aligned` };
    }
    const reasons: string[] = [];
    if (!inExec) reasons.push('di luar PF_X');
    if (!aligned) reasons.push('non-aligned');
    return { kind: 'INVALID_FUNC', reason: `${sym.source}: ${reasons.join(', ')}` };
  }

  if (elfType === STT_NOTYPE || elfType === undefined) {
    if (inExec && aligned && !hasDataPrefix) {
      return { kind: 'FUNC', reason: 'STT_NOTYPE di PF_X & 4-byte aligned' };
    }
    return {
      kind: 'DATA',
      reason: !inExec
        ? 'STT_NOTYPE di luar segmen PF_X'
        : !aligned
          ? 'STT_NOTYPE non-4-byte-aligned'
          : 'STT_NOTYPE data',
    };
  }

  return { kind: 'META', reason: sym.elfTypeName || `STT_${elfType}` };
}

export function guardDisasmAddress(
  elf: ParsedElfFile,
  addr: number,
  sym?: UnifiedSymbol,
): { ok: true } | { ok: false; reason: string } {
  if (sym && sym.kind && sym.kind !== 'FUNC') {
    return {
      ok: false,
      reason: `Simbol ${sym.fullName} berklasifikasi ${sym.kind} (${sym.kindReason || 'bukan fungsi valid'}); disassembly ditolak.`,
    };
  }
  if (!isAddrInExecSegment(addr, elf.programHeaders)) {
    return {
      ok: false,
      reason: `Alamat 0x${addr.toString(16)} berada di luar segmen executable (PT_LOAD dengan flag PF_X); disassembly ditolak.`,
    };
  }
  if (!isAddrAlignedForArch(addr, elf.header.eMachine)) {
    return {
      ok: false,
      reason: `Alamat 0x${addr.toString(16)} tidak 4-byte aligned untuk ${elf.header.eMachineName}; disassembly ditolak.`,
    };
  }
  return { ok: true };
}

export function classifyAndAnnotateNativeSymbols(
  elf: ParsedElfFile,
  symbols: UnifiedSymbol[],
  importsCount = 0,
): {
  counts: SymbolClassificationCounts;
  invalidFuncs: UnifiedSymbol[];
  dataSymbols: UnifiedSymbol[];
} {
  const counts: SymbolClassificationCounts = {
    func: 0,
    data: 0,
    impor: importsCount,
    meta: 0,
    invalidFunc: 0,
    sttFuncCount: 0,
    dataSkippedDisasm: 0,
    fallbackRejected: 0,
  };
  const invalidFuncs: UnifiedSymbol[] = [];
  const dataSymbols: UnifiedSymbol[] = [];

  for (const sym of symbols) {
    if (sym.elfType === STT_FUNC || sym.elfType === STT_GNU_IFUNC) {
      counts.sttFuncCount++;
    }

    const cls = classifyNativeSymbolKind(elf, sym);
    sym.kind = cls.kind;
    sym.kindReason = cls.reason;

    const sec = findSectionByVaddr(sym.address, elf.sections);
    const ph = findPtLoadSegment(sym.address, elf.programHeaders);
    sym.sectionName = sec?.name || (ph ? `PT_LOAD[${ph.index}]` : '-');
    sym.sectionFlags = ph ? formatSegmentFlags(ph.flags) : '-';

    const off = vaddrToOffset(sym.address, elf.programHeaders, elf.sections);
    sym.fileOffset = off !== null ? off : -1;

    const hint = demangleHintCpp(sym.fullName);
    if (hint) sym.demangledHint = hint;

    if (cls.kind === 'FUNC') {
      counts.func++;
    } else if (cls.kind === 'DATA') {
      counts.data++;
      counts.dataSkippedDisasm++;
      sym.insnCount = 0;
      const prev = extractSymbolDataPreview(elf, sym.address, sym.size, 64, sym.fullName);
      sym.preview = prev.isAscii ? prev.ascii : prev.hex.slice(0, 48);
      sym.previewIsAscii = prev.isAscii;
      dataSymbols.push(sym);
    } else if (cls.kind === 'IMPOR') {
      counts.impor++;
      sym.insnCount = 0;
    } else if (cls.kind === 'INVALID_FUNC') {
      counts.invalidFunc++;
      counts.fallbackRejected++;
      sym.insnCount = 0;
      invalidFuncs.push(sym);
    } else {
      counts.meta++;
      sym.insnCount = 0;
    }
  }

  return { counts, invalidFuncs, dataSymbols };
}
