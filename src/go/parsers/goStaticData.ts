import type { ParsedElfFile } from '../../core/elf';
import type { UnifiedSymbol } from '../../core/types/elf';
import {
  SHT_DYNSYM,
  SHT_SYMTAB,
  findSectionByVaddr,
  isVaddrInPtLoad,
  safeToNumber,
  vaddrToOffset,
} from '../../core/elf';
import { parseElfSymTable } from '../../core/elf/symbolBase';
import { classifyGoPackageTier } from '../export/goDisasmPriority';
import type {
  GoDataSectionInfo,
  GoGlobalDataWindow,
  GoModuleDep,
  GoSliceDerefInfo,
  GoStaticDataSummary,
} from '../types';

const TARGET_DATA_SECTIONS = new Set([
  '.rodata',
  '.data',
  '.data.rel.ro',
  '.noptrdata',
  '.bss',
  '.noptrbss',
]);

const DUMPABLE_SECTIONS = new Set([
  '.rodata',
  '.data',
  '.data.rel.ro',
  '.noptrdata',
]);

const MAX_WINDOW_BYTES = 256;
const MAX_SLICE_DEREF_BYTES = 4096;
const MAX_SECTION_DUMP_BYTES = 64 * 1024;
const MAX_SYMBOL_WINDOWS = 240;
const MAX_SCAN_INSNS_PER_FUNC = 600;

function bytesToHexAscii(slice: Uint8Array): { hexPreview: string; asciiPreview: string } {
  const hexParts: string[] = [];
  const asciiParts: string[] = [];
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i];
    hexParts.push(b.toString(16).padStart(2, '0'));
    asciiParts.push(b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.');
  }
  return {
    hexPreview: hexParts.join(' '),
    asciiPreview: asciiParts.join(''),
  };
}

/**
 * Fast raw ARM64 decoder for ADRP+ADD, ADR, and PC-relative LDR literal targets
 * inside Tier 1 Go functions so stripped binaries still yield bounded byte windows
 * for referenced .rodata/.data addresses.
 */
function scanTier1DataRefs(
  elf: ParsedElfFile,
  tier1Symbols: UnifiedSymbol[],
): Map<number, Set<string>> {
  const refs = new Map<number, Set<string>>();
  const { bytes, view, programHeaders, sections, header } = elf;
  const le = header.littleEndian;

  const record = (vaddr: number, fnName: string) => {
    if (vaddr <= 0) return;
    const sec = findSectionByVaddr(vaddr, sections);
    if (!sec || !TARGET_DATA_SECTIONS.has(sec.name)) return;
    let set = refs.get(vaddr);
    if (!set) {
      if (refs.size >= 4000) return;
      set = new Set();
      refs.set(vaddr, set);
    }
    if (set.size < 8) set.add(fnName);
  };

  for (const sym of tier1Symbols) {
    if (sym.size < 4 || sym.address <= 0 || sym.address % 4 !== 0) continue;
    const fileOff = vaddrToOffset(sym.address, programHeaders, sections);
    if (fileOff === null || fileOff < 0 || fileOff + 4 > bytes.length) continue;

    const insnCount = Math.min(
      Math.floor(sym.size / 4),
      MAX_SCAN_INSNS_PER_FUNC,
      Math.floor((bytes.length - fileOff) / 4),
    );
    const adrpPage = new Float64Array(32).fill(-1);
    const adrpIdx = new Int32Array(32).fill(-1);

    for (let i = 0; i < insnCount; i++) {
      const insn = view.getUint32(fileOff + i * 4, le) >>> 0;
      const pc = sym.address + i * 4;

      // ADRP Xd, #imm (op=1, [28:24]=10000)
      if ((insn & 0x9f000000) === 0x90000000) {
        const rd = insn & 0x1f;
        const immlo = (insn >>> 29) & 0x3;
        const immhi = (insn >>> 5) & 0x7ffff;
        let imm = (immhi << 2) | immlo;
        if (imm & 0x100000) imm -= 0x200000;
        const page = Math.floor(pc / 4096) * 4096 + imm * 4096;
        if (rd < 31 && page > 0) {
          adrpPage[rd] = page;
          adrpIdx[rd] = i;
        }
        continue;
      }

      // ADR Xd, #imm (op=0, [28:24]=10000)
      if ((insn & 0x9f000000) === 0x10000000) {
        const immlo = (insn >>> 29) & 0x3;
        const immhi = (insn >>> 5) & 0x7ffff;
        let imm = (immhi << 2) | immlo;
        if (imm & 0x100000) imm -= 0x200000;
        const target = pc + imm;
        if (target > 0) record(target, sym.fullName);
        continue;
      }

      // ADD (immediate, 64-bit): [31:22]=1001000100
      if ((insn & 0xffc00000) === 0x91000000) {
        const rd = insn & 0x1f;
        const rn = (insn >>> 5) & 0x1f;
        const shift = (insn >>> 22) & 0x1;
        const imm12 = (insn >>> 10) & 0xfff;
        if (rn < 31 && adrpPage[rn] >= 0 && i - adrpIdx[rn] <= 12) {
          const target = adrpPage[rn] + (imm12 << (shift ? 12 : 0));
          record(target, sym.fullName);
        }
        if (rd < 31 && rd !== rn) {
          adrpPage[rd] = -1;
        }
        continue;
      }

      // LDR (literal, 64-bit or 32-bit): [30:24]=011000? / 0011000?
      if ((insn & 0xbf000000) === 0x18000000) {
        let imm19 = (insn >>> 5) & 0x7ffff;
        if (imm19 & 0x40000) imm19 -= 0x80000;
        const target = pc + imm19 * 4;
        if (target > 0) record(target, sym.fullName);
        continue;
      }

      // Clear ADRP tracking on branch calls
      if ((insn & 0xfc000000) === 0x94000000 || (insn & 0xfffffc1f) === 0xd63f0000) {
        adrpPage.fill(-1);
      }
    }
  }

  return refs;
}

/**
 * Extract lightweight metadata for .rodata/.data sections and bounded byte windows
 * (up to 256 bytes each, clamped to section bounds) for:
 *  - global data symbols referenced by Tier 1 functions (via ADRP+ADD / ADR / LDR)
 *  - STT_OBJECT global symbols from .symtab/.dynsym when present
 */
export function extractGoStaticData(
  elf: ParsedElfFile,
  symbols?: UnifiedSymbol[],
  mainPath = '',
  modules: GoModuleDep[] = [],
): GoStaticDataSummary {
  const sections: GoDataSectionInfo[] = elf.sections
    .filter((s) => TARGET_DATA_SECTIONS.has(s.name) && s.size > 0)
    .map((s) => ({
      name: s.name,
      vaddr: s.addr,
      size: s.size,
      offset: s.offset,
      flags: s.flags,
    }));

  if (sections.length === 0) {
    return {
      sections: [],
      symbols: [],
      symbolWindows: [],
      sliceDerefsCount: 0,
      largeArraysCount: 0,
      pointerDerefsCount: 0,
      validationFailures: {},
      note: 'Tidak ada section .rodata/.data yang ditemukan pada ELF.',
      warning: 'Tidak ada section .rodata/.data yang ditemukan pada ELF.',
    };
  }

  const tier1Syms = (symbols ?? []).filter(
    (s) => s.source === 'gopclntab' && classifyGoPackageTier(s.pkgName, mainPath, modules) === 1,
  );
  const tier1Refs = scanTier1DataRefs(elf, tier1Syms);

  // Also collect named STT_OBJECT symbols if present (non-stripped binaries)
  const dyns = parseElfSymTable(elf, SHT_DYNSYM, 'dynsym', undefined, {
    includeAllTypes: true,
  });
  const syms = parseElfSymTable(elf, SHT_SYMTAB, 'symtab', undefined, {
    includeAllTypes: true,
  });

  const nameByAddr = new Map<number, { name: string; size: number }>();
  const objCandidates: Array<{ address: number; name: string; size: number }> = [];
  const seenObj = new Set<number>();

  for (const s of [...syms, ...dyns]) {
    if (s.address <= 0 || s.elfType !== 1) continue;
    const sec = findSectionByVaddr(s.address, elf.sections);
    if (!sec || !TARGET_DATA_SECTIONS.has(sec.name)) continue;
    const sz = Math.max(0, s.endAddress - s.address);
    if (!nameByAddr.has(s.address)) {
      nameByAddr.set(s.address, { name: s.fullName, size: sz });
    }
    if (!seenObj.has(s.address)) {
      seenObj.add(s.address);
      objCandidates.push({ address: s.address, name: s.fullName, size: sz });
    }
  }

  // Merge Tier 1 references + named STT_OBJECT symbols
  const buildWindow = (
    vaddr: number,
    name: string,
    declaredSize: number,
    refBy?: string[],
  ): GoGlobalDataWindow | null => {
    const sec = findSectionByVaddr(vaddr, elf.sections);
    if (!sec) return null;
    const secEndVa = sec.addr + sec.size;
    const maxSecBytes = Math.max(0, secEndVa - vaddr);
    const desired = declaredSize > 0 ? Math.min(declaredSize, MAX_WINDOW_BYTES) : MAX_WINDOW_BYTES;
    const clampedLen = Math.min(desired, maxSecBytes, MAX_WINDOW_BYTES);
    const off = vaddrToOffset(vaddr, elf.programHeaders, elf.sections);

    if (
      off === null ||
      off < 0 ||
      off >= elf.bytes.length ||
      !DUMPABLE_SECTIONS.has(sec.name)
    ) {
      return {
        name,
        vaddr,
        size: declaredSize || clampedLen,
        section: sec.name,
        windowSize: 0,
        truncated: declaredSize > MAX_WINDOW_BYTES,
        hexPreview: '(nobits / tidak ada byte file)',
        asciiPreview: '',
        ...(refBy && refBy.length > 0 ? { referencedBy: refBy } : {}),
      };
    }

    const end = Math.min(elf.bytes.length, off + clampedLen);
    const rawSlice = elf.bytes.subarray(off, end);
    const { hexPreview, asciiPreview } = bytesToHexAscii(rawSlice);

    // Check for Go 64-bit SliceHeader { ptr uintptr, len int, cap int } (24 bytes)
    let sliceInfo: GoSliceDerefInfo | undefined;
    if (off + 24 <= elf.bytes.length && vaddr % 8 === 0) {
      const le = elf.header.littleEndian;
      const ptr = safeToNumber(elf.view.getBigUint64(off, le));
      const len = safeToNumber(elf.view.getBigUint64(off + 8, le));
      const cap = safeToNumber(elf.view.getBigUint64(off + 16, le));
      if (
        ptr > 0 &&
        len > 0 &&
        len <= 1_000_000 &&
        cap >= len &&
        cap <= 10_000_000 &&
        isVaddrInPtLoad(ptr, elf.programHeaders)
      ) {
        const targetSec = findSectionByVaddr(ptr, elf.sections);
        const targetOff = vaddrToOffset(ptr, elf.programHeaders, elf.sections);
        if (
          targetSec &&
          DUMPABLE_SECTIONS.has(targetSec.name) &&
          targetOff !== null &&
          targetOff >= 0 &&
          targetOff < elf.bytes.length
        ) {
          const targetMaxSec = Math.max(0, targetSec.addr + targetSec.size - ptr);
          const secUsed = sectionDumpedBytes.get(targetSec.name) ?? 0;
          const secAvail = Math.max(0, MAX_SECTION_DUMP_BYTES - secUsed);
          const derefLen = Math.min(len, MAX_SLICE_DEREF_BYTES, secAvail, targetMaxSec, elf.bytes.length - targetOff);
          if (derefLen > 0) {
            const targetBytes = elf.bytes.subarray(targetOff, targetOff + derefLen);
            let printable = 0;
            for (let k = 0; k < targetBytes.length; k++) {
              const b = targetBytes[k];
              if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) printable++;
            }
            const isPrintable = printable >= Math.ceil(targetBytes.length * 0.8);
            const deref = bytesToHexAscii(targetBytes);
            sectionDumpedBytes.set(targetSec.name, secUsed + derefLen);
            if (len > MAX_WINDOW_BYTES) largeArraysCount++;
            sliceInfo = {
              ptr,
              len,
              cap,
              dereferencedSize: derefLen,
              dereferencedHex: deref.hexPreview,
              ...(isPrintable ? { asciiPreview: deref.asciiPreview } : {}),
              truncated: len > derefLen,
              note: isPrintable ? 'slice of bytes/printable' : 'slice data (non-printable)',
            };
          }
        }
      }
    }

    // 1-level pointer dereference when not already decoded as a Go slice header
    let dereferencedHex: string | undefined;
    let dereferencedPtr: number | undefined;
    let dereferencedNote: string | undefined;
    if (!sliceInfo && off + 8 <= elf.bytes.length && vaddr % 8 === 0) {
      const ptr1 = safeToNumber(elf.view.getBigUint64(off, elf.header.littleEndian));
      if (ptr1 > 0 && isVaddrInPtLoad(ptr1, elf.programHeaders)) {
        const tSec = findSectionByVaddr(ptr1, elf.sections);
        const tOff = vaddrToOffset(ptr1, elf.programHeaders, elf.sections);
        if (tSec && DUMPABLE_SECTIONS.has(tSec.name) && tOff !== null && tOff >= 0 && tOff < elf.bytes.length) {
          const tMax = Math.max(0, tSec.addr + tSec.size - ptr1);
          const pLen = Math.min(MAX_WINDOW_BYTES, tMax, elf.bytes.length - tOff);
          if (pLen > 0) {
            dereferencedPtr = ptr1;
            dereferencedHex = bytesToHexAscii(elf.bytes.subarray(tOff, tOff + pLen)).hexPreview;
            dereferencedNote = `1-level ptr -> ${tSec.name} (${pLen}B)`;
            pointerDerefsCount++;
          }
        } else {
          bumpFail('out_of_segment');
        }
      } else if (ptr1 > 0) {
        bumpFail('invalid_ptr');
      }
    }

    return {
      name,
      vaddr,
      size: declaredSize || rawSlice.length,
      section: sec.name,
      windowSize: rawSlice.length,
      truncated: declaredSize > rawSlice.length || maxSecBytes > rawSlice.length,
      hexPreview,
      asciiPreview,
      ...(refBy && refBy.length > 0 ? { referencedBy: refBy } : {}),
      ...(sliceInfo ? { slice: sliceInfo } : {}),
      ...(dereferencedHex ? { dereferencedHex, dereferencedPtr, dereferencedNote } : {}),
    };
  };

  // Prioritize:
  //  1) Tier 1 refs that have named symbols matching crypto/protocol keywords
  //  2) Tier 1 refs in dumpable sections (.rodata/.data/.data.rel.ro/.noptrdata) sorted by ref count
  //  3) Remaining STT_OBJECT globals
  const rankedTier1 = Array.from(tier1Refs.entries()).sort((a, b) => {
    const sa = findSectionByVaddr(a[0], elf.sections)?.name ?? '';
    const sb = findSectionByVaddr(b[0], elf.sections)?.name ?? '';
    const da = DUMPABLE_SECTIONS.has(sa) ? 1 : 0;
    const db = DUMPABLE_SECTIONS.has(sb) ? 1 : 0;
    if (da !== db) return db - da;
    if (b[1].size !== a[1].size) return b[1].size - a[1].size;
    return a[0] - b[0];
  });

  const symbolWindows: GoGlobalDataWindow[] = [];
  const usedAddrs = new Set<number>();
  const sectionDumpedBytes = new Map<string, number>();
  const validationFailures: Record<string, number> = {};
  const bumpFail = (k: string) => { validationFailures[k] = (validationFailures[k] ?? 0) + 1; };
  let largeArraysCount = 0;
  let pointerDerefsCount = 0;

  for (const [addr, refSet] of rankedTier1) {
    if (symbolWindows.length >= MAX_SYMBOL_WINDOWS) break;
    const meta = nameByAddr.get(addr);
    const label = meta?.name || `data_${addr.toString(16)}`;
    const w = buildWindow(addr, label, meta?.size ?? 0, Array.from(refSet));
    if (w) {
      symbolWindows.push(w);
      usedAddrs.add(addr);
    }
  }

  for (const obj of objCandidates) {
    if (symbolWindows.length >= MAX_SYMBOL_WINDOWS) break;
    if (usedAddrs.has(obj.address)) continue;
    const w = buildWindow(obj.address, obj.name, obj.size);
    if (w) {
      symbolWindows.push(w);
      usedAddrs.add(obj.address);
    }
  }

  const note =
    symbolWindows.length > 0
      ? `${symbolWindows.length} window byte terbatas (maks ${MAX_WINDOW_BYTES}B/simbol, di-clamp ke batas section) dari referensi fungsi Tier 1 dan simbol global.`
      : 'Tidak ada simbol global atau referensi data Tier 1 yang terdeteksi di section .rodata/.data.';

  const sliceDerefsCount = symbolWindows.filter((w) => Boolean(w.slice)).length;
  return {
    sections,
    symbols: symbolWindows,
    symbolWindows,
    sliceDerefsCount,
    largeArraysCount,
    pointerDerefsCount,
    validationFailures,
    note,
  };
}
