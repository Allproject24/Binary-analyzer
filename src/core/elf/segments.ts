import type { ElfProgramHeader, ElfSection } from '../types/elf';
import { PT_LOAD, SHT_NOBITS, safeToNumber } from './header';

export function parseElfProgramHeaders(
  bytes: Uint8Array,
  view: DataView,
  littleEndian: boolean,
  ePhoff: number,
  ePhentsize: number,
  ePhnum: number,
  warnings: string[],
): ElfProgramHeader[] {
  const programHeaders: ElfProgramHeader[] = [];
  if (ePhoff > 0 && ePhentsize >= 56 && ePhnum > 0) {
    for (let i = 0; i < ePhnum; i++) {
      const off = ePhoff + i * ePhentsize;
      if (off + 56 > bytes.length) {
        warnings.push(`Program header #${i} berada di luar batas berkas.`);
        break;
      }
      programHeaders.push({
        index: i,
        type: view.getUint32(off, littleEndian),
        flags: view.getUint32(off + 4, littleEndian),
        offset: safeToNumber(view.getBigUint64(off + 8, littleEndian)),
        vaddr: safeToNumber(view.getBigUint64(off + 16, littleEndian)),
        paddr: safeToNumber(view.getBigUint64(off + 24, littleEndian)),
        filesz: safeToNumber(view.getBigUint64(off + 32, littleEndian)),
        memsz: safeToNumber(view.getBigUint64(off + 40, littleEndian)),
        align: safeToNumber(view.getBigUint64(off + 48, littleEndian)),
      });
    }
  }
  return programHeaders;
}

export function vaddrToOffset(
  vaddr: number,
  programHeaders: ElfProgramHeader[],
  sections: ElfSection[],
): number | null {
  for (const ph of programHeaders) {
    if (ph.type !== PT_LOAD) continue;
    if (vaddr >= ph.vaddr && vaddr < ph.vaddr + ph.filesz) {
      return ph.offset + (vaddr - ph.vaddr);
    }
  }
  for (const sec of sections) {
    if (sec.addr > 0 && sec.size > 0 && sec.type !== SHT_NOBITS) {
      if (vaddr >= sec.addr && vaddr < sec.addr + sec.size) {
        return sec.offset + (vaddr - sec.addr);
      }
    }
  }
  return null;
}

export function ptLoadOffset(
  vaddr: number,
  programHeaders: ElfProgramHeader[],
): { offset: number; remaining: number } | null {
  for (const ph of programHeaders) {
    if (ph.type !== PT_LOAD) continue;
    if (vaddr >= ph.vaddr && vaddr < ph.vaddr + ph.filesz) {
      return {
        offset: ph.offset + (vaddr - ph.vaddr),
        remaining: ph.vaddr + ph.filesz - vaddr,
      };
    }
  }
  return null;
}

export function isVaddrInPtLoad(
  vaddr: number,
  programHeaders: ElfProgramHeader[],
): boolean {
  for (const ph of programHeaders) {
    if (ph.type !== PT_LOAD) continue;
    if (vaddr >= ph.vaddr && vaddr < ph.vaddr + ph.filesz) return true;
  }
  return false;
}
