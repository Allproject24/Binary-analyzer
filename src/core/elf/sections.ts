import type { ElfSection } from '../types/elf';
import { readCString, safeToNumber } from './header';

export function parseElfSections(
  bytes: Uint8Array,
  view: DataView,
  littleEndian: boolean,
  eShoff: number,
  eShentsize: number,
  eShnum: number,
  eShstrndx: number,
  warnings: string[],
): { sections: ElfSection[]; sectionByName: Map<string, ElfSection> } {
  const sections: ElfSection[] = [];
  const sectionByName = new Map<string, ElfSection>();

  if (eShoff > 0 && eShentsize >= 64 && eShoff + 64 <= bytes.length) {
    const nameOffsets: number[] = [];
    for (let i = 0; i < eShnum; i++) {
      const off = eShoff + i * eShentsize;
      if (off + 64 > bytes.length) {
        warnings.push(`Section header #${i} berada di luar batas berkas.`);
        break;
      }
      const shName = view.getUint32(off, littleEndian);
      nameOffsets.push(shName);
      sections.push({
        index: i,
        name: '',
        type: view.getUint32(off + 4, littleEndian),
        flags: safeToNumber(view.getBigUint64(off + 8, littleEndian)),
        addr: safeToNumber(view.getBigUint64(off + 16, littleEndian)),
        offset: safeToNumber(view.getBigUint64(off + 24, littleEndian)),
        size: safeToNumber(view.getBigUint64(off + 32, littleEndian)),
        link: view.getUint32(off + 40, littleEndian),
        info: view.getUint32(off + 44, littleEndian),
        addralign: safeToNumber(view.getBigUint64(off + 48, littleEndian)),
        entsize: safeToNumber(view.getBigUint64(off + 56, littleEndian)),
      });
    }

    if (eShstrndx < sections.length) {
      const shstr = sections[eShstrndx];
      if (shstr.offset < bytes.length) {
        for (let i = 0; i < sections.length; i++) {
          const nameOff = shstr.offset + nameOffsets[i];
          const name = readCString(bytes, nameOff, 128);
          sections[i].name = name;
          if (name && !sectionByName.has(name)) {
            sectionByName.set(name, sections[i]);
          }
        }
      }
    }
  } else {
    warnings.push('Section headers tidak ada atau stripped; fallback ke program headers & scan magic.');
  }

  return { sections, sectionByName };
}

export function findSectionByVaddr(
  vaddr: number,
  sections: ElfSection[],
): ElfSection | null {
  for (const sec of sections) {
    if (sec.addr > 0 && sec.size > 0 && vaddr >= sec.addr && vaddr < sec.addr + sec.size) {
      return sec;
    }
  }
  return null;
}
