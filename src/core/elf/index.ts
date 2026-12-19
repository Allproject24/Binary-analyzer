import type { ElfHeaderInfo, ElfProgramHeader, ElfSection } from '../types/elf';
import { computeSha256Hex } from '../hash/sha256';
import { parseElfHeader } from './header';
import { parseElfProgramHeaders } from './segments';
import { parseElfSections } from './sections';

export {
  DT_NEEDED,
  DT_NULL,
  DT_SONAME,
  DT_STRSZ,
  DT_STRTAB,
  ELF_MAGIC,
  EM_NAMES,
  ET_NAMES,
  PT_DYNAMIC,
  PT_LOAD,
  PT_NOTE,
  SHF_ALLOC,
  SHF_EXECINSTR,
  SHT_DYNAMIC,
  SHT_DYNSYM,
  SHT_NOBITS,
  SHT_NOTE,
  SHT_STRTAB,
  SHT_SYMTAB,
  isValidElfMagic,
  parseElfHeader,
  readCString,
  safeToNumber,
} from './header';

export {
  isVaddrInPtLoad,
  parseElfProgramHeaders,
  ptLoadOffset,
  vaddrToOffset,
} from './segments';

export { findSectionByVaddr, parseElfSections } from './sections';

export interface ParsedElfFile {
  header: ElfHeaderInfo;
  sections: ElfSection[];
  programHeaders: ElfProgramHeader[];
  sectionByName: Map<string, ElfSection>;
  warnings: string[];
  bytes: Uint8Array;
  view: DataView;
}

export async function parseElfBuffer(
  buffer: ArrayBuffer,
  existingSha256?: string,
): Promise<ParsedElfFile> {
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  const warnings: string[] = [];

  const sha256 = existingSha256 ?? (await computeSha256Hex(buffer));
  const header = parseElfHeader(bytes, view, sha256, warnings);
  const programHeaders = parseElfProgramHeaders(
    bytes,
    view,
    header.littleEndian,
    header.ePhoff,
    header.ePhentsize,
    header.ePhnum,
    warnings,
  );
  const { sections, sectionByName } = parseElfSections(
    bytes,
    view,
    header.littleEndian,
    header.eShoff,
    header.eShentsize,
    header.eShnum,
    header.eShstrndx,
    warnings,
  );

  return {
    header,
    sections,
    programHeaders,
    sectionByName,
    warnings,
    bytes,
    view,
  };
}
