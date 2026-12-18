import type {
  ElfHeaderInfo,
  ElfProgramHeader,
  ElfSection,
} from '../types/elf';

const ELF_MAGIC = [0x7f, 0x45, 0x4c, 0x46];

const ET_NAMES: Record<number, string> = {
  0: 'NONE',
  1: 'REL',
  2: 'EXEC',
  3: 'DYN',
  4: 'CORE',
};

const EM_NAMES: Record<number, string> = {
  0: 'EM_NONE',
  3: 'EM_386',
  8: 'EM_MIPS',
  20: 'EM_PPC',
  21: 'EM_PPC64',
  40: 'EM_ARM',
  62: 'EM_X86_64',
  183: 'EM_AARCH64',
  243: 'EM_RISCV',
};

export const PT_LOAD = 1;
export const PT_DYNAMIC = 2;
export const SHT_SYMTAB = 2;
export const SHT_STRTAB = 3;
export const SHT_DYNAMIC = 6;
export const SHT_DYNSYM = 11;
export const SHF_EXECINSTR = 0x4;
export const SHF_ALLOC = 0x2;
export const DT_NULL = 0;
export const DT_NEEDED = 1;
export const DT_STRTAB = 5;
export const DT_STRSZ = 10;
export const DT_SONAME = 14;

export interface ParsedElfFile {
  header: ElfHeaderInfo;
  sections: ElfSection[];
  programHeaders: ElfProgramHeader[];
  sectionByName: Map<string, ElfSection>;
  warnings: string[];
  bytes: Uint8Array;
  view: DataView;
}

const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function safeToNumber(val: bigint): number {
  if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number.MAX_SAFE_INTEGER;
  }
  if (val < BigInt(Number.MIN_SAFE_INTEGER)) {
    return Number.MIN_SAFE_INTEGER;
  }
  return Number(val);
}

export function readCString(
  bytes: Uint8Array,
  offset: number,
  maxLen = 512,
): string {
  if (offset < 0 || offset >= bytes.length) return '';
  let end = offset;
  const limit = Math.min(bytes.length, offset + maxLen);
  while (end < limit && bytes[end] !== 0) {
    end++;
  }
  return textDecoder.decode(bytes.subarray(offset, end));
}

export async function computeSha256Hex(buffer: ArrayBuffer | Uint8Array): Promise<string> {
  try {
    const view =
      buffer instanceof Uint8Array
        ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
        : new Uint8Array(buffer);
    const digest = await crypto.subtle.digest('SHA-256', view as BufferSource);
    const out = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < out.length; i++) {
      hex += out[i].toString(16).padStart(2, '0');
    }
    return hex;
  } catch {
    return 'unavailable';
  }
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
    if (sec.addr > 0 && sec.size > 0 && sec.type !== 8 /* SHT_NOBITS */) {
      if (vaddr >= sec.addr && vaddr < sec.addr + sec.size) {
        return sec.offset + (vaddr - sec.addr);
      }
    }
  }
  return null;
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

export function isValidElfMagic(bytes: Uint8Array): boolean {
  if (bytes.length < 16) return false;
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== ELF_MAGIC[i]) return false;
  }
  return true;
}

function parseDynamicTags(
  bytes: Uint8Array,
  view: DataView,
  littleEndian: boolean,
  programHeaders: ElfProgramHeader[],
  sections: ElfSection[],
  warnings: string[],
): { dtNeeded: string[]; soname: string | null } {
  const dtNeeded: string[] = [];
  let soname: string | null = null;

  let dynOffset = -1;
  let dynSize = 0;

  const dynSec = sections.find((s) => s.type === SHT_DYNAMIC || s.name === '.dynamic');
  if (dynSec && dynSec.size > 0 && dynSec.offset + dynSec.size <= bytes.length) {
    dynOffset = dynSec.offset;
    dynSize = dynSec.size;
  } else {
    const dynPh = programHeaders.find((p) => p.type === PT_DYNAMIC);
    if (dynPh && dynPh.filesz > 0 && dynPh.offset + dynPh.filesz <= bytes.length) {
      dynOffset = dynPh.offset;
      dynSize = dynPh.filesz;
    }
  }

  if (dynOffset < 0 || dynSize < 16) {
    return { dtNeeded, soname };
  }

  const neededOffsets: number[] = [];
  let sonameOffset: number | null = null;
  let strtabVaddr: number | null = null;
  let strtabSize = 0;

  const end = Math.min(bytes.length, dynOffset + dynSize);
  for (let pos = dynOffset; pos + 16 <= end; pos += 16) {
    const tag = safeToNumber(view.getBigInt64(pos, littleEndian));
    const val = safeToNumber(view.getBigUint64(pos + 8, littleEndian));
    if (tag === DT_NULL) break;
    if (tag === DT_NEEDED) neededOffsets.push(val);
    else if (tag === DT_SONAME) sonameOffset = val;
    else if (tag === DT_STRTAB) strtabVaddr = val;
    else if (tag === DT_STRSZ) strtabSize = val;
  }

  let dynstrOffset: number | null = null;
  let dynstrMax = 0;

  const dynstrSec = sections.find((s) => s.name === '.dynstr');
  if (dynstrSec && dynstrSec.offset < bytes.length) {
    dynstrOffset = dynstrSec.offset;
    dynstrMax = Math.min(dynstrSec.size, bytes.length - dynstrSec.offset);
  } else if (strtabVaddr !== null) {
    const resolved = vaddrToOffset(strtabVaddr, programHeaders, sections);
    if (resolved !== null && resolved < bytes.length) {
      dynstrOffset = resolved;
      dynstrMax = strtabSize > 0
        ? Math.min(strtabSize, bytes.length - resolved)
        : bytes.length - resolved;
    }
  }

  if (dynstrOffset === null) {
    if (neededOffsets.length > 0) {
      warnings.push('DT_NEEDED ditemukan tetapi .dynstr tidak dapat di-resolve.');
    }
    return { dtNeeded, soname };
  }

  for (const off of neededOffsets) {
    if (off >= 0 && off < dynstrMax) {
      const name = readCString(bytes, dynstrOffset + off, 256);
      if (name && !dtNeeded.includes(name)) dtNeeded.push(name);
    }
  }

  if (sonameOffset !== null && sonameOffset >= 0 && sonameOffset < dynstrMax) {
    const name = readCString(bytes, dynstrOffset + sonameOffset, 256);
    if (name) soname = name;
  }

  return { dtNeeded, soname };
}

export async function parseElfBuffer(
  buffer: ArrayBuffer,
  existingSha256?: string,
): Promise<ParsedElfFile> {
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  const warnings: string[] = [];

  if (!isValidElfMagic(bytes)) {
    throw new Error('Berkas bukan ELF yang valid (magic bytes bukan 0x7F 45 4C 46).');
  }

  const eiClassByte = bytes[4];
  const eiDataByte = bytes[5];
  const is64Bit = eiClassByte === 2;
  const littleEndian = eiDataByte === 1;

  if (!is64Bit) {
    throw new Error(
      'Berkas ini adalah ELF 32-bit. Analyzer ini ditujukan untuk ELF 64-bit ARM64/AArch64.',
    );
  }

  if (bytes.length < 64) {
    throw new Error('Header ELF64 terpotong (ukuran berkas < 64 byte).');
  }

  const eType = view.getUint16(16, littleEndian);
  const eMachine = view.getUint16(18, littleEndian);
  const eVersion = view.getUint32(20, littleEndian);
  const eEntry = safeToNumber(view.getBigUint64(24, littleEndian));
  const ePhoff = safeToNumber(view.getBigUint64(32, littleEndian));
  const eShoff = safeToNumber(view.getBigUint64(40, littleEndian));
  const eFlags = view.getUint32(48, littleEndian);
  const eEhsize = view.getUint16(52, littleEndian);
  const ePhentsize = view.getUint16(54, littleEndian);
  const ePhnum = view.getUint16(56, littleEndian);
  const eShentsize = view.getUint16(58, littleEndian);
  const eShnumRaw = view.getUint16(60, littleEndian);
  const eShstrndxRaw = view.getUint16(62, littleEndian);

  if (eMachine !== 183) {
    warnings.push(
      `Arsitektur bukan AArch64 (e_machine=${eMachine} / ${EM_NAMES[eMachine] ?? 'UNKNOWN'}). Disassembler ARM64 mungkin tidak akurat.`,
    );
  }

  if (!littleEndian) {
    warnings.push('Endianness big-endian terdeteksi; optimasi utama adalah ARM64 little-endian.');
  }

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

  const sections: ElfSection[] = [];
  const sectionByName = new Map<string, ElfSection>();

  let eShnum = eShnumRaw;
  let eShstrndx = eShstrndxRaw;

  if (eShoff > 0 && eShentsize >= 64 && eShoff + 64 <= bytes.length) {
    if (eShnum === 0) {
      eShnum = safeToNumber(view.getBigUint64(eShoff + 32, littleEndian));
    }
    if (eShstrndx === 0xffff) {
      eShstrndx = view.getUint32(eShoff + 44, littleEndian);
    }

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

  const { dtNeeded, soname } = parseDynamicTags(
    bytes,
    view,
    littleEndian,
    programHeaders,
    sections,
    warnings,
  );

  const sha256 = existingSha256 ?? (await computeSha256Hex(buffer));

  const header: ElfHeaderInfo = {
    isValid: true,
    is64Bit,
    littleEndian,
    eiClass: is64Bit ? 'ELF64' : 'ELF32',
    eiData: littleEndian ? 'Little-Endian (LSB)' : 'Big-Endian (MSB)',
    eiOsAbi: bytes[7],
    eType,
    eTypeName: ET_NAMES[eType] ?? `TYPE_${eType}`,
    eMachine,
    eMachineName: EM_NAMES[eMachine] ?? `MACHINE_${eMachine}`,
    eVersion,
    eEntry,
    ePhoff,
    eShoff,
    eFlags,
    eEhsize,
    ePhentsize,
    ePhnum,
    eShentsize,
    eShnum,
    eShstrndx,
    fileSize: bytes.length,
    sha256,
    dtNeeded,
    soname,
  };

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
