import type { ElfHeaderInfo } from '../types/elf';

export const ELF_MAGIC = [0x7f, 0x45, 0x4c, 0x46] as const;

export const ET_NAMES: Record<number, string> = {
  0: 'NONE',
  1: 'REL',
  2: 'EXEC',
  3: 'DYN',
  4: 'CORE',
};

export const EM_NAMES: Record<number, string> = {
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
export const PT_NOTE = 4;

export const SHT_SYMTAB = 2;
export const SHT_STRTAB = 3;
export const SHT_DYNAMIC = 6;
export const SHT_NOTE = 7;
export const SHT_NOBITS = 8;
export const SHT_DYNSYM = 11;

export const SHF_ALLOC = 0x2;
export const SHF_EXECINSTR = 0x4;

export const DT_NULL = 0;
export const DT_NEEDED = 1;
export const DT_STRTAB = 5;
export const DT_STRSZ = 10;
export const DT_SONAME = 14;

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

export function isValidElfMagic(bytes: Uint8Array): boolean {
  if (bytes.length < 16) return false;
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== ELF_MAGIC[i]) return false;
  }
  return true;
}

export function parseElfHeader(
  bytes: Uint8Array,
  view: DataView,
  sha256: string,
  warnings: string[],
): ElfHeaderInfo {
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

  let eShnum = eShnumRaw;
  let eShstrndx = eShstrndxRaw;
  if (eShoff > 0 && eShentsize >= 64 && eShoff + 64 <= bytes.length) {
    if (eShnum === 0) {
      eShnum = safeToNumber(view.getBigUint64(eShoff + 32, littleEndian));
    }
    if (eShstrndx === 0xffff) {
      eShstrndx = view.getUint32(eShoff + 44, littleEndian);
    }
  }

  return {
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
  };
}
