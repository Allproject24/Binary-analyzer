import { parseElfBuffer, safeToNumber } from './index';

// Go 1.20+ uses 0xfffffff1, Go 1.18-1.19 uses 0xfffffff0
const MAGIC_GO120 = 0xfffffff1;
const MAGIC_GO118 = 0xfffffff0;

export interface ElfValidationInfo {
  isGo: boolean;
  hasGopclntab: boolean;
}

function hasPlausibleGopclntabHeader(
  bytes: Uint8Array,
  view: DataView,
  off: number,
  littleEndian: boolean,
): boolean {
  if (off < 0 || off + 64 > bytes.length) return false;
  const magic = view.getUint32(off, littleEndian);
  if (magic !== MAGIC_GO120 && magic !== MAGIC_GO118) return false;
  if (bytes[off + 4] !== 0 || bytes[off + 5] !== 0) return false;

  const minLC = bytes[off + 6];
  const ptrSize = bytes[off + 7];
  if ((minLC !== 1 && minLC !== 2 && minLC !== 4) || (ptrSize !== 4 && ptrSize !== 8)) {
    return false;
  }

  const nfunc =
    ptrSize === 8
      ? safeToNumber(view.getBigUint64(off + 8, littleEndian))
      : view.getUint32(off + 8, littleEndian);
  return nfunc > 0 && nfunc <= 2_000_000;
}

/**
 * Validasi ringan file ELF64 saat upload untuk memeriksa keberadaan .gopclntab.
 * Hanya dipakai untuk validasi kesesuaian file dengan mode yang sudah dipilih user,
 * bukan untuk memilih aplikasi secara otomatis.
 */
export async function inspectElfForValidation(
  buffer: ArrayBuffer,
): Promise<ElfValidationInfo> {
  const elf = await parseElfBuffer(buffer, 'pending');
  const { bytes, view, header, sectionByName } = elf;
  const le = header.littleEndian;

  const pclntabSec = sectionByName.get('.gopclntab');
  if (pclntabSec && pclntabSec.size >= 64 && pclntabSec.offset + 64 <= bytes.length) {
    if (hasPlausibleGopclntabHeader(bytes, view, pclntabSec.offset, le)) {
      return { isGo: true, hasGopclntab: true };
    }
  }

  const limit = Math.min(bytes.length - 64, 64 * 1024 * 1024);
  for (let off = 0; off <= limit; off += 4) {
    const val = view.getUint32(off, le);
    if (val === MAGIC_GO120 || val === MAGIC_GO118) {
      if (hasPlausibleGopclntabHeader(bytes, view, off, le)) {
        return { isGo: true, hasGopclntab: true };
      }
    }
  }

  return { isGo: false, hasGopclntab: false };
}
