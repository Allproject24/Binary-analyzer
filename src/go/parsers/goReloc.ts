import type { ParsedElfFile } from '../../core/elf';
import { PT_DYNAMIC, PT_LOAD, vaddrToOffset } from '../../core/elf';

/** Flag segmen ELF (p_flags). */
export const PF_X = 1;
export const PF_W = 2;
export const PF_R = 4;

const DT_NULL = 0;
const DT_RELA = 7;
const DT_RELASZ = 8;
const DT_RELAENT = 9;
const DT_RELRSZ = 35;
const DT_RELR = 36;
const DT_ANDROID_RELA = 0x60000011;
const DT_ANDROID_RELR = 0x6fffe000;
const DT_ANDROID_RELRSZ = 0x6fffe001;

const R_AARCH64_ABS64 = 257;
const R_AARCH64_RELATIVE = 1027;

const TWO32 = 4294967296;

/** Baca bilangan 64-bit tak bertanda sebagai number (presisi aman hingga 2^53). */
export function readU64(view: DataView, off: number, le: boolean): number {
  const lo = view.getUint32(off + (le ? 0 : 4), le);
  const hi = view.getUint32(off + (le ? 4 : 0), le);
  return hi * TWO32 + lo;
}

/** Baca bilangan 64-bit bertanda (addend relokasi) sebagai number. */
export function readI64(view: DataView, off: number, le: boolean): number {
  const lo = view.getUint32(off + (le ? 0 : 4), le);
  const hi = view.getInt32(off + (le ? 4 : 0), le);
  return hi * TWO32 + lo;
}

export interface RelocBuildResult {
  /** alamat target (VA slot) -> addend (VA tujuan). */
  map: Map<number, number>;
  relativeCount: number;
  relaEntryCount: number;
  relrCount: number;
  source: string;
  notes: string[];
}

function readDynamicTags(elf: ParsedElfFile): Map<number, number> {
  const tags = new Map<number, number>();
  const { bytes, view, programHeaders } = elf;
  const le = elf.header.littleEndian;
  const dyn = programHeaders.find((p) => p.type === PT_DYNAMIC);
  if (!dyn) return tags;
  const end = Math.min(bytes.length, dyn.offset + dyn.filesz);
  for (let off = dyn.offset; off + 16 <= end; off += 16) {
    const tag = readU64(view, off, le);
    const val = readU64(view, off + 8, le);
    if (tag === DT_NULL) break;
    if (!tags.has(tag)) tags.set(tag, val);
  }
  return tags;
}

/**
 * Bangun peta relokasi PIE/ET_DYN: VA slot -> addend.
 * Sumber: DT_RELA (atau section .rela.dyn bila DT_RELA tidak ada) dan DT_RELR.
 * Hanya R_AARCH64_RELATIVE (dan R_AARCH64_ABS64 tanpa simbol) yang dipetakan.
 */
export function buildPieRelocMap(elf: ParsedElfFile): RelocBuildResult {
  const { bytes, view, programHeaders, sections } = elf;
  const le = elf.header.littleEndian;
  const map = new Map<number, number>();
  const notes: string[] = [];
  const sources: string[] = [];
  let relativeCount = 0;
  let relaEntryCount = 0;
  let relrCount = 0;

  const tags = readDynamicTags(elf);

  const parseRela = (off: number, size: number, ent: number): void => {
    if (off < 0 || size <= 0 || ent < 24) return;
    const end = Math.min(bytes.length, off + size);
    for (let p = off; p + 24 <= end; p += ent) {
      relaEntryCount++;
      const slot = readU64(view, p, le);
      const type = view.getUint32(p + 8 + (le ? 0 : 4), le);
      const sym = view.getUint32(p + 8 + (le ? 4 : 0), le);
      if (type === R_AARCH64_RELATIVE || (type === R_AARCH64_ABS64 && sym === 0)) {
        map.set(slot, readI64(view, p + 16, le));
        relativeCount++;
      }
    }
  };

  const parseRelr = (off: number, size: number): void => {
    if (off < 0 || size <= 0) return;
    const end = Math.min(bytes.length, off + size);
    let where = 0;
    const applyAt = (slot: number): void => {
      const o = vaddrToOffset(slot, programHeaders, sections);
      if (o === null || o + 8 > bytes.length) return;
      map.set(slot, readU64(view, o, le));
      relrCount++;
    };
    for (let p = off; p + 8 <= end; p += 8) {
      const entry = readU64(view, p, le);
      if (entry % 2 === 0) {
        where = entry;
        applyAt(where);
        where += 8;
      } else {
        let bits = Math.floor(entry / 2);
        for (let i = 0; bits > 0 && i < 63; i++) {
          if (bits % 2 === 1) applyAt(where + i * 8);
          bits = Math.floor(bits / 2);
        }
        where += 63 * 8;
      }
    }
  };

  const relaVa = tags.get(DT_RELA);
  const relaSz = tags.get(DT_RELASZ) ?? 0;
  if (relaVa !== undefined && relaSz > 0) {
    const off = vaddrToOffset(relaVa, programHeaders, sections);
    if (off !== null) {
      parseRela(off, relaSz, tags.get(DT_RELAENT) ?? 24);
      sources.push('DT_RELA');
    } else {
      notes.push(`DT_RELA 0x${relaVa.toString(16)} tidak dapat dipetakan ke offset berkas.`);
    }
  }
  if (relativeCount === 0) {
    const sec = elf.sectionByName.get('.rela.dyn');
    if (sec && sec.size > 0) {
      parseRela(sec.offset, sec.size, sec.entsize >= 24 ? sec.entsize : 24);
      sources.push('.rela.dyn');
    }
  }

  const relrVa = tags.get(DT_RELR) ?? tags.get(DT_ANDROID_RELR);
  const relrSz = tags.get(DT_RELRSZ) ?? tags.get(DT_ANDROID_RELRSZ) ?? 0;
  if (relrVa !== undefined && relrSz > 0) {
    const off = vaddrToOffset(relrVa, programHeaders, sections);
    if (off !== null) {
      parseRelr(off, relrSz);
      sources.push('DT_RELR');
    }
  }

  if (tags.has(DT_ANDROID_RELA) && map.size === 0) {
    notes.push('Relokasi Android APS2 terdeteksi tetapi tidak diparse pada pemulihan tipe Go.');
  }
  if (programHeaders.every((p) => p.type !== PT_DYNAMIC)) {
    notes.push('Segmen PT_DYNAMIC tidak ada; peta relokasi kosong.');
  }

  return {
    map,
    relativeCount: relativeCount + relrCount,
    relaEntryCount,
    relrCount,
    source: sources.length > 0 ? sources.join(' + ') : 'tidak ada',
    notes,
  };
}

interface SegInfo {
  vaddr: number;
  filesz: number;
  offset: number;
  flags: number;
}

/**
 * Akses memori berbasis PT_LOAD dengan resolusi pointer relokasi PIE.
 * Nilai pointer: jika ada relokasi pada alamat slot, addend dipakai; jika tidak, nilai mentah.
 */
export class GoMemory {
  readonly le: boolean;
  readonly bytes: Uint8Array;
  readonly view: DataView;
  readonly segs: SegInfo[];

  constructor(
    readonly elf: ParsedElfFile,
    readonly relocs: Map<number, number>,
  ) {
    this.le = elf.header.littleEndian;
    this.bytes = elf.bytes;
    this.view = elf.view;
    this.segs = elf.programHeaders
      .filter((p) => p.type === PT_LOAD && p.filesz > 0 && p.offset < elf.bytes.length)
      .map((p) => ({
        vaddr: p.vaddr,
        filesz: Math.min(p.filesz, elf.bytes.length - p.offset),
        offset: p.offset,
        flags: p.flags,
      }));
  }

  segmentAt(va: number): SegInfo | null {
    for (const s of this.segs) {
      if (va >= s.vaddr && va < s.vaddr + s.filesz) return s;
    }
    return null;
  }

  flagsAt(va: number): number {
    return this.segmentAt(va)?.flags ?? 0;
  }

  isIn(va: number, flag: number): boolean {
    return (this.flagsAt(va) & flag) !== 0;
  }

  /** Offset berkas untuk VA bila rentang [va, va+n) berada penuh dalam satu PT_LOAD. */
  offsetOf(va: number, n = 1): number | null {
    for (const s of this.segs) {
      if (va >= s.vaddr && va + n <= s.vaddr + s.filesz) {
        return s.offset + (va - s.vaddr);
      }
    }
    return null;
  }

  /** Sisa byte hingga akhir segmen yang memuat VA. */
  remainingAt(va: number): number {
    const s = this.segmentAt(va);
    return s ? s.vaddr + s.filesz - va : 0;
  }

  u8(va: number): number | null {
    const o = this.offsetOf(va, 1);
    return o === null ? null : this.bytes[o];
  }

  u16(va: number): number | null {
    const o = this.offsetOf(va, 2);
    return o === null ? null : this.view.getUint16(o, this.le);
  }

  u32(va: number): number | null {
    const o = this.offsetOf(va, 4);
    return o === null ? null : this.view.getUint32(o, this.le);
  }

  i32(va: number): number | null {
    const o = this.offsetOf(va, 4);
    return o === null ? null : this.view.getInt32(o, this.le);
  }

  /** Nilai 64-bit mentah (tanpa relokasi), untuk panjang/ukuran/offset. */
  rawU64(va: number): number | null {
    const o = this.offsetOf(va, 8);
    return o === null ? null : readU64(this.view, o, this.le);
  }

  /** Nilai pointer 8-byte dengan resolusi relokasi PIE. */
  ptr(va: number): number | null {
    const r = this.relocs.get(va);
    if (r !== undefined) return r;
    return this.rawU64(va);
  }

  /** Bilangan tak bertanda selebar `size` byte (4 atau 8), tanpa relokasi. */
  uint(va: number, size: number): number | null {
    return size === 4 ? this.u32(va) : this.rawU64(va);
  }
}
