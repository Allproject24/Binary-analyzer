import type {
  AndroidIdent,
  NativeDynamicInfo,
  ExportEntry,
  ImportEntry,
  RelocationTable,
} from '../types';
import type { ParsedElfFile } from '../../core/elf';
import {
  PT_DYNAMIC,
  PT_LOAD,
  SHT_DYNAMIC,
  readCString,
  vaddrToOffset,
} from '../../core/elf';
import { decodeDetailRange } from '../../core/disasm/capstoneBridge';
import { semFromDetail } from '../../core/disasm/regtrack';

/* ------------------------------------------------------------------ konstanta */

const DT_NEEDED = 1;
const DT_PLTRELSZ = 2;
const DT_HASH = 4;
const DT_STRTAB = 5;
const DT_SYMTAB = 6;
const DT_RELA = 7;
const DT_RELASZ = 8;
const DT_RELAENT = 9;
const DT_STRSZ = 10;
const DT_SYMENT = 11;
const DT_SONAME = 14;
const DT_REL = 17;
const DT_RELSZ = 18;
const DT_RELENT = 19;
const DT_PLTREL = 20;
const DT_JMPREL = 23;
const DT_RELRSZ = 35;
const DT_RELR = 36;
const DT_ANDROID_REL = 0x6000000f;
const DT_ANDROID_RELSZ = 0x60000010;
const DT_ANDROID_RELA = 0x60000011;
const DT_ANDROID_RELASZ = 0x60000012;
// Nilai alternatif sesuai spesifikasi tugas (dipakai bila ada pada berkas).
const DT_ANDROID_REL_ALT = 0x60000002;
const DT_ANDROID_RELSZ_ALT = 0x60000003;
const DT_ANDROID_RELA_ALT = 0x61000003;
const DT_ANDROID_RELASZ_ALT = 0x61000004;
const DT_ANDROID_RELR = 0x6fffe000;
const DT_ANDROID_RELRSZ = 0x6fffe001;
const DT_GNU_HASH = 0x6ffffef5;
const DT_VERDEF = 0x6ffffffc;
const DT_VERDEFNUM = 0x6ffffffd;
const DT_VERNEED = 0x6ffffffe;
const DT_VERNEEDNUM = 0x6fffffff;
const DT_VERSYM = 0x6ffffff0;

const PT_NOTE = 4;
const SHT_NOTE = 7;

export const R_AARCH64_ABS64 = 257;
export const R_AARCH64_GLOB_DAT = 1025;
export const R_AARCH64_JUMP_SLOT = 1026;
export const R_AARCH64_RELATIVE = 1027;

export const RELOC_SECTION_NAMES = [
  '.rela.dyn',
  '.rela.plt',
  '.rel.dyn',
  '.rel.plt',
  'android-rela(APS2)',
  'android-rel(APS2)',
  'relr',
] as const;

const RELOC_TYPE_NAMES: Record<number, string> = {
  257: 'R_AARCH64_ABS64',
  1024: 'R_AARCH64_COPY',
  1025: 'R_AARCH64_GLOB_DAT',
  1026: 'R_AARCH64_JUMP_SLOT',
  1027: 'R_AARCH64_RELATIVE',
  1028: 'R_AARCH64_TLS_DTPMOD64',
  1029: 'R_AARCH64_TLS_DTPREL64',
  1030: 'R_AARCH64_TLS_TPREL64',
  1031: 'R_AARCH64_TLSDESC',
  1032: 'R_AARCH64_IRELATIVE',
};

export function relocTypeName(type: number): string {
  return RELOC_TYPE_NAMES[type] ?? `R_AARCH64_${type}`;
}

const BIND_NAMES: Record<number, string> = { 0: 'LOCAL', 1: 'GLOBAL', 2: 'WEAK', 10: 'GNU_UNIQUE' };
const TYPE_NAMES: Record<number, string> = {
  0: 'NOTYPE',
  1: 'OBJECT',
  2: 'FUNC',
  3: 'SECTION',
  4: 'FILE',
  5: 'COMMON',
  6: 'TLS',
  10: 'GNU_IFUNC',
};
const VIS_NAMES = ['DEFAULT', 'INTERNAL', 'HIDDEN', 'PROTECTED'];

const TWO32 = 4294967296;
const MAX_RELOCS = 3_000_000;
const MAX_DYNSYM = 500_000;

/* ------------------------------------------------------------------ resolver anotasi */

export interface ImportRef {
  name: string;
  /** name@lib atau name. */
  label: string;
  gotAddr: number;
  pltAddr: number;
}

/** Dipakai annotator: alamat stub PLT -> impor, alamat slot GOT -> impor. */
export interface ImportResolver {
  byPlt: Map<number, ImportRef>;
  byGot: Map<number, ImportRef>;
}

/** Hasil parse sebelum deteksi PLT (tanpa Capstone). */
export interface DynamicParse {
  info: NativeDynamicInfo;
  /** slot GOT -> indeks impor di info.imports. */
  gotToImport: Map<number, number>;
}

/* ------------------------------------------------------------------ util */

function u64(view: DataView, pos: number, le: boolean): number {
  const lo = view.getUint32(pos + (le ? 0 : 4), le);
  const hi = view.getUint32(pos + (le ? 4 : 0), le);
  return hi * TWO32 + lo;
}

function i64(view: DataView, pos: number, le: boolean): number {
  const lo = view.getUint32(pos + (le ? 0 : 4), le);
  const hi = view.getInt32(pos + (le ? 4 : 0), le);
  return hi * TWO32 + lo;
}

function hex(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

/** Lib pendek: libc.so -> libc, libm.so.6 -> libm. */
function shortLib(lib: string): string {
  return lib.replace(/\.so(\.\d+)*$/, '');
}

const MATH_FUNCS = new Set(
  (
    'sin cos tan asin acos atan atan2 sinh cosh tanh exp exp2 expm1 log log2 log10 log1p pow sqrt cbrt ' +
    'hypot floor ceil round trunc fmod fabs rint nearbyint lround llround lrint llrint ldexp frexp modf ' +
    'fmin fmax fma copysign erf erfc tgamma lgamma remainder nan scalbn logb ilogb'
  ).split(' '),
);

function heuristicLib(name: string, needed: string[]): string {
  const has = (re: RegExp): string => needed.find((n) => re.test(n)) ?? '';
  if (/^__android_log_/.test(name)) return has(/^liblog/);
  if (/^(dlopen|dlsym|dlclose|dlerror|dladdr|dl_iterate_phdr)$/.test(name)) {
    return has(/^libdl/) || has(/^libc\.so/);
  }
  if (/^(ANativeWindow_|AAsset|AConfiguration_|ALooper_|AInputQueue_|ANativeActivity_|ASensor)/.test(name)) {
    return has(/^libandroid/);
  }
  if (/^(AMediaCodec|AMediaExtractor|AMediaFormat)/.test(name)) return has(/^libmediandk/);
  if (/^(eglGet|eglCreate|eglSwap|eglMake|eglDestroy|eglInit)/.test(name)) return has(/^libEGL/);
  if (/^(gl[A-Z])/.test(name)) return has(/^libGLES/);
  if (/^(inflate|deflate|crc32|adler32|compress|uncompress|zlibVersion)/.test(name)) return has(/^libz/);
  if (/^_Z|^__cxa_|^__gxx_|^_Unwind_/.test(name)) {
    return has(/^libc\+\+/) || has(/^libstdc\+\+/) || has(/^libgcc/) || has(/^libc\.so/);
  }
  const base = name.replace(/f$|l$/, '');
  if (MATH_FUNCS.has(name) || MATH_FUNCS.has(base)) return has(/^libm\.so/) || has(/^libc\.so/);
  return has(/^libc\.so/);
}

/* ------------------------------------------------------------------ SLEB128 / APS2 */

class Cursor {
  pos: number;
  constructor(
    readonly bytes: Uint8Array,
    pos: number,
    readonly end: number,
  ) {
    this.pos = pos;
  }

  sleb(): number {
    let result = 0;
    let scale = 1;
    let b = 0;
    do {
      if (this.pos >= this.end) throw new Error('SLEB128 melewati batas data APS2');
      b = this.bytes[this.pos++];
      result += (b & 0x7f) * scale;
      scale *= 128;
    } while (b & 0x80);
    // Tanda: bit 6 byte terakhir. scale kini 2^(7*n).
    if (b & 0x40) result -= scale;
    return result;
  }
}

/* ------------------------------------------------------------------ builder relokasi */

class RelocBuilder {
  offset: number[] = [];
  type: number[] = [];
  sym: number[] = [];
  addend: number[] = [];
  section: number[] = [];

  get count(): number {
    return this.offset.length;
  }

  add(off: number, type: number, sym: number, addend: number, sec: number): boolean {
    if (this.offset.length >= MAX_RELOCS) return false;
    this.offset.push(off);
    this.type.push(type);
    this.sym.push(sym);
    this.addend.push(addend);
    this.section.push(sec);
    return true;
  }
}

function emptyTable(): RelocationTable {
  return {
    count: 0,
    offset: new Float64Array(0),
    type: new Uint16Array(0),
    symbolIndex: new Uint32Array(0),
    addend: new Float64Array(0),
    targetVaddr: new Float64Array(0),
    section: new Uint8Array(0),
  };
}

/* ------------------------------------------------------------------ dynamic tags */

interface DynTags {
  tags: Map<number, number>;
  needed: number[];
  source: 'dynamic-segment' | 'section-headers' | 'none';
}

function readDynamicTags(elf: ParsedElfFile): DynTags {
  const { bytes, view, programHeaders, sections } = elf;
  const le = elf.header.littleEndian;
  const out: DynTags = { tags: new Map(), needed: [], source: 'none' };

  let off = -1;
  let size = 0;
  const ph = programHeaders.find((p) => p.type === PT_DYNAMIC);
  if (ph && ph.filesz >= 16 && ph.offset + 16 <= bytes.length) {
    off = ph.offset;
    size = Math.min(ph.filesz, bytes.length - ph.offset);
    out.source = 'dynamic-segment';
  } else {
    const sec = sections.find((s) => s.type === SHT_DYNAMIC || s.name === '.dynamic');
    if (sec && sec.size >= 16 && sec.offset + 16 <= bytes.length) {
      off = sec.offset;
      size = Math.min(sec.size, bytes.length - sec.offset);
      out.source = 'section-headers';
    }
  }
  if (off < 0) return out;

  for (let pos = off; pos + 16 <= off + size; pos += 16) {
    const tag = u64(view, pos, le);
    const val = u64(view, pos + 8, le);
    if (tag === 0) break;
    if (tag === DT_NEEDED) out.needed.push(val);
    else if (!out.tags.has(tag)) out.tags.set(tag, val);
  }
  // Jika PT_DYNAMIC kosong namun section .dynamic ada, coba fallback ke section header.
  if (out.tags.size === 0 && out.needed.length === 0 && out.source === 'dynamic-segment') {
    const sec = sections.find((s) => s.type === SHT_DYNAMIC || s.name === '.dynamic');
    if (sec && sec.size >= 16 && sec.offset + 16 <= bytes.length) {
      out.source = 'section-headers';
      const secSize = Math.min(sec.size, bytes.length - sec.offset);
      for (let pos = sec.offset; pos + 16 <= sec.offset + secSize; pos += 16) {
        const tag = u64(view, pos, le);
        const val = u64(view, pos + 8, le);
        if (tag === 0) break;
        if (tag === DT_NEEDED) out.needed.push(val);
        else if (!out.tags.has(tag)) out.tags.set(tag, val);
      }
    }
  }
  return out;
}

/* ------------------------------------------------------------------ parse utama */

export function parseDynamicInfo(elf: ParsedElfFile): DynamicParse {
  const { bytes, view, programHeaders, sections } = elf;
  const le = elf.header.littleEndian;
  const warnings: string[] = [];

  const dyn = readDynamicTags(elf);
  const T = (tag: number): number | undefined => dyn.tags.get(tag);
  const toOff = (vaddr: number): number | null => vaddrToOffset(vaddr, programHeaders, sections);

  /* ---- dynstr ---- */
  let strOff = -1;
  let strMax = 0;
  const strVa = T(DT_STRTAB);
  if (strVa !== undefined) {
    const o = toOff(strVa);
    if (o !== null && o < bytes.length) {
      strOff = o;
      const sz = T(DT_STRSZ) ?? 0;
      strMax = sz > 0 ? Math.min(sz, bytes.length - o) : bytes.length - o;
    }
  }
  if (strOff < 0) {
    const s = sections.find((x) => x.name === '.dynstr');
    if (s && s.offset < bytes.length) {
      strOff = s.offset;
      strMax = Math.min(s.size, bytes.length - s.offset);
    }
  }
  const str = (o: number): string =>
    strOff >= 0 && o >= 0 && o < strMax ? readCString(bytes, strOff + o, 1024) : '';

  const dynstrResolved = strOff >= 0;
  if (!dynstrResolved && (strVa !== undefined || dyn.needed.length > 0)) {
    const ptLoadDesc = programHeaders
      .filter((p) => p.type === PT_LOAD)
      .map((p) => `[0x${p.vaddr.toString(16)}..0x${(p.vaddr + p.filesz).toString(16)})->0x${p.offset.toString(16)}`)
      .join(', ');
    if (dyn.needed.length > 0) {
      warnings.push('DT_NEEDED ditemukan tetapi .dynstr tidak dapat di-resolve.');
    }
    warnings.push(
      `Diagnostik .dynstr gagal: DT_STRTAB=${strVa !== undefined ? `0x${strVa.toString(16)}` : 'tidak ada'}, e_shnum=${elf.header.eShnum}, PT_LOAD=${ptLoadDesc || 'kosong'}.`,
    );
  }

  const needed = dyn.needed.map(str).filter((n) => n.length > 0);
  const soname = T(DT_SONAME) !== undefined ? str(T(DT_SONAME)!) || null : null;

  /* ---- relokasi ---- */
  const rb = new RelocBuilder();
  const bySection: Record<string, number> = {};
  let apsUsed = false;

  const regionOf = (vaddr: number | undefined, size: number | undefined): { off: number; len: number } | null => {
    if (vaddr === undefined || !size) return null;
    const o = toOff(vaddr);
    if (o === null || o >= bytes.length) return null;
    return { off: o, len: Math.min(size, bytes.length - o) };
  };

  const parseRel = (
    off: number,
    len: number,
    entsize: number,
    hasAddend: boolean,
    sec: number,
  ): void => {
    const ent = entsize >= (hasAddend ? 24 : 16) ? entsize : hasAddend ? 24 : 16;
    const n = Math.floor(len / ent);
    let added = 0;
    for (let i = 0; i < n; i++) {
      const pos = off + i * ent;
      const rOff = u64(view, pos, le);
      const type = view.getUint32(pos + 8, le);
      const sym = view.getUint32(pos + 12, le);
      const addend = hasAddend ? i64(view, pos + 16, le) : 0;
      if (!rb.add(rOff, type, sym, addend, sec)) {
        warnings.push(`Jumlah relokasi melebihi batas ${MAX_RELOCS}; sisanya diabaikan.`);
        break;
      }
      added++;
    }
    bySection[RELOC_SECTION_NAMES[sec]] = (bySection[RELOC_SECTION_NAMES[sec]] ?? 0) + added;
  };

  const parseAps2 = (off: number, len: number, hasAddend: boolean, sec: number): void => {
    if (len < 4 || bytes[off] !== 0x41 || bytes[off + 1] !== 0x50 || bytes[off + 2] !== 0x53 || bytes[off + 3] !== 0x32) {
      warnings.push('Packed relocations Android tanpa header "APS2" (format tidak dikenal).');
      return;
    }
    const cur = new Cursor(bytes, off + 4, off + len);
    let added = 0;
    try {
      const total = cur.sleb();
      let offset = cur.sleb();
      let addend = 0;
      let done = 0;
      while (done < total) {
        const groupSize = cur.sleb();
        const flags = cur.sleb();
        if (groupSize <= 0) break;
        const byInfo = (flags & 1) !== 0;
        const byDelta = (flags & 2) !== 0;
        const byAddend = (flags & 4) !== 0;
        const withAddend = (flags & 8) !== 0;
        const groupDelta = byDelta ? cur.sleb() : 0;
        const groupInfo = byInfo ? cur.sleb() : 0;
        if (byAddend && withAddend) addend += cur.sleb();
        if (!withAddend) addend = 0;
        for (let k = 0; k < groupSize && done < total; k++, done++) {
          offset += byDelta ? groupDelta : cur.sleb();
          const info = byInfo ? groupInfo : cur.sleb();
          if (withAddend && !byAddend) addend += cur.sleb();
          const type = info % TWO32;
          const sym = Math.floor(info / TWO32);
          if (!rb.add(offset, type, sym, hasAddend || withAddend ? addend : 0, sec)) {
            throw new Error('batas relokasi tercapai');
          }
          added++;
        }
      }
    } catch (e) {
      warnings.push(`Parse APS2 berhenti lebih awal: ${e instanceof Error ? e.message : String(e)}`);
    }
    apsUsed = true;
    bySection[RELOC_SECTION_NAMES[sec]] = (bySection[RELOC_SECTION_NAMES[sec]] ?? 0) + added;
  };

  const parseRelr = (off: number, len: number): void => {
    const n = Math.floor(len / 8);
    let next = 0;
    let added = 0;
    const emit = (addr: number): boolean => {
      const o = toOff(addr);
      const target = o !== null && o + 8 <= bytes.length ? u64(view, o, le) : 0;
      return rb.add(addr, R_AARCH64_RELATIVE, 0, target, 6);
    };
    for (let i = 0; i < n; i++) {
      const lo = view.getUint32(off + i * 8 + (le ? 0 : 4), le);
      const hi = view.getUint32(off + i * 8 + (le ? 4 : 0), le);
      if ((lo & 1) === 0) {
        const addr = hi * TWO32 + lo;
        if (!emit(addr)) break;
        added++;
        next = addr + 8;
      } else {
        for (let b = 1; b < 64; b++) {
          const bit = b < 32 ? (lo >>> b) & 1 : (hi >>> (b - 32)) & 1;
          if (bit && emit(next + (b - 1) * 8)) added++;
        }
        next += 63 * 8;
      }
    }
    bySection[RELOC_SECTION_NAMES[6]] = (bySection[RELOC_SECTION_NAMES[6]] ?? 0) + added;
  };

  let gotRelocFromTags = false;
  const relaR = regionOf(T(DT_RELA), T(DT_RELASZ));
  if (relaR) {
    parseRel(relaR.off, relaR.len, T(DT_RELAENT) ?? 24, true, 0);
    gotRelocFromTags = true;
  }
  const relR = regionOf(T(DT_REL), T(DT_RELSZ));
  if (relR) {
    parseRel(relR.off, relR.len, T(DT_RELENT) ?? 16, false, 2);
    gotRelocFromTags = true;
  }
  const jmpR = regionOf(T(DT_JMPREL), T(DT_PLTRELSZ));
  if (jmpR) {
    const isRela = (T(DT_PLTREL) ?? DT_RELA) === DT_RELA;
    parseRel(jmpR.off, jmpR.len, isRela ? 24 : 16, isRela, isRela ? 1 : 3);
    gotRelocFromTags = true;
  }
  const apRela = regionOf(
    T(DT_ANDROID_RELA) ?? T(DT_ANDROID_RELA_ALT),
    T(DT_ANDROID_RELASZ) ?? T(DT_ANDROID_RELASZ_ALT),
  );
  if (apRela) {
    parseAps2(apRela.off, apRela.len, true, 4);
    gotRelocFromTags = true;
  }
  const apRel = regionOf(
    T(DT_ANDROID_REL) ?? T(DT_ANDROID_REL_ALT),
    T(DT_ANDROID_RELSZ) ?? T(DT_ANDROID_RELSZ_ALT),
  );
  if (apRel) {
    parseAps2(apRel.off, apRel.len, false, 5);
    gotRelocFromTags = true;
  }
  const relrR = regionOf(T(DT_RELR) ?? T(DT_ANDROID_RELR), T(DT_RELRSZ) ?? T(DT_ANDROID_RELRSZ));
  if (relrR) {
    parseRelr(relrR.off, relrR.len);
    gotRelocFromTags = true;
  }

  // Fallback: section .rela.dyn / .rela.plt / .rel.dyn bila DT_* tidak memberi apa pun.
  if (!gotRelocFromTags && rb.count === 0) {
    const secs: Array<[string, boolean, number]> = [
      ['.rela.dyn', true, 0],
      ['.rela.plt', true, 1],
      ['.rel.dyn', false, 2],
    ];
    for (const [name, hasAddend, idx] of secs) {
      const s = elf.sectionByName.get(name);
      if (s && s.size > 0 && s.offset < bytes.length) {
        parseRel(s.offset, Math.min(s.size, bytes.length - s.offset), s.entsize, hasAddend, idx);
      }
    }
  }

  /* ---- jumlah simbol dynsym ---- */
  let symOff = -1;
  const symVa = T(DT_SYMTAB);
  const symEnt = Math.max(24, T(DT_SYMENT) ?? 24);
  if (symVa !== undefined) {
    const o = toOff(symVa);
    if (o !== null && o < bytes.length) symOff = o;
  }
  let symCount = 0;
  const dynsymSec = sections.find((s) => s.name === '.dynsym' || s.type === 11);
  if (symOff < 0 && dynsymSec && dynsymSec.offset < bytes.length) {
    symOff = dynsymSec.offset;
    symCount = Math.floor(dynsymSec.size / Math.max(24, dynsymSec.entsize || 24));
  }

  if (symOff >= 0 && symCount === 0) {
    const hashVa = T(DT_HASH);
    const gnuVa = T(DT_GNU_HASH);
    const hashOff = hashVa !== undefined ? toOff(hashVa) : null;
    const gnuOff = gnuVa !== undefined ? toOff(gnuVa) : null;
    if (hashOff !== null && hashOff + 8 <= bytes.length) {
      symCount = view.getUint32(hashOff + 4, le); // nchain
    } else if (gnuOff !== null && gnuOff + 16 <= bytes.length) {
      const nb = view.getUint32(gnuOff, le);
      const symoffset = view.getUint32(gnuOff + 4, le);
      const bloom = view.getUint32(gnuOff + 8, le);
      const buckets = gnuOff + 16 + bloom * 8;
      const chain = buckets + nb * 4;
      let maxB = 0;
      for (let i = 0; i < nb && buckets + i * 4 + 4 <= bytes.length; i++) {
        maxB = Math.max(maxB, view.getUint32(buckets + i * 4, le));
      }
      if (maxB < symoffset) {
        symCount = symoffset;
      } else {
        let idx = maxB;
        let guard = 0;
        while (guard++ < MAX_DYNSYM) {
          const p = chain + (idx - symoffset) * 4;
          if (p + 4 > bytes.length) break;
          if (view.getUint32(p, le) & 1) break;
          idx++;
        }
        symCount = idx + 1;
      }
    }
    if (symCount === 0 && strVa !== undefined && symVa !== undefined && strVa > symVa) {
      symCount = Math.floor((strVa - symVa) / symEnt);
    }
    if (symCount === 0) {
      let maxSym = 0;
      for (let i = 0; i < rb.count; i++) if (rb.sym[i] > maxSym) maxSym = rb.sym[i];
      symCount = maxSym > 0 ? maxSym + 1 : 0;
    }
  }
  if (symCount > MAX_DYNSYM) {
    warnings.push(`dynsym dipotong ke ${MAX_DYNSYM} entri.`);
    symCount = MAX_DYNSYM;
  }
  if (symOff >= 0 && symOff + symCount * symEnt > bytes.length) {
    symCount = Math.max(0, Math.floor((bytes.length - symOff) / symEnt));
  }

  /* ---- versi ---- */
  const verIndexFile = new Map<number, string>(); // vna_other -> nama file (lib)
  const verIndexName = new Map<number, string>(); // other / vd_ndx -> nama versi
  const verneedVa = T(DT_VERNEED);
  const verneedOff = verneedVa !== undefined ? toOff(verneedVa) : null;
  if (verneedOff !== null) {
    let p = verneedOff;
    const num = Math.min(T(DT_VERNEEDNUM) ?? 0, 4096);
    for (let i = 0; i < num && p + 16 <= bytes.length; i++) {
      const cnt = view.getUint16(p + 2, le);
      const file = str(view.getUint32(p + 4, le));
      const aux = view.getUint32(p + 8, le);
      const next = view.getUint32(p + 12, le);
      let a = p + aux;
      for (let j = 0; j < cnt && a + 16 <= bytes.length; j++) {
        const other = view.getUint16(a + 6, le) & 0x7fff;
        verIndexFile.set(other, file);
        verIndexName.set(other, str(view.getUint32(a + 8, le)));
        const an = view.getUint32(a + 12, le);
        if (an === 0) break;
        a += an;
      }
      if (next === 0) break;
      p += next;
    }
  }
  const verdefVa = T(DT_VERDEF);
  const verdefOff = verdefVa !== undefined ? toOff(verdefVa) : null;
  if (verdefOff !== null) {
    let p = verdefOff;
    const num = Math.min(T(DT_VERDEFNUM) ?? 0, 4096);
    for (let i = 0; i < num && p + 20 <= bytes.length; i++) {
      const ndx = view.getUint16(p + 4, le) & 0x7fff;
      const aux = view.getUint32(p + 12, le);
      const next = view.getUint32(p + 16, le);
      if (p + aux + 8 <= bytes.length && !verIndexName.has(ndx)) {
        verIndexName.set(ndx, str(view.getUint32(p + aux, le)));
      }
      if (next === 0) break;
      p += next;
    }
  }
  const versymVa = T(DT_VERSYM);
  const versymOff = versymVa !== undefined ? toOff(versymVa) : null;
  const versymAt = (i: number): number => {
    if (versymOff === null || versymOff + i * 2 + 2 > bytes.length) return 0;
    return view.getUint16(versymOff + i * 2, le) & 0x7fff;
  };

  /* ---- dynsym ---- */
  const symNames: string[] = new Array<string>(symCount).fill('');
  const symValue = new Float64Array(symCount);
  const symShndx = new Uint16Array(symCount);
  const imports: ImportEntry[] = [];
  const exports: ExportEntry[] = [];
  const importBySym = new Map<number, number>();

  for (let i = 1; i < symCount; i++) {
    const p = symOff + i * symEnt;
    if (p + 24 > bytes.length) break;
    const name = str(view.getUint32(p, le));
    const info = bytes[p + 4];
    const other = bytes[p + 5];
    const shndx = view.getUint16(p + 6, le);
    const value = u64(view, p + 8, le);
    const size = u64(view, p + 16, le);
    const bind = info >> 4;
    const type = info & 0x0f;
    symNames[i] = name;
    symValue[i] = value;
    symShndx[i] = shndx;
    if (!name) continue;

    const vIdx = versymAt(i);
    const version = vIdx >= 2 ? verIndexName.get(vIdx) ?? '' : '';

    if (shndx === 0) {
      let library = '';
      let libSource: ImportEntry['libSource'] = 'none';
      const vFile = vIdx >= 2 ? verIndexFile.get(vIdx) : undefined;
      if (vFile) {
        library = vFile;
        libSource = 'verneed';
      } else {
        const h = heuristicLib(name, needed);
        if (h) {
          library = h;
          libSource = 'heuristic';
        } else if (needed.length === 1) {
          library = needed[0];
          libSource = 'heuristic';
        }
      }
      const short = library ? shortLib(library) : '';
      importBySym.set(i, imports.length);
      imports.push({
        name,
        version,
        library,
        libSource,
        label: short ? `${name}@${short}` : name,
        symbolIndex: i,
        gotAddr: 0,
        pltAddr: 0,
        callSites: 0,
        binding: BIND_NAMES[bind] ?? String(bind),
        type: TYPE_NAMES[type] ?? String(type),
      });
    } else if (type !== 3 && type !== 4) {
      exports.push({
        name,
        address: value,
        size,
        binding: BIND_NAMES[bind] ?? String(bind),
        visibility: VIS_NAMES[other & 3] ?? 'DEFAULT',
        type: TYPE_NAMES[type] ?? String(type),
        version,
      });
    }
  }

  /* ---- tabel relokasi + resolve + slot GOT ---- */
  const n = rb.count;
  const table: RelocationTable = n === 0 ? emptyTable() : {
    count: n,
    offset: Float64Array.from(rb.offset),
    type: Uint16Array.from(rb.type),
    symbolIndex: Uint32Array.from(rb.sym),
    addend: Float64Array.from(rb.addend),
    targetVaddr: new Float64Array(n),
    section: Uint8Array.from(rb.section),
  };

  const gotToImport = new Map<number, number>();
  for (let i = 0; i < n; i++) {
    const type = table.type[i];
    const sym = table.symbolIndex[i];
    if (type === R_AARCH64_RELATIVE) {
      table.targetVaddr[i] = table.addend[i];
      continue;
    }
    if (type !== R_AARCH64_GLOB_DAT && type !== R_AARCH64_JUMP_SLOT && type !== R_AARCH64_ABS64) continue;
    if (sym <= 0 || sym >= symCount) continue;
    if (symShndx[sym] !== 0) {
      table.targetVaddr[i] = symValue[sym] + table.addend[i];
      continue;
    }
    const impIdx = importBySym.get(sym);
    if (impIdx === undefined) continue;
    const slot = table.offset[i];
    if (!gotToImport.has(slot)) gotToImport.set(slot, impIdx);
    const imp = imports[impIdx];
    // JUMP_SLOT lebih representatif untuk "alamat GOT" impor fungsi.
    if (imp.gotAddr === 0 || type === R_AARCH64_JUMP_SLOT) imp.gotAddr = slot;
  }

  /* ---- notes: build-id, android ident ---- */
  let buildId = '';
  let android: AndroidIdent | null = null;
  const readNotes = (off: number, len: number): void => {
    let p = off;
    const end = Math.min(bytes.length, off + len);
    let guard = 0;
    while (p + 12 <= end && guard++ < 64) {
      const nameSz = view.getUint32(p, le);
      const descSz = view.getUint32(p + 4, le);
      const type = view.getUint32(p + 8, le);
      const nameOff = p + 12;
      const descOff = nameOff + ((nameSz + 3) & ~3);
      const next = descOff + ((descSz + 3) & ~3);
      if (descOff + descSz > end) break;
      const name = readCString(bytes, nameOff, Math.min(nameSz, 32));
      if (name === 'GNU' && type === 3 && !buildId) {
        buildId = hex(bytes.subarray(descOff, descOff + descSz));
      } else if (name === 'Android' && type === 1 && !android && descSz >= 4) {
        android = {
          apiLevel: view.getUint32(descOff, le),
          ndkVersion: descSz >= 68 ? readCString(bytes, descOff + 4, 64) : '',
          ndkBuild: descSz >= 132 ? readCString(bytes, descOff + 68, 64) : '',
        };
      }
      p = next;
    }
  };
  const noteHeaders = programHeaders.filter((x) => x.type === PT_NOTE && x.filesz >= 12);
  if (noteHeaders.length > 0) {
    for (const ph of noteHeaders) readNotes(ph.offset, ph.filesz);
  } else {
    for (const s of sections) if (s.type === SHT_NOTE && s.size >= 12) readNotes(s.offset, s.size);
  }

  const found =
    dyn.source !== 'none' || rb.count > 0 || imports.length > 0 || exports.length > 0;
  if (!found) warnings.push('Tidak ada informasi dinamis (PT_DYNAMIC/.dynamic) pada berkas ini.');
  if (dyn.source === 'dynamic-segment' && sections.length === 0) {
    warnings.push('Section header tidak ada: .dynsym/.dynstr/relokasi dibaca via PT_DYNAMIC (DT_*).');
  }
  if (!buildId && !android) {
    // tidak diwajibkan; tanpa peringatan
  }

  const info: NativeDynamicInfo = {
    found,
    source: dyn.source,
    soname,
    needed,
    neededTagCount: dyn.needed.length,
    dynstrResolved,
    buildId,
    android,
    abi: elf.header.eMachine === 183 ? 'arm64-v8a' : elf.header.eMachineName,
    relocCount: n,
    relocBySection: bySection,
    usedApackedRelocs: apsUsed,
    relocations: table,
    symNames,
    imports,
    exports,
    pltStubCount: 0,
    warnings,
  };
  return { info, gotToImport };
}

/* ------------------------------------------------------------------ deteksi stub PLT */

const W_ADRP_X16_MASK = 0x9f00001f;
const W_ADRP_X16 = 0x90000010;
const W_LDR_X17_X16_MASK = 0xffc003ff;
const W_LDR_X17_X16 = 0xf9400211;
const W_ADD_X16_X16_MASK = 0xffc003ff;
const W_ADD_X16_X16 = 0x91000210;
const W_BR_X17 = 0xd61f0220;

interface PltRegion {
  addr: number;
  off: number;
  len: number;
}

/** Scan word ringan (tanpa decode) mencari klaster stub ADRP/LDR/ADD/BR pada segmen eksekusi. */
function scanPltClusters(elf: ParsedElfFile): PltRegion[] {
  const { view, bytes, programHeaders } = elf;
  const le = elf.header.littleEndian;
  const out: PltRegion[] = [];
  let budget = 64 * 1024 * 1024;

  for (const ph of programHeaders) {
    if (ph.type !== PT_LOAD || (ph.flags & 1) === 0 || ph.filesz < 16) continue;
    const len = Math.min(ph.filesz, bytes.length - ph.offset, budget);
    if (len < 16) continue;
    budget -= len;
    const end = ph.offset + len - 16;
    let start = -1;
    let last = -1;
    const flush = (): void => {
      if (start >= 0 && out.length < 64) {
        const s = Math.max(ph.offset, start - 8);
        const e = Math.min(ph.offset + len, last + 24);
        out.push({ addr: ph.vaddr + (s - ph.offset), off: s, len: e - s });
      }
      start = -1;
    };
    for (let o = ph.offset; o <= end; o += 4) {
      const w0 = view.getUint32(o, le);
      if (((w0 & W_ADRP_X16_MASK) >>> 0) !== W_ADRP_X16) continue;
      if (((view.getUint32(o + 4, le) & W_LDR_X17_X16_MASK) >>> 0) !== W_LDR_X17_X16) continue;
      if (view.getUint32(o + 12, le) !== W_BR_X17) continue;
      if (start >= 0 && o - last > 64) flush();
      if (start < 0) start = o;
      last = o;
    }
    flush();
  }
  return out;
}

function gotFromWords(w0: number, w1: number, pc: number): number {
  const immlo = (w0 >>> 29) & 3;
  const immhi = (w0 >>> 5) & 0x7ffff;
  let imm = (immhi << 2) | immlo;
  if (imm & 0x100000) imm -= 0x200000;
  const page = (Math.floor(pc / 4096) + imm) * 4096;
  return page + ((w1 >>> 10) & 0xfff) * 8;
}

/**
 * Kenali stub PLT ARM64 (adrp x16 / ldr x17,[x16,#off] / add x16,x16,#off / br x17) lewat
 * Capstone detail API, hanya pada rentang .plt (atau klaster hasil scan word bila section hilang).
 * Mengisi pltAddr/gotAddr impor dan mengembalikan resolver anotasi.
 */
export function detectPltStubs(elf: ParsedElfFile, parse: DynamicParse): ImportResolver {
  const { info, gotToImport } = parse;
  const { bytes, view } = elf;
  const le = elf.header.littleEndian;
  const resolver: ImportResolver = { byPlt: new Map(), byGot: new Map() };

  // Semua slot GOT (JUMP_SLOT / GLOB_DAT / ABS64) yang menunjuk impor.
  for (const [slot, idx] of gotToImport) {
    const imp = info.imports[idx];
    resolver.byGot.set(slot, { name: imp.name, label: imp.label, gotAddr: slot, pltAddr: 0 });
  }
  if (gotToImport.size === 0) return resolver;

  const regions: PltRegion[] = [];
  for (const name of ['.plt', '.plt.got', '.plt.sec']) {
    const s = elf.sectionByName.get(name);
    if (s && s.addr > 0 && s.size >= 16 && s.offset < bytes.length) {
      regions.push({
        addr: s.addr,
        off: s.offset,
        len: Math.min(s.size, bytes.length - s.offset, 8 * 1024 * 1024),
      });
    }
  }

  const processRegion = (r: PltRegion): number => {
    const words = Math.floor(r.len / 4);
    if (words < 4) return 0;
    const details = decodeDetailRange(bytes.subarray(r.off, r.off + words * 4), r.addr);
    let found = 0;
    for (let k = 0; k + 3 < words; k++) {
      const pc = r.addr + k * 4;
      let gotAddr = -1;
      const d0 = details?.[k];
      const d1 = details?.[k + 1];
      const d2 = details?.[k + 2];
      const d3 = details?.[k + 3];
      if (d0 && d1 && d2 && d3) {
        if (d3.mnemonic !== 'br' || d3.ops[0]?.reg !== 17) continue;
        const s0 = semFromDetail(d0);
        const s1 = semFromDetail(d1);
        const s2 = semFromDetail(d2);
        if (s0.k !== 'adrp' || s0.rd !== 16 || s0.page === null) continue;
        if (s1.k !== 'ldr' || s1.base !== 16 || s1.off === null || d1.ops[0]?.reg !== 17) continue;
        if (s2.k !== 'add' || s2.rd !== 16 || s2.rn !== 16) continue;
        gotAddr = s0.page + s1.off;
      } else {
        const o = r.off + k * 4;
        const w0 = view.getUint32(o, le);
        const w1 = view.getUint32(o + 4, le);
        if (((w0 & W_ADRP_X16_MASK) >>> 0) !== W_ADRP_X16) continue;
        if (((w1 & W_LDR_X17_X16_MASK) >>> 0) !== W_LDR_X17_X16) continue;
        if (((view.getUint32(o + 8, le) & W_ADD_X16_X16_MASK) >>> 0) !== W_ADD_X16_X16) continue;
        if (view.getUint32(o + 12, le) !== W_BR_X17) continue;
        gotAddr = gotFromWords(w0, w1, pc);
      }

      const idx = gotToImport.get(gotAddr);
      if (idx === undefined) continue; // mis. PLT0 (GOT[2]) atau slot tanpa relokasi
      const imp = info.imports[idx];
      const prev = details?.[k - 1];
      const start = k > 0 && prev && prev.mnemonic === 'bti' ? pc - 4 : pc;
      const ref: ImportRef = { name: imp.name, label: imp.label, gotAddr, pltAddr: start };
      if (!resolver.byPlt.has(start)) {
        resolver.byPlt.set(start, ref);
        found++;
      }
      if (start !== pc && !resolver.byPlt.has(pc)) resolver.byPlt.set(pc, ref);
      if (imp.pltAddr === 0) imp.pltAddr = start;
      if (imp.gotAddr === 0) imp.gotAddr = gotAddr;
      k += 3;
    }
    return found;
  };

  let total = 0;
  for (const r of regions) total += processRegion(r);
  if (total === 0) {
    for (const r of scanPltClusters(elf)) total += processRegion(r);
  }

  info.pltStubCount = total;
  // Perbarui resolver GOT dengan pltAddr terbaru.
  for (const [slot, idx] of gotToImport) {
    const ref = resolver.byGot.get(slot);
    if (ref) ref.pltAddr = info.imports[idx].pltAddr;
  }
  return resolver;
}

/** Terapkan jumlah call site (dari scan xref fase 1) ke daftar impor. */
export function applyCallSites(
  info: NativeDynamicInfo,
  resolver: ImportResolver,
  counts: Map<number, number>,
): void {
  if (counts.size === 0) return;
  const byImportPlt = new Map<number, ImportEntry>();
  for (const imp of info.imports) if (imp.pltAddr > 0) byImportPlt.set(imp.pltAddr, imp);
  for (const [addr, c] of counts) {
    const ref = resolver.byPlt.get(addr);
    const imp = ref ? byImportPlt.get(ref.pltAddr) : undefined;
    if (imp) imp.callSites += c;
  }
}
