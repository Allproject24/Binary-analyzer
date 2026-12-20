import { GoMemory, PF_R, PF_X, readU64 } from './goReloc';

const textDecoder = new TextDecoder('utf-8', { fatal: false });

/* ------------------------------------------------------------------ abi.Name */

export interface AbiName {
  name: string;
  tag: string;
  jsonTag: string;
  /** Offset nama pkgPath relatif terhadap types (0 bila tidak ada). */
  pkgPathOff: number;
  exported: boolean;
  embedded: boolean;
}

function readUvarintAt(
  bytes: Uint8Array,
  offset: number,
  limit: number,
): { value: number; next: number } | null {
  let x = 0;
  let mul = 1;
  for (let i = 0; i < 5; i++) {
    const idx = offset + i;
    if (idx >= limit || idx >= bytes.length) return null;
    const b = bytes[idx];
    x += (b & 0x7f) * mul;
    if (b < 0x80) return { value: x, next: idx + 1 };
    mul *= 128;
  }
  return null;
}

function extractJsonTag(tag: string): string {
  if (!tag) return '';
  const m = /\bjson:"([^"]*)"/.exec(tag);
  if (!m) return '';
  return m[1].split(',')[0] ?? m[1];
}

function isPrintableName(bytes: Uint8Array, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    const b = bytes[i];
    if (b < 0x20 || b === 0x7f) return false;
  }
  return true;
}

/**
 * Decode internal/abi.Name:
 *   byte flags (bit0 exported, bit1 tag, bit2 pkgPath, bit3 embedded)
 *   uvarint nameLen + nama; [uvarint tagLen + tag]; [int32 pkgPath nameOff]
 * Mengembalikan null bila tidak terbaca atau nama tidak printable.
 */
export function readAbiName(mem: GoMemory, va: number): AbiName | null {
  const seg = mem.segmentAt(va);
  if (!seg) return null;
  const off = seg.offset + (va - seg.vaddr);
  const limit = Math.min(mem.bytes.length, seg.offset + seg.filesz);
  if (off + 3 > limit) return null;

  const flags = mem.bytes[off];
  const nl = readUvarintAt(mem.bytes, off + 1, limit);
  if (!nl || nl.value > 4096) return null;
  const nameStart = nl.next;
  const nameEnd = nameStart + nl.value;
  if (nameEnd > limit) return null;
  if (!isPrintableName(mem.bytes, nameStart, nameEnd)) return null;

  const name = textDecoder.decode(mem.bytes.subarray(nameStart, nameEnd));
  let cursor = nameEnd;
  let tag = '';
  if ((flags & 0x02) !== 0) {
    const tl = readUvarintAt(mem.bytes, cursor, limit);
    if (tl && tl.value <= 4096 && tl.next + tl.value <= limit) {
      tag = textDecoder.decode(mem.bytes.subarray(tl.next, tl.next + tl.value));
      cursor = tl.next + tl.value;
    }
  }
  let pkgPathOff = 0;
  if ((flags & 0x04) !== 0 && cursor + 4 <= limit) {
    pkgPathOff = mem.view.getInt32(cursor, mem.le);
  }
  return {
    name,
    tag,
    jsonTag: extractJsonTag(tag),
    pkgPathOff,
    exported: (flags & 0x01) !== 0,
    embedded: (flags & 0x08) !== 0,
  };
}

/* ------------------------------------------------------------------ validasi _type */

/**
 * Validasi header abi.Type di types+rel: kind, size, ptrdata, nameOff, typeOff, nama printable.
 * Mengembalikan alasan penolakan, atau null bila valid.
 */
export function checkTypeDescriptor(
  mem: GoMemory,
  types: number,
  etypes: number,
  rel: number,
): string | null {
  if (rel <= 0 || types + rel >= etypes) {
    return `offset typelink ${rel} di luar rentang types/etypes`;
  }
  const va = types + rel;
  const size = mem.rawU64(va);
  const ptrdata = mem.rawU64(va + 8);
  const tflag = mem.u8(va + 20);
  const kindByte = mem.u8(va + 23);
  const nameOff = mem.i32(va + 40);
  const typeOff = mem.i32(va + 44);
  if (size === null || ptrdata === null || tflag === null || kindByte === null) {
    return `header _type tidak terbaca pada 0x${va.toString(16)}`;
  }
  const kind = kindByte & 0x1f;
  if (kind === 0 || kind > 26) return `kind ${kind} tidak valid pada 0x${va.toString(16)}`;
  if (size > 0x40000000) return `size ${size} tidak wajar pada 0x${va.toString(16)}`;
  if (ptrdata > size) return `ptrdata ${ptrdata} melebihi size ${size} pada 0x${va.toString(16)}`;
  if (nameOff === null || nameOff <= 0 || types + nameOff >= etypes) {
    return `nameOff ${nameOff} di luar rentang types/etypes pada 0x${va.toString(16)}`;
  }
  if (typeOff === null || typeOff < 0 || (typeOff > 0 && types + typeOff >= etypes)) {
    return `typeOff ${typeOff} di luar rentang types/etypes pada 0x${va.toString(16)}`;
  }
  const nm = readAbiName(mem, types + nameOff);
  if (!nm || nm.name.length === 0) {
    return `nama tipe tidak terbaca atau tidak printable pada 0x${(types + nameOff).toString(16)}`;
  }
  return null;
}

/* ------------------------------------------------------------------ pcHeader */

export interface PcHeaderInfo {
  va: number;
  magic: number;
  magicName: string;
  goFormat: string;
  minLC: number;
  ptrSize: number;
  nfunc: number;
  nfiles: number;
  textStart: number;
  hasTextStart: boolean;
  funcnameOffset: number;
  cuOffset: number;
  filetabOffset: number;
  pctabOffset: number;
  pclnOffset: number;
  textRelaxed: boolean;
}

export interface PcHeaderScan {
  candidates: PcHeaderInfo[];
  magicHits: number;
  rejections: string[];
}

interface MagicSpec {
  magic: number;
  name: string;
  format: string;
  hasTextStart: boolean;
}

const MAGICS: Record<number, MagicSpec> = {
  0xf1: { magic: 0xfffffff1, name: '0xFFFFFFF1', format: 'Go 1.20+', hasTextStart: true },
  0xf0: { magic: 0xfffffff0, name: '0xFFFFFFF0', format: 'Go 1.18/1.19', hasTextStart: true },
  0xfa: { magic: 0xfffffffa, name: '0xFFFFFFFA', format: 'Go 1.16/1.17', hasTextStart: false },
};

function validatePcHeader(
  mem: GoMemory,
  va: number,
  spec: MagicSpec,
  relaxText: boolean,
): PcHeaderInfo | string {
  const at = `0x${va.toString(16)}`;
  const minLC = mem.u8(va + 6);
  const ptrSize = mem.u8(va + 7);
  if (minLC === null || ptrSize === null) return `pcHeader ${at}: header tidak terbaca`;
  if (minLC !== 1 && minLC !== 2 && minLC !== 4) return `pcHeader ${at}: minLC ${minLC} tidak valid`;
  if (ptrSize !== 4 && ptrSize !== 8) return `pcHeader ${at}: ptrSize ${ptrSize} tidak valid`;

  const nfunc = mem.uint(va + 8, ptrSize);
  const nfiles = mem.uint(va + 8 + ptrSize, ptrSize);
  if (nfunc === null || nfiles === null) return `pcHeader ${at}: nfunc/nfiles tidak terbaca`;
  if (nfunc <= 0 || nfunc > 4_000_000) return `pcHeader ${at}: nfunc ${nfunc} tidak wajar`;
  if (nfiles > 2_000_000) return `pcHeader ${at}: nfiles ${nfiles} tidak wajar`;

  let textStart = 0;
  let textRelaxed = false;
  let offsBase = 8 + 2 * ptrSize;
  if (spec.hasTextStart) {
    const ts = ptrSize === 8 ? mem.ptr(va + 8 + 2 * ptrSize) : mem.u32(va + 8 + 2 * ptrSize);
    offsBase = 8 + 3 * ptrSize;
    if (ts !== null && ts > 0 && mem.isIn(ts, PF_X)) {
      textStart = ts;
    } else if (relaxText && ts === 0 && mem.elf.header.eType === 3) {
      textRelaxed = true;
    } else {
      return `pcHeader ${at}: textStart ${ts === null ? 'tidak terbaca' : '0x' + ts.toString(16)} tidak berada di segmen executable`;
    }
  }

  const offs: number[] = [];
  for (let i = 0; i < 5; i++) {
    const v = mem.uint(va + offsBase + i * ptrSize, ptrSize);
    if (v === null) return `pcHeader ${at}: tabel offset tidak terbaca`;
    offs.push(v);
  }
  const remaining = mem.remainingAt(va);
  const names = ['funcname', 'cu', 'filetab', 'pctab', 'pcln'];
  for (let i = 0; i < offs.length; i++) {
    if (offs[i] <= 0 || offs[i] >= remaining) {
      return `pcHeader ${at}: offset ${names[i]} (${offs[i]}) di luar batas segmen`;
    }
    if (i > 0 && offs[i] < offs[i - 1]) {
      return `pcHeader ${at}: offset ${names[i]} tidak berurutan`;
    }
  }

  return {
    va,
    magic: spec.magic,
    magicName: spec.name,
    goFormat: spec.format,
    minLC,
    ptrSize,
    nfunc,
    nfiles,
    textStart,
    hasTextStart: spec.hasTextStart,
    funcnameOffset: offs[0],
    cuOffset: offs[1],
    filetabOffset: offs[2],
    pctabOffset: offs[3],
    pclnOffset: offs[4],
    textRelaxed,
  };
}

/** Pindai seluruh PT_LOAD yang dapat dibaca untuk magic pclntab Go (tanpa bergantung nama section). */
export function scanPcHeaders(mem: GoMemory, relaxText: boolean): PcHeaderScan {
  const candidates: PcHeaderInfo[] = [];
  const rejections: string[] = [];
  let magicHits = 0;
  const { bytes } = mem;

  for (const seg of mem.segs) {
    if ((seg.flags & PF_R) === 0) continue;
    const end = Math.min(bytes.length, seg.offset + seg.filesz) - 8;
    for (let i = seg.offset; i <= end; i++) {
      if (bytes[i + 3] !== 0xff) continue;
      if (bytes[i + 2] !== 0xff || bytes[i + 1] !== 0xff) continue;
      const spec = MAGICS[bytes[i]];
      if (!spec) continue;
      if (bytes[i + 4] !== 0 || bytes[i + 5] !== 0) continue;
      magicHits++;
      const va = seg.vaddr + (i - seg.offset);
      const res = validatePcHeader(mem, va, spec, relaxText);
      if (typeof res === 'string') {
        if (rejections.length < 16) rejections.push(res);
      } else {
        candidates.push(res);
      }
    }
  }
  return { candidates, magicHits, rejections };
}

/* ------------------------------------------------------------------ versi Go */

export interface GoVersionInfo {
  version: string;
  minor: number;
  source: string;
}

const BUILDINFO_MAGIC = [
  0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66, 0x3a,
];

function minorFromVersion(version: string): number {
  const m = /go1\.(\d+)/.exec(version);
  return m ? parseInt(m[1], 10) : 0;
}

function readGoStringHeader(mem: GoMemory, va: number, ptrSize: number): string | null {
  const dataVa = ptrSize === 8 ? mem.ptr(va) : mem.u32(va);
  const len = mem.uint(va + ptrSize, ptrSize);
  if (dataVa === null || len === null || len <= 0 || len > 256) return null;
  const off = mem.offsetOf(dataVa, len);
  if (off === null) return null;
  return textDecoder.decode(mem.bytes.subarray(off, off + len));
}

/** Deteksi versi Go dari buildinfo (magic "\xff Go buildinf:"), lalu dari format pcHeader. */
export function detectGoVersion(
  mem: GoMemory,
  hintVersion: string,
  pc: PcHeaderInfo | null,
): GoVersionInfo {
  if (hintVersion) {
    const minor = minorFromVersion(hintVersion);
    if (minor > 0) return { version: hintVersion, minor, source: 'buildinfo' };
  }

  const { bytes } = mem;
  for (const seg of mem.segs) {
    const end = Math.min(bytes.length, seg.offset + seg.filesz) - 32;
    for (let i = seg.offset; i <= end; i++) {
      if (bytes[i] !== 0xff || bytes[i + 1] !== 0x20) continue;
      let match = true;
      for (let k = 2; k < BUILDINFO_MAGIC.length; k++) {
        if (bytes[i + k] !== BUILDINFO_MAGIC[k]) {
          match = false;
          break;
        }
      }
      if (!match) continue;

      const ptrSize = bytes[i + 14];
      const flags = bytes[i + 15];
      let version = '';
      if ((flags & 0x02) !== 0) {
        const limit = Math.min(bytes.length, i + 32 + 128);
        const vl = readUvarintAt(bytes, i + 32, limit);
        if (vl && vl.value > 0 && vl.value < 96 && vl.next + vl.value <= limit) {
          version = textDecoder.decode(bytes.subarray(vl.next, vl.next + vl.value));
        }
      } else if (ptrSize === 8 || ptrSize === 4) {
        const va = seg.vaddr + (i - seg.offset);
        const verPtr = ptrSize === 8 ? mem.ptr(va + 16) : mem.u32(va + 16);
        if (verPtr !== null && verPtr > 0) version = readGoStringHeader(mem, verPtr, ptrSize) ?? '';
      }
      const minor = minorFromVersion(version);
      if (minor > 0) return { version, minor, source: 'buildinfo (magic scan)' };
    }
  }

  if (pc) {
    if (pc.magic === 0xfffffff1) return { version: 'go1.20+ (dari pcHeader)', minor: 20, source: 'pcHeader' };
    if (pc.magic === 0xfffffff0) return { version: 'go1.18/1.19 (dari pcHeader)', minor: 18, source: 'pcHeader' };
    return { version: 'go1.16/1.17 (dari pcHeader)', minor: 16, source: 'pcHeader' };
  }
  return { version: '', minor: 0, source: 'tidak terdeteksi' };
}

/* ------------------------------------------------------------------ moduledata */

interface MdLayout {
  name: string;
  text: number;
  etext: number;
  types: number;
  etypes: number;
  typelinks: number;
}

/** Offset moduledata (ptrSize 8) per rentang versi Go. */
const LAYOUT_GO120: MdLayout = {
  name: 'moduledata go1.20+',
  text: 176,
  etext: 184,
  types: 296,
  etypes: 304,
  typelinks: 352,
};
const LAYOUT_GO118: MdLayout = {
  name: 'moduledata go1.18-1.19',
  text: 176,
  etext: 184,
  types: 280,
  etypes: 288,
  typelinks: 336,
};
const LAYOUT_GO116: MdLayout = {
  name: 'moduledata go1.16-1.17',
  text: 176,
  etext: 184,
  types: 280,
  etypes: 288,
  typelinks: 320,
};

function orderedLayouts(minor: number): MdLayout[] {
  const all = [LAYOUT_GO120, LAYOUT_GO118, LAYOUT_GO116];
  let first: MdLayout;
  if (minor >= 20) first = LAYOUT_GO120;
  else if (minor >= 18) first = LAYOUT_GO118;
  else if (minor >= 16) first = LAYOUT_GO116;
  else return all;
  return [first, ...all.filter((l) => l !== first)];
}

export interface ModuleDataInfo {
  va: number;
  layout: string;
  pcHeaderVa: number;
  text: number;
  etext: number;
  types: number;
  etypes: number;
  typelinksVa: number;
  typelinkOffsets: number[];
  typelinkSampled: number;
  typelinkValid: number;
  score: number;
}

export interface ModuleDataScan {
  found: ModuleDataInfo | null;
  candidatesChecked: number;
  lastRejection: string;
  rejections: string[];
}

interface CandidateResult {
  info: ModuleDataInfo | null;
  reason: string;
}

function readTypelinkSlice(
  mem: GoMemory,
  base: number,
  typelinksOff: number,
  types: number,
  etypes: number,
): { va: number; offsets: number[]; sampled: number; valid: number; reason: string } | string {
  const tp = mem.ptr(base + typelinksOff);
  const len = mem.rawU64(base + typelinksOff + 8);
  const cap = mem.rawU64(base + typelinksOff + 16);
  if (tp === null || len === null || cap === null) return 'slice typelinks tidak terbaca';
  if (!mem.isIn(tp, PF_R)) return `typelinks.ptr 0x${tp.toString(16)} tidak berada di segmen readable`;
  if (len <= 0 || len > 5_000_000) return `typelinks.len ${len} tidak wajar`;
  if (cap < len) return `typelinks.cap ${cap} lebih kecil dari len ${len}`;
  const off = mem.offsetOf(tp, len * 4);
  if (off === null) return 'data typelinks melewati batas segmen';

  const offsets: number[] = new Array(len);
  for (let i = 0; i < len; i++) offsets[i] = mem.view.getInt32(off + i * 4, mem.le);

  const sampleCount = Math.min(len, 64);
  let valid = 0;
  let lastReason = '';
  for (let s = 0; s < sampleCount; s++) {
    const idx = sampleCount === len ? s : Math.floor((s * (len - 1)) / (sampleCount - 1));
    const reason = checkTypeDescriptor(mem, types, etypes, offsets[idx]);
    if (reason === null) valid++;
    else lastReason = reason;
  }
  const need = sampleCount < 8 ? sampleCount : Math.ceil(sampleCount * 0.85);
  if (valid < need) {
    return `entri typelinks valid ${valid}/${sampleCount} (minimal ${need}); alasan terakhir: ${lastReason}`;
  }
  return { va: tp, offsets, sampled: sampleCount, valid, reason: '' };
}

function validateWithLayout(
  mem: GoMemory,
  base: number,
  layout: MdLayout,
  pc: PcHeaderInfo | null,
): CandidateResult {
  const at = `moduledata 0x${base.toString(16)} (${layout.name})`;
  const text = mem.ptr(base + layout.text);
  const etext = mem.ptr(base + layout.etext);
  if (text === null || etext === null) return { info: null, reason: `${at}: text/etext tidak terbaca` };
  if (!mem.isIn(text, PF_X)) return { info: null, reason: `${at}: text 0x${text.toString(16)} bukan segmen executable` };
  if (etext < text || (etext > text && !mem.isIn(etext - 1, PF_X))) {
    return { info: null, reason: `${at}: etext 0x${etext.toString(16)} tidak valid terhadap text` };
  }

  const types = mem.ptr(base + layout.types);
  const etypes = mem.ptr(base + layout.etypes);
  if (types === null || etypes === null) return { info: null, reason: `${at}: types/etypes tidak terbaca` };
  if (!(types < etypes) || etypes - types > 0x40000000) {
    return { info: null, reason: `${at}: types/etypes tidak valid (0x${types.toString(16)}..0x${etypes.toString(16)})` };
  }
  if (!mem.isIn(types, PF_R) || !mem.isIn(etypes - 1, PF_R)) {
    return { info: null, reason: `${at}: types/etypes di luar segmen PF_R` };
  }

  const tl = readTypelinkSlice(mem, base, layout.typelinks, types, etypes);
  if (typeof tl === 'string') return { info: null, reason: `${at}: ${tl}` };

  let score = 4;
  if (pc) {
    const checks: Array<[number, number]> = [
      [8, pc.funcnameOffset],
      [32, pc.cuOffset],
      [56, pc.filetabOffset],
      [80, pc.pctabOffset],
      [104, pc.pclnOffset],
    ];
    for (const [off, rel] of checks) {
      if (mem.ptr(base + off) === pc.va + rel) score++;
    }
    if (pc.hasTextStart && pc.textStart === text) score++;
  }
  if (tl.valid === tl.sampled) score++;

  return {
    info: {
      va: base,
      layout: layout.name,
      pcHeaderVa: pc ? pc.va : 0,
      text,
      etext,
      types,
      etypes,
      typelinksVa: tl.va,
      typelinkOffsets: tl.offsets,
      typelinkSampled: tl.sampled,
      typelinkValid: tl.valid,
      score,
    },
    reason: '',
  };
}

/** Layout generik: cari pasangan text/etext, types/etypes dan slice typelinks lewat pemindaian struktur. */
function validateGeneric(mem: GoMemory, base: number, pc: PcHeaderInfo | null): CandidateResult {
  const at = `moduledata 0x${base.toString(16)} (pemindaian struktur)`;
  let lastReason = 'tidak ada pasangan types/etypes yang cocok';
  for (let p = 120; p <= 720; p += 8) {
    const a = mem.ptr(base + p);
    const b = mem.ptr(base + p + 8);
    if (a === null || b === null || !(a < b) || b - a > 0x40000000) continue;
    if (!mem.isIn(a, PF_R) || !mem.isIn(b - 1, PF_R)) continue;
    if (!(b - a >= 4096)) continue;

    for (let q = p + 16; q <= p + 16 + 120; q += 8) {
      const tl = readTypelinkSlice(mem, base, q, a, b);
      if (typeof tl === 'string') {
        lastReason = tl;
        continue;
      }
      let textOff = -1;
      for (let r = 144; r < p; r += 8) {
        const x = mem.ptr(base + r);
        const y = mem.ptr(base + r + 8);
        if (x !== null && y !== null && x <= y && mem.isIn(x, PF_X) && (y === x || mem.isIn(y - 1, PF_X))) {
          textOff = r;
          break;
        }
      }
      if (textOff < 0) {
        lastReason = 'pasangan text/etext tidak ditemukan';
        continue;
      }
      const text = mem.ptr(base + textOff) as number;
      const etext = mem.ptr(base + textOff + 8) as number;
      return {
        info: {
          va: base,
          layout: `generik (types@+${p}, typelinks@+${q})`,
          pcHeaderVa: pc ? pc.va : 0,
          text,
          etext,
          types: a,
          etypes: b,
          typelinksVa: tl.va,
          typelinkOffsets: tl.offsets,
          typelinkSampled: tl.sampled,
          typelinkValid: tl.valid,
          score: 3,
        },
        reason: '',
      };
    }
  }
  return { info: null, reason: `${at}: ${lastReason}` };
}

/** Kumpulkan slot 8-byte yang (setelah relokasi) menunjuk ke VA pcHeader. */
function collectCandidateSlots(mem: GoMemory, pcVa: number): number[] {
  const out = new Set<number>();
  for (const [slot, addend] of mem.relocs) {
    if (addend === pcVa && mem.segmentAt(slot)) out.add(slot);
    if (out.size >= 256) break;
  }
  for (const seg of mem.segs) {
    if ((seg.flags & PF_X) !== 0) continue;
    const start = (8 - (seg.vaddr % 8)) % 8;
    for (let o = start; o + 8 <= seg.filesz; o += 8) {
      const va = seg.vaddr + o;
      if (mem.relocs.has(va)) continue;
      if (readU64(mem.view, seg.offset + o, mem.le) === pcVa) out.add(va);
      if (out.size >= 256) return Array.from(out);
    }
  }
  return Array.from(out);
}

export function findModuledata(
  mem: GoMemory,
  pcHeaders: PcHeaderInfo[],
  goMinor: number,
  symbolCandidates: number[],
): ModuleDataScan {
  const layouts = orderedLayouts(goMinor);
  const rejections: string[] = [];
  let candidatesChecked = 0;
  let best: ModuleDataInfo | null = null;

  const consider = (base: number, pc: PcHeaderInfo | null): void => {
    candidatesChecked++;
    let local: ModuleDataInfo | null = null;
    for (const layout of layouts) {
      const res = validateWithLayout(mem, base, layout, pc);
      if (res.info) {
        local = res.info;
        break;
      }
      if (rejections.length < 24) rejections.push(res.reason);
    }
    if (!local) {
      const res = validateGeneric(mem, base, pc);
      if (res.info) local = res.info;
      else if (rejections.length < 24) rejections.push(res.reason);
    }
    if (local && (!best || local.score > best.score)) best = local;
  };

  const seen = new Set<number>();
  for (const pc of pcHeaders) {
    const slots = collectCandidateSlots(mem, pc.va);
    for (const base of slots) {
      if (seen.has(base)) continue;
      seen.add(base);
      consider(base, pc);
    }
  }
  for (const sym of symbolCandidates) {
    if (seen.has(sym)) continue;
    seen.add(sym);
    const pointed = mem.ptr(sym);
    const pc = pcHeaders.find((h) => h.va === pointed) ?? null;
    consider(sym, pc);
  }

  const lastRejection = rejections.length > 0 ? rejections[rejections.length - 1] : '';
  return { found: best, candidatesChecked, lastRejection, rejections };
}
