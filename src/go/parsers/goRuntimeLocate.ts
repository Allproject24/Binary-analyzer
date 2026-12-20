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

export interface TypeCheckFailure {
  /** range | alignment | kind | size | ptrdata | nameOff | typeOff | name */
  category: string;
  detail: string;
}

export interface TypeInspection {
  failure: TypeCheckFailure | null;
  size: number;
  ptrdata: number;
  kind: number;
  tflag: number;
  nameOff: number;
  typeOff: number;
  name: string;
}

function failedInspection(category: string, detail: string): TypeInspection {
  return {
    failure: { category, detail },
    size: 0,
    ptrdata: 0,
    kind: 0,
    tflag: 0,
    nameOff: 0,
    typeOff: 0,
    name: '',
  };
}

const VALID_ALIGNS = new Set([1, 2, 4, 8]);

/**
 * Periksa header abi.Type pada alamat `va`. Offset nama dan tipe dihitung dari `types`
 * dan hanya disyaratkan berada di segmen readable (bukan jendela sempit types..etypes).
 * Dengan `strictAlign`, Align_ dan FieldAlign_ juga harus berupa 1, 2, 4, atau 8.
 */
export function inspectType(
  mem: GoMemory,
  types: number,
  va: number,
  strictAlign: boolean,
): TypeInspection {
  const at = `0x${va.toString(16)}`;
  if (va % 8 !== 0) return failedInspection('alignment', `alamat _type ${at} tidak 8-byte aligned`);
  if (!mem.isIn(va, PF_R)) return failedInspection('range', `alamat _type ${at} di luar segmen readable`);
  const size = mem.rawU64(va);
  const ptrdata = mem.rawU64(va + 8);
  const tflag = mem.u8(va + 20);
  const align = mem.u8(va + 21);
  const fieldAlign = mem.u8(va + 22);
  const kindByte = mem.u8(va + 23);
  const nameOff = mem.i32(va + 40);
  const typeOff = mem.i32(va + 44);
  if (
    size === null ||
    ptrdata === null ||
    tflag === null ||
    align === null ||
    fieldAlign === null ||
    kindByte === null ||
    nameOff === null ||
    typeOff === null
  ) {
    return failedInspection('range', `header _type tidak terbaca pada ${at}`);
  }
  const kind = kindByte & 0x1f;
  if (kind === 0 || kind > 26) return failedInspection('kind', `kind ${kind} pada ${at}`);
  if (strictAlign && (!VALID_ALIGNS.has(align) || !VALID_ALIGNS.has(fieldAlign))) {
    return failedInspection('alignment', `Align_=${align}, FieldAlign_=${fieldAlign} pada ${at}`);
  }
  if (size > 0x40000000) return failedInspection('size', `size ${size} pada ${at}`);
  if (ptrdata > size) return failedInspection('ptrdata', `ptrdata ${ptrdata} > size ${size} pada ${at}`);
  if (nameOff <= 0 || !mem.isIn(types + nameOff, PF_R)) {
    return failedInspection('nameOff', `nameOff ${nameOff} pada ${at}`);
  }
  if (typeOff < 0 || (typeOff > 0 && !mem.isIn(types + typeOff, PF_R))) {
    return failedInspection('typeOff', `typeOff ${typeOff} pada ${at}`);
  }
  const nm = readAbiName(mem, types + nameOff);
  if (!nm || nm.name.length === 0) {
    return failedInspection('name', `nama tidak terbaca atau tidak printable pada ${at}`);
  }
  return { failure: null, size, ptrdata, kind, tflag, nameOff, typeOff, name: nm.name };
}

/** Validasi satu entri typelinks (int32 relatif terhadap types): harus berada di [types, etypes). */
export function classifyTypelinkEntry(
  mem: GoMemory,
  types: number,
  etypes: number,
  rel: number,
): TypeCheckFailure | null {
  if (rel <= 0 || types + rel >= etypes) {
    return { category: 'range', detail: `offset typelink ${rel} di luar [types, etypes)` };
  }
  return inspectType(mem, types, types + rel, false).failure;
}

export interface TypelinkStats {
  total: number;
  valid: number;
  structKind: number;
  failures: Record<string, number>;
  examples: Record<string, string>;
}

/** Validasi seluruh entri typelinks dan hitung per kategori kegagalan. */
export function validateAllTypelinks(
  mem: GoMemory,
  types: number,
  etypes: number,
  offsets: ReadonlyArray<number>,
): TypelinkStats {
  const stats: TypelinkStats = {
    total: offsets.length,
    valid: 0,
    structKind: 0,
    failures: {},
    examples: {},
  };
  for (const rel of offsets) {
    let failure: TypeCheckFailure | null;
    let kind = 0;
    if (rel <= 0 || types + rel >= etypes) {
      failure = { category: 'range', detail: `offset typelink ${rel} di luar [types, etypes)` };
    } else {
      const insp = inspectType(mem, types, types + rel, false);
      failure = insp.failure;
      kind = insp.kind;
    }
    if (failure === null) {
      stats.valid++;
      if (kind === 25) stats.structKind++;
    } else {
      stats.failures[failure.category] = (stats.failures[failure.category] ?? 0) + 1;
      stats.examples[failure.category] = failure.detail;
    }
  }
  return stats;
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

/** Jendela pemindaian relatif terhadap awal kandidat moduledata. */
const SCAN_BEFORE = 64;
const SCAN_AFTER = 2048;
const MAX_TYPELINK_LEN = 200_000;
const SAMPLE_COUNT = 16;
const MAX_TYPES_PAIRS = 24;
const MAX_SLICE_CANDIDATES = 64;
const MIN_TYPES_SPAN = 4096;

/** Pasangan (offset types, offset typelinks) yang dikenal, hanya dipakai sebagai label diagnostik. */
const KNOWN_LAYOUTS: Array<{ types: number; typelinks: number; name: string }> = [
  { types: 296, typelinks: 352, name: 'go1.20+' },
  { types: 280, typelinks: 336, name: 'go1.18-1.19' },
  { types: 280, typelinks: 320, name: 'go1.16-1.17' },
];

export interface ModuleDataInfo {
  va: number;
  layout: string;
  pcHeaderVa: number;
  text: number;
  etext: number;
  types: number;
  etypes: number;
  typelinksVa: number;
  typelinksLen: number;
  typelinksCap: number;
  typelinkOffsets: number[];
  typelinkSampled: number;
  typelinkValid: number;
  typelinkStats: TypelinkStats;
  score: number;
}

/** Rincian pemeriksaan satu kandidat moduledata. */
export interface ModuleDataCandidateDiag {
  va: number;
  slotsScanned: number;
  typesPairs: number;
  syntheticPairs: number;
  sliceExamined: number;
  sliceSizeOk: number;
  sliceTypeOk: number;
  accepted: boolean;
  rejections: string[];
}

export interface ModuleDataScan {
  found: ModuleDataInfo | null;
  candidatesChecked: number;
  lastRejection: string;
  rejections: string[];
  details: ModuleDataCandidateDiag[];
}

interface ReasonTally {
  count: number;
  example: string;
}

class ReasonLog {
  private readonly map = new Map<string, ReasonTally>();

  add(category: string, example = ''): void {
    const cur = this.map.get(category);
    if (cur) {
      cur.count++;
      if (example) cur.example = example;
    } else {
      this.map.set(category, { count: 1, example });
    }
  }

  toLines(): string[] {
    const lines: string[] = [];
    for (const [cat, t] of this.map) {
      lines.push(`${t.count}x ${cat}${t.example ? ` (contoh: ${t.example})` : ''}`);
    }
    return lines;
  }
}

interface SlotValue {
  off: number;
  ptr: number | null;
}

interface TypesPair {
  offset: number;
  types: number;
  etypes: number;
  synthetic: boolean;
}

interface SliceCandidate {
  offset: number;
  ptr: number;
  len: number;
  cap: number;
}

interface ChosenTypelinks {
  pair: TypesPair;
  slice: SliceCandidate;
  stats: TypelinkStats;
  offsets: number[];
}

interface SampleCheck {
  valid: number;
  sampled: number;
  lastReason: string;
}

/** Validasi sampel entri typelinks terhadap pasangan [types, etypes). */
function sampleTypelinks(
  mem: GoMemory,
  slice: SliceCandidate,
  types: number,
  etypes: number,
): SampleCheck {
  const sampled = Math.min(slice.len, SAMPLE_COUNT);
  const need = sampled < 8 ? sampled : Math.ceil(sampled * 0.85);
  let valid = 0;
  let lastReason = '';
  for (let s = 0; s < sampled; s++) {
    const idx = sampled === slice.len ? s : Math.floor((s * (slice.len - 1)) / (sampled - 1));
    const rel = mem.i32(slice.ptr + idx * 4);
    let reason: string | null;
    if (rel === null) {
      reason = 'entri typelinks tidak terbaca';
    } else {
      reason = classifyTypelinkEntry(mem, types, etypes, rel)?.detail ?? null;
    }
    if (reason === null) valid++;
    else lastReason = reason;
    if (sampled - (s + 1 - valid) < need) break;
  }
  return { valid, sampled, lastReason };
}

/**
 * Analisis struktural satu kandidat moduledata tanpa offset tetap:
 *   - semua pasangan uintptr berurutan (types, etypes) yang valid,
 *   - semua slice header (ptr, len, cap) 8-byte aligned pada jendela pemindaian,
 *   - setiap slice divalidasi (batas ukuran, lalu sampel _type) terhadap setiap pasangan.
 */
function analyzeCandidate(
  mem: GoMemory,
  base: number,
  pc: PcHeaderInfo | null,
): { info: ModuleDataInfo | null; diag: ModuleDataCandidateDiag } {
  const reasons = new ReasonLog();
  const diag: ModuleDataCandidateDiag = {
    va: base,
    slotsScanned: 0,
    typesPairs: 0,
    syntheticPairs: 0,
    sliceExamined: 0,
    sliceSizeOk: 0,
    sliceTypeOk: 0,
    accepted: false,
    rejections: [],
  };

  const slots: SlotValue[] = [];
  for (let off = -SCAN_BEFORE; off <= SCAN_AFTER; off += 8) {
    const va = base + off;
    if (va < 0) continue;
    slots.push({ off, ptr: mem.ptr(va) });
  }
  diag.slotsScanned = slots.length;

  // Tahap 1: pasangan types/etypes
  const pairs: TypesPair[] = [];
  for (let i = 0; i + 1 < slots.length && pairs.length < MAX_TYPES_PAIRS; i++) {
    const a = slots[i].ptr;
    const b = slots[i + 1].ptr;
    if (a === null || b === null || slots[i + 1].off !== slots[i].off + 8) continue;
    if (!(a < b) || !mem.isIn(a, PF_R)) continue;
    if (a % 8 !== 0) {
      reasons.add('types tidak 8-byte aligned', `0x${a.toString(16)}`);
      continue;
    }
    if (!mem.isIn(b - 1, PF_R)) {
      reasons.add('etypes-1 di luar segmen readable', `0x${b.toString(16)}`);
      continue;
    }
    const span = b - a;
    if (span < MIN_TYPES_SPAN || span > mem.bytes.length) {
      reasons.add('selisih etypes-types tidak wajar', `${span} byte`);
      continue;
    }
    pairs.push({ offset: slots[i].off, types: a, etypes: b, synthetic: false });
  }
  diag.typesPairs = pairs.length;

  // Tahap 2: slice header (ptr, len, cap)
  const slices: SliceCandidate[] = [];
  for (let i = 0; i < slots.length && slices.length < MAX_SLICE_CANDIDATES; i++) {
    const ptr = slots[i].ptr;
    const lenVa = base + slots[i].off + 8;
    const len = mem.rawU64(lenVa);
    const cap = mem.rawU64(lenVa + 8);
    if (ptr === null || len === null || cap === null) continue;
    diag.sliceExamined++;
    const seg = mem.segmentAt(ptr);
    if (!seg || (seg.flags & PF_R) === 0) {
      reasons.add('slice.ptr di luar segmen readable');
      continue;
    }
    if (ptr % 4 !== 0) {
      reasons.add('slice.ptr tidak 4-byte aligned');
      continue;
    }
    if (len <= 0) {
      reasons.add('slice.len bukan bilangan positif');
      continue;
    }
    if (len > MAX_TYPELINK_LEN || len * 4 > seg.filesz || len * 4 > mem.bytes.length) {
      reasons.add('slice.len melebihi batas ukuran', `${len}`);
      continue;
    }
    if (cap < len) {
      reasons.add('slice.cap lebih kecil dari len', `cap=${cap}, len=${len}`);
      continue;
    }
    if (ptr + cap * 4 > seg.vaddr + seg.filesz) {
      reasons.add('slice.cap melewati batas segmen', `cap=${cap}`);
      continue;
    }
    diag.sliceSizeOk++;
    slices.push({ offset: slots[i].off, ptr, len, cap });
  }

  // Tahap 3: validasi sampel, lalu validasi seluruh entri pada kombinasi yang lolos
  const offsetsCache = new Map<number, number[] | null>();
  const loadOffsets = (slice: SliceCandidate): number[] | null => {
    const cached = offsetsCache.get(slice.offset);
    if (cached !== undefined) return cached;
    const fo = mem.offsetOf(slice.ptr, slice.len * 4);
    let arr: number[] | null = null;
    if (fo !== null) {
      arr = new Array(slice.len);
      for (let i = 0; i < slice.len; i++) arr[i] = mem.view.getInt32(fo + i * 4, mem.le);
    }
    offsetsCache.set(slice.offset, arr);
    return arr;
  };

  let fullBudget = 64;
  const okSlices = new Set<number>();
  const tryPairs = (list: TypesPair[], relaxed: boolean): ChosenTypelinks | null => {
    let best: ChosenTypelinks | null = null;
    for (const pair of list) {
      for (const slice of slices) {
        if (fullBudget <= 0) return best;
        const check = sampleTypelinks(mem, slice, pair.types, pair.etypes);
        const need = check.sampled < 8 ? check.sampled : Math.ceil(check.sampled * 0.85);
        if (relaxed ? check.valid === 0 : check.valid < need) {
          reasons.add(
            'sampel typelinks tidak valid terhadap pasangan types/etypes',
            check.lastReason,
          );
          continue;
        }
        const offsets = loadOffsets(slice);
        if (!offsets) continue;
        fullBudget--;
        const stats = validateAllTypelinks(mem, pair.types, pair.etypes, offsets);
        okSlices.add(slice.offset);
        if (
          !best ||
          stats.valid > best.stats.valid ||
          (stats.valid === best.stats.valid && slice.len > best.slice.len)
        ) {
          best = { pair, slice, stats, offsets };
        }
      }
    }
    return best;
  };

  let syntheticList: TypesPair[] | null = null;
  const buildSynthetic = (): TypesPair[] => {
    if (syntheticList) return syntheticList;
    const out: TypesPair[] = [];
    const seenTypes = new Set<number>();
    for (const sl of slots) {
      if (out.length >= MAX_TYPES_PAIRS) break;
      const a = sl.ptr;
      if (a === null || a % 8 !== 0 || seenTypes.has(a)) continue;
      const seg = mem.segmentAt(a);
      if (!seg || (seg.flags & PF_R) === 0) continue;
      const end = seg.vaddr + seg.filesz;
      if (end - a < MIN_TYPES_SPAN) continue;
      seenTypes.add(a);
      out.push({ offset: sl.off, types: a, etypes: end, synthetic: true });
    }
    syntheticList = out;
    diag.syntheticPairs = out.length;
    return out;
  };

  let chosen: ChosenTypelinks | null = slices.length > 0 ? tryPairs(pairs, false) : null;
  if (!chosen && slices.length > 0) chosen = tryPairs(buildSynthetic(), false);

  // Bila hasil terlalu kecil, coba kandidat slice lain dan pilih yang memuat paling banyak _type valid.
  if (slices.length > 1 && (!chosen || chosen.stats.valid < 50)) {
    fullBudget = 128;
    const allPairs = pairs.length > 0 ? pairs : buildSynthetic();
    const alt = tryPairs(allPairs, true);
    if (alt && (!chosen || alt.stats.valid > chosen.stats.valid)) chosen = alt;
  }
  diag.sliceTypeOk = okSlices.size;

  if (pairs.length === 0 && diag.syntheticPairs === 0) {
    reasons.add('tidak ada pasangan types/etypes yang valid pada jendela pemindaian');
  }
  if (slices.length === 0) {
    reasons.add('tidak ada slice header yang lolos batas ukuran');
  }
  if (chosen && chosen.stats.valid === 0) {
    reasons.add('tidak ada entri typelinks yang lolos validasi _type penuh');
    chosen = null;
  }

  if (!chosen) {
    diag.rejections = reasons.toLines();
    return { info: null, diag };
  }

  const { pair, slice, stats, offsets } = chosen;

  // Skor tambahan (tidak wajib): text/etext executable dan kecocokan slice pclntab.
  let score = 3;
  let text = 0;
  let etext = 0;
  for (let i = 0; i + 1 < slots.length; i++) {
    const x = slots[i].ptr;
    const y = slots[i + 1].ptr;
    if (slots[i].off >= pair.offset) break;
    if (x !== null && y !== null && x <= y && mem.isIn(x, PF_X) && (y === x || mem.isIn(y - 1, PF_X))) {
      text = x;
      etext = y;
      score++;
      break;
    }
  }
  if (pc) {
    const expected: Array<[number, number]> = [
      [8, pc.funcnameOffset],
      [32, pc.cuOffset],
      [56, pc.filetabOffset],
      [80, pc.pctabOffset],
      [104, pc.pclnOffset],
    ];
    for (const [off, rel] of expected) {
      if (mem.ptr(base + off) === pc.va + rel) score++;
    }
    if (pc.hasTextStart && text > 0 && pc.textStart === text) score++;
  }
  if (stats.valid === stats.total) score++;

  const known = KNOWN_LAYOUTS.find((l) => l.types === pair.offset && l.typelinks === slice.offset);
  const layout = known
    ? `moduledata ${known.name}`
    : `struktural (types@+${pair.offset}, typelinks@+${slice.offset}${pair.synthetic ? ', etypes=akhir segmen' : ''})`;

  diag.accepted = true;
  diag.rejections = reasons.toLines();
  return {
    info: {
      va: base,
      layout,
      pcHeaderVa: pc ? pc.va : 0,
      text,
      etext,
      types: pair.types,
      etypes: pair.etypes,
      typelinksVa: slice.ptr,
      typelinksLen: slice.len,
      typelinksCap: slice.cap,
      typelinkOffsets: offsets,
      typelinkSampled: stats.total,
      typelinkValid: stats.valid,
      typelinkStats: stats,
      score,
    },
    diag,
  };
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
  _goMinor: number,
  symbolCandidates: number[],
): ModuleDataScan {
  const details: ModuleDataCandidateDiag[] = [];
  let best: ModuleDataInfo | null = null;

  const consider = (base: number, pc: PcHeaderInfo | null): void => {
    const res = analyzeCandidate(mem, base, pc);
    details.push(res.diag);
    if (
      res.info &&
      (!best ||
        res.info.typelinkValid > best.typelinkValid ||
        (res.info.typelinkValid === best.typelinkValid && res.info.score > best.score))
    ) {
      best = res.info;
    }
  };

  const seen = new Set<number>();
  for (const pc of pcHeaders) {
    for (const base of collectCandidateSlots(mem, pc.va)) {
      if (seen.has(base)) continue;
      seen.add(base);
      consider(base, pc);
    }
  }
  for (const sym of symbolCandidates) {
    if (seen.has(sym)) continue;
    seen.add(sym);
    const pointed = mem.ptr(sym);
    consider(sym, pcHeaders.find((h) => h.va === pointed) ?? null);
  }

  const rejections: string[] = [];
  for (const d of details) {
    if (d.accepted) continue;
    for (const r of d.rejections) rejections.push(`moduledata 0x${d.va.toString(16)}: ${r}`);
  }
  const lastRejection = rejections.length > 0 ? rejections[rejections.length - 1] : '';
  return { found: best, candidatesChecked: details.length, lastRejection, rejections, details };
}
