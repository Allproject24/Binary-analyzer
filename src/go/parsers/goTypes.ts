import type { ParsedElfFile } from '../../core/elf';
import type {
  GoStructField,
  GoStructType,
  GoTypeEnumStats,
  GoTypesDiagnostics,
  GoTypesParseResult,
} from '../types';
import { GoMemory, PF_R, buildPieRelocMap } from './goReloc';
import {
  detectGoVersion,
  findModuledata,
  inspectType,
  readAbiName,
  scanPcHeaders,
  validateAllTypelinks,
  type PcHeaderInfo,
} from './goRuntimeLocate';

const KIND_ARRAY = 17;
const KIND_CHAN = 18;
const KIND_FUNC = 19;
const KIND_MAP = 21;
const KIND_PTR = 22;
const KIND_SLICE = 23;
const KIND_STRUCT = 25;

const TFLAG_UNCOMMON = 1 << 0;
const TFLAG_EXTRA_STAR = 1 << 1;

const KIND_NAMES: Record<number, string> = {
  1: 'bool',
  2: 'int',
  3: 'int8',
  4: 'int16',
  5: 'int32',
  6: 'int64',
  7: 'uint',
  8: 'uint8',
  9: 'uint16',
  10: 'uint32',
  11: 'uint64',
  12: 'uintptr',
  13: 'float32',
  14: 'float64',
  15: 'complex64',
  16: 'complex128',
  17: 'array',
  18: 'chan',
  19: 'func',
  20: 'interface',
  21: 'map',
  22: 'ptr',
  23: 'slice',
  24: 'string',
  25: 'struct',
  26: 'unsafe.Pointer',
};

const MAX_STRUCTS = 20_000;
const MAX_FIELDS_PER_STRUCT = 1024;
const MAX_VISITED_TYPES = 100_000;
const MAX_LINEAR_SPAN = 64 * 1024 * 1024;

const hx = (n: number): string => `0x${n.toString(16)}`;

interface TypeCtx {
  mem: GoMemory;
  types: number;
  etypes: number;
  headers: Map<number, TypeHdr | null>;
  failures: Record<string, number>;
  validTypes: number;
  structKinds: number;
  fieldsRejected: number;
  lastRejection: string;
}

interface TypeHdr {
  size: number;
  kind: number;
  tflag: number;
  typeOff: number;
  name: string;
}

/** Baca pointer dan terima hanya bila menunjuk ke segmen readable. */
function childPtr(ctx: TypeCtx, va: number): number {
  const v = ctx.mem.ptr(va);
  return v !== null && v > 0 && ctx.mem.isIn(v, PF_R) ? v : 0;
}

/** Baca dan validasi header _type (dengan cache); kegagalan dihitung per kategori. */
function readTypeHeader(ctx: TypeCtx, va: number): TypeHdr | null {
  const cached = ctx.headers.get(va);
  if (cached !== undefined) return cached;

  const insp = inspectType(ctx.mem, ctx.types, va, false);
  if (insp.failure) {
    ctx.failures[insp.failure.category] = (ctx.failures[insp.failure.category] ?? 0) + 1;
    ctx.headers.set(va, null);
    return null;
  }
  let name = KIND_NAMES[insp.kind] ?? `kind_${insp.kind}`;
  if (insp.name) {
    name =
      (insp.tflag & TFLAG_EXTRA_STAR) !== 0 && insp.name.startsWith('*')
        ? insp.name.slice(1)
        : insp.name;
  }
  const hdr: TypeHdr = {
    size: insp.size,
    kind: insp.kind,
    tflag: insp.tflag,
    typeOff: insp.typeOff,
    name,
  };
  ctx.validTypes++;
  if (insp.kind === KIND_STRUCT) ctx.structKinds++;
  ctx.headers.set(va, hdr);
  return hdr;
}

/** VA struct bila tipe adalah struct, atau pointer/slice/array/map-value dari struct. */
function resolveStructRef(ctx: TypeCtx, va: number, depth = 0): number {
  if (depth > 4 || va <= 0) return 0;
  const hdr = readTypeHeader(ctx, va);
  if (!hdr) return 0;
  switch (hdr.kind) {
    case KIND_STRUCT:
      return va;
    case KIND_PTR:
    case KIND_SLICE:
    case KIND_ARRAY:
      return resolveStructRef(ctx, childPtr(ctx, va + 48), depth + 1);
    case KIND_MAP:
      return resolveStructRef(ctx, childPtr(ctx, va + 56), depth + 1);
    default:
      return 0;
  }
}

function composeStructNames(
  typeString: string,
  pkgPathFromType: string,
): { fullName: string; pkgPath: string } {
  const m = /^([A-Za-z_][\w]*)\.(.+)$/s.exec(typeString);
  if (!m) return { fullName: typeString, pkgPath: pkgPathFromType || 'builtin' };
  if (pkgPathFromType) return { fullName: `${pkgPathFromType}.${m[2]}`, pkgPath: pkgPathFromType };
  return { fullName: typeString, pkgPath: m[1] };
}

function parseStructType(ctx: TypeCtx, va: number, hdr: TypeHdr): GoStructType | null {
  const { mem } = ctx;
  const pkgPathPtr = mem.ptr(va + 48);
  const fieldsArr = mem.ptr(va + 56);
  const fieldsLen = mem.rawU64(va + 64);
  if (fieldsArr === null || fieldsLen === null) return null;
  if (fieldsLen < 0 || fieldsLen > MAX_FIELDS_PER_STRUCT) {
    ctx.lastRejection = `struct ${hdr.name}: jumlah field ${fieldsLen} tidak wajar`;
    return null;
  }

  let pkgPath = '';
  if (pkgPathPtr !== null && pkgPathPtr > 0 && mem.isIn(pkgPathPtr, PF_R)) {
    const pDec = readAbiName(mem, pkgPathPtr);
    if (pDec) pkgPath = pDec.name;
  }
  const names = composeStructNames(hdr.name, pkgPath);
  if (names.fullName === 'struct' || names.fullName === 'struct {}') {
    if (fieldsLen === 0) return null;
  }

  const fields: GoStructField[] = [];
  let hasJsonTag = false;

  if (fieldsLen > 0) {
    if (fieldsArr <= 0 || !mem.isIn(fieldsArr, PF_R)) {
      ctx.lastRejection = `struct ${hdr.name}: array field ${hx(fieldsArr)} di luar segmen readable`;
      return null;
    }
    for (let i = 0; i < fieldsLen; i++) {
      const fva = fieldsArr + i * 24;
      const namePtr = mem.ptr(fva);
      const typPtr = mem.ptr(fva + 8);
      const rawOffset = mem.rawU64(fva + 16);
      if (namePtr === null || typPtr === null || rawOffset === null) {
        ctx.fieldsRejected++;
        ctx.lastRejection = `struct ${hdr.name}: field #${i} tidak terbaca`;
        continue;
      }
      if (namePtr <= 0 || !mem.isIn(namePtr, PF_R)) {
        ctx.fieldsRejected++;
        ctx.lastRejection = `struct ${hdr.name}: nama field #${i} (${hx(namePtr)}) di luar segmen readable`;
        continue;
      }
      const nameDec = readAbiName(mem, namePtr);
      if (!nameDec || !nameDec.name) {
        ctx.fieldsRejected++;
        ctx.lastRejection = `struct ${hdr.name}: nama field #${i} tidak terbaca atau tidak printable`;
        continue;
      }
      if (nameDec.jsonTag) hasJsonTag = true;

      // Go < 1.19 menyimpan (offset<<1 | embedded); versi baru menyimpan offset langsung.
      const fieldOffset =
        rawOffset > hdr.size && Math.floor(rawOffset / 2) <= hdr.size
          ? Math.floor(rawOffset / 2)
          : rawOffset;

      const typVa = typPtr > 0 && mem.isIn(typPtr, PF_R) ? typPtr : 0;
      const typHdr = typVa > 0 ? readTypeHeader(ctx, typVa) : null;
      const structRef = typVa > 0 ? resolveStructRef(ctx, typVa) : 0;
      fields.push({
        name: nameDec.name,
        typName: typHdr ? typHdr.name : 'unknown',
        typOffset: structRef,
        offset: Math.max(0, fieldOffset),
        tag: nameDec.tag,
        jsonTag: nameDec.jsonTag,
        isStructRef: structRef > 0,
      });
    }
  }

  return {
    name: hdr.name,
    fullName: names.fullName,
    pkgPath: names.pkgPath,
    size: hdr.size,
    typeOffset: va,
    hasJsonTag,
    fields,
  };
}

interface EnumResult {
  structs: GoStructType[];
  stats: Pick<
    GoTypeEnumStats,
    | 'traversalVisited'
    | 'traversalValid'
    | 'traversalStructKinds'
    | 'traversalStructs'
    | 'traversalTruncated'
    | 'traversalFailures'
    | 'linearScanned'
    | 'linearCandidates'
    | 'linearStructKinds'
    | 'linearStructs'
  >;
}

/**
 * Enumerasi struct dalam dua fase pada satu graf tipe:
 *   1. Penelusuran dari seluruh entri typelinks. Referensi yang diikuti: PtrToThis, ptr, slice, array,
 *      chan, map, parameter/hasil func, dan field struct (tipe tanpa nama seperti *T ditelusuri
 *      hingga struct bernama).
 *   2. Pemindaian linear [types, etypes) untuk descriptor _type yang tidak terjangkau typelinks
 *      (typelinks hanya memuat tipe tanpa nama, sehingga struct bernama bisa terlewat).
 * Deduplikasi berdasarkan alamat _type dan nama; traversal dibatasi MAX_VISITED_TYPES.
 */
function enumerateStructs(ctx: TypeCtx, typelinkOffsets: ReadonlyArray<number>): EnumResult {
  const visited = new Set<number>();
  const queue: number[] = [];
  let head = 0;
  let truncated = false;
  const byName = new Map<string, GoStructType>();
  const aliasByVa = new Map<number, number>();

  const enqueue = (va: number): void => {
    if (va <= 0 || visited.has(va)) return;
    if (visited.size >= MAX_VISITED_TYPES) {
      truncated = true;
      return;
    }
    visited.add(va);
    queue.push(va);
  };

  const drain = (): void => {
    while (head < queue.length) {
      const va = queue[head++];
      const hdr = readTypeHeader(ctx, va);
      if (!hdr) continue;
      if (hdr.typeOff > 0) enqueue(ctx.types + hdr.typeOff);

      switch (hdr.kind) {
        case KIND_PTR:
        case KIND_SLICE:
        case KIND_CHAN:
          enqueue(childPtr(ctx, va + 48));
          break;
        case KIND_ARRAY:
        case KIND_MAP:
          enqueue(childPtr(ctx, va + 48));
          enqueue(childPtr(ctx, va + 56));
          break;
        case KIND_FUNC: {
          const inCount = ctx.mem.u16(va + 48) ?? 0;
          const outCount = (ctx.mem.u16(va + 50) ?? 0) & 0x7fff;
          const start = va + 56 + ((hdr.tflag & TFLAG_UNCOMMON) !== 0 ? 16 : 0);
          const total = Math.min(inCount + outCount, 64);
          for (let i = 0; i < total; i++) enqueue(childPtr(ctx, start + i * 8));
          break;
        }
        case KIND_STRUCT: {
          if (byName.size >= MAX_STRUCTS) break;
          const st = parseStructType(ctx, va, hdr);
          if (!st) break;
          const existing = byName.get(st.fullName);
          if (existing) {
            aliasByVa.set(va, existing.typeOffset);
          } else {
            byName.set(st.fullName, st);
          }
          const fieldsArr = ctx.mem.ptr(va + 56);
          const fieldsLen = ctx.mem.rawU64(va + 64) ?? 0;
          if (fieldsArr !== null && fieldsLen > 0 && fieldsLen <= MAX_FIELDS_PER_STRUCT) {
            for (let i = 0; i < fieldsLen; i++) enqueue(childPtr(ctx, fieldsArr + i * 24 + 8));
          }
          break;
        }
        default:
          break;
      }
    }
  };

  // Fase 1: typelinks
  for (const rel of typelinkOffsets) {
    if (rel > 0) enqueue(ctx.types + rel);
  }
  drain();
  const traversalStructs = byName.size;
  const traversalVisited = visited.size;
  const traversalValid = ctx.validTypes;
  const traversalStructKinds = ctx.structKinds;
  const traversalFailures = { ...ctx.failures };

  // Fase 2: pemindaian linear
  let scanned = 0;
  let candidates = 0;
  let structCandidates = 0;
  const lo = Math.ceil(ctx.types / 8) * 8;
  const hi = Math.min(ctx.etypes - 48, lo + MAX_LINEAR_SPAN);
  for (let va = lo; va <= hi; va += 8) {
    scanned++;
    const kindByte = ctx.mem.u8(va + 23);
    if (kindByte === null) continue;
    const kind = kindByte & 0x1f;
    if (kind === 0 || kind > 26) continue;
    const insp = inspectType(ctx.mem, ctx.types, va, true);
    if (insp.failure) continue;
    candidates++;
    if (insp.kind === KIND_STRUCT) structCandidates++;
    enqueue(va);
  }
  drain();

  for (const st of byName.values()) {
    for (const f of st.fields) {
      const canon = aliasByVa.get(f.typOffset);
      if (canon !== undefined) f.typOffset = canon;
    }
  }

  const structs = Array.from(byName.values()).sort((a, b) => a.fullName.localeCompare(b.fullName));
  return {
    structs,
    stats: {
      traversalVisited,
      traversalValid,
      traversalStructKinds,
      traversalStructs,
      traversalTruncated: truncated,
      traversalFailures,
      linearScanned: scanned,
      linearCandidates: candidates,
      linearStructKinds: structCandidates,
      linearStructs: structs.length - traversalStructs,
    },
  };
}

function newDiagnostics(): GoTypesDiagnostics {
  return {
    pcHeaderFound: false,
    pcHeaderVaddr: 0,
    pcHeaderMagic: '',
    pcHeaderFormat: '',
    pcHeaderCandidates: 0,
    pieRelocCount: 0,
    relocSource: 'tidak ada',
    goVersion: '',
    goVersionSource: '',
    moduledataCandidates: 0,
    moduledataDetails: [],
    moduledataVaddr: 0,
    moduledataLayout: '',
    typesVaddr: 0,
    etypesVaddr: 0,
    typelinksVaddr: 0,
    typelinkEntries: 0,
    typesVisited: 0,
    structsRecovered: 0,
    fieldsRejected: 0,
    recoveryMethod: '',
    lastRejection: '',
    steps: [],
  };
}

function summarizeDiagnostics(d: GoTypesDiagnostics): string {
  const pc = d.pcHeaderFound
    ? `pcHeader ditemukan di ${hx(d.pcHeaderVaddr)} (magic ${d.pcHeaderMagic}, ${d.pcHeaderFormat})`
    : 'pcHeader tidak ditemukan';
  const reason = d.lastRejection ? d.lastRejection : 'tidak ada alasan penolakan yang tercatat';
  const sum = (f: (x: GoTypesDiagnostics['moduledataDetails'][number]) => number): number =>
    d.moduledataDetails.reduce((acc, x) => acc + f(x), 0);
  const slices =
    `slice typelinks diperiksa: ${sum((x) => x.sliceExamined)}, ` +
    `lolos batas ukuran: ${sum((x) => x.sliceSizeOk)}, ` +
    `lolos validasi _type: ${sum((x) => x.sliceTypeOk)}`;
  return `${pc}; relokasi PIE terbaca: ${d.pieRelocCount}; kandidat moduledata diperiksa: ${d.moduledataCandidates}; ${slices}; alasan penolakan terakhir: ${reason}`;
}

function failure(
  d: GoTypesDiagnostics,
  headline: string,
  typelinkCount: number,
): GoTypesParseResult {
  return {
    found: false,
    structs: [],
    typelinkCount,
    warning: `Metadata runtime type Go tidak dapat dipulihkan: ${headline}. ${summarizeDiagnostics(d)}.`,
    diagnostics: d,
  };
}

export interface GoTypesParseOptions {
  /** Versi Go dari buildinfo (mis. "go1.27.4"); dipakai untuk memilih tabel offset moduledata. */
  goVersion?: string;
}

/**
 * Pulihkan metadata runtime type Go (`_type`, `structtype`, `structfield`) tanpa bergantung pada
 * nama section (.typelink) atau simbol runtime.firstmoduledata:
 *   1. peta relokasi PIE (DT_RELA / .rela.dyn / DT_RELR),
 *   2. pemindaian magic pclntab pada seluruh PT_LOAD,
 *   3. pemindaian kandidat moduledata yang menunjuk ke pcHeader,
 *   4. penelusuran typelinks dan struktur tipe.
 * Tidak pernah melempar exception.
 */
export function parseGoRuntimeTypes(
  elf: ParsedElfFile,
  symbols: ReadonlyArray<{ fullName: string; address: number }>,
  options: GoTypesParseOptions = {},
): GoTypesParseResult {
  const diag = newDiagnostics();
  try {
    // 1. Relokasi PIE
    const reloc = buildPieRelocMap(elf);
    const mem = new GoMemory(elf, reloc.map);
    diag.pieRelocCount = reloc.relativeCount;
    diag.relocSource = reloc.source;
    diag.steps.push(
      `Relokasi PIE: ${reloc.relativeCount} entri R_AARCH64_RELATIVE terbaca (sumber: ${reloc.source}).`,
    );
    for (const note of reloc.notes) diag.steps.push(`Relokasi PIE: ${note}`);

    // 2. pcHeader / gopclntab
    let pcScan = scanPcHeaders(mem, false);
    let pcMode = 'strict';
    if (pcScan.candidates.length === 0) {
      const relaxed = scanPcHeaders(mem, true);
      if (relaxed.candidates.length > 0) {
        pcScan = relaxed;
        pcMode = 'textStart belum terelokasi';
      }
    }
    diag.pcHeaderCandidates = pcScan.candidates.length;
    const firstPc: PcHeaderInfo | null = pcScan.candidates[0] ?? null;
    if (firstPc) {
      diag.pcHeaderFound = true;
      diag.pcHeaderVaddr = firstPc.va;
      diag.pcHeaderMagic = `0x${firstPc.magic.toString(16).toUpperCase()}`;
      diag.pcHeaderFormat = firstPc.goFormat;
      diag.steps.push(
        `pcHeader: ditemukan di ${hx(firstPc.va)} (magic ${diag.pcHeaderMagic}, ${firstPc.goFormat}, ` +
          `nfunc=${firstPc.nfunc}, ptrSize=${firstPc.ptrSize}, mode validasi ${pcMode}); ` +
          `${pcScan.candidates.length} kandidat valid dari ${pcScan.magicHits} kecocokan magic.`,
      );
    } else {
      diag.steps.push(
        `pcHeader: tidak ditemukan (${pcScan.magicHits} kecocokan magic ditolak).`,
      );
      if (pcScan.rejections.length > 0) {
        diag.lastRejection = pcScan.rejections[pcScan.rejections.length - 1];
      }
    }

    // 3. Versi Go
    const ver = detectGoVersion(mem, options.goVersion ?? '', firstPc);
    diag.goVersion = ver.version;
    diag.goVersionSource = ver.source;
    diag.steps.push(
      `Versi Go: ${ver.version || 'tidak terdeteksi'} (sumber: ${ver.source}); semua tabel offset moduledata dicoba berurutan lalu pemindaian struktur.`,
    );

    // 4. moduledata
    const symCandidates: number[] = [];
    const mdSym = symbols.find((s) => s.fullName === 'runtime.firstmoduledata');
    if (mdSym && mdSym.address > 0) symCandidates.push(mdSym.address);

    const mdScan = findModuledata(mem, pcScan.candidates, ver.minor, symCandidates);
    diag.moduledataCandidates = mdScan.candidatesChecked;
    diag.moduledataDetails = mdScan.details;
    if (mdScan.lastRejection) diag.lastRejection = mdScan.lastRejection;
    for (const d of mdScan.details) {
      diag.steps.push(
        `Kandidat moduledata ${hx(d.va)}: ${d.slotsScanned} slot dipindai, ${d.typesPairs} pasangan types/etypes` +
          `${d.syntheticPairs > 0 ? ` (+${d.syntheticPairs} cadangan)` : ''}, ` +
          `${d.sliceExamined} slice header diperiksa, ${d.sliceSizeOk} lolos batas ukuran, ` +
          `${d.sliceTypeOk} lolos validasi _type${d.accepted ? ' (DITERIMA)' : ' (ditolak)'}.`,
      );
      if (!d.accepted) {
        for (const r of d.rejections) diag.steps.push(`  - ${hx(d.va)}: ${r}`);
      }
    }

    let typesVa = 0;
    let etypesVa = 0;
    let typelinkOffsets: number[] = [];
    let typelinkStats: ReturnType<typeof validateAllTypelinks> | null = null;
    let typelinksPtr = 0;
    let typelinksLen = 0;
    let typelinksCap = 0;

    if (mdScan.found) {
      const md = mdScan.found;
      typesVa = md.types;
      etypesVa = md.etypes;
      typelinkOffsets = md.typelinkOffsets;
      diag.moduledataVaddr = md.va;
      diag.moduledataLayout = md.layout;
      diag.typesVaddr = md.types;
      diag.etypesVaddr = md.etypes;
      diag.typelinksVaddr = md.typelinksVa;
      diag.typelinkEntries = md.typelinkOffsets.length;
      diag.recoveryMethod = `moduledata @ ${hx(md.va)} (${md.layout})`;
      if (md.pcHeaderVa > 0 && (!firstPc || firstPc.va !== md.pcHeaderVa)) {
        diag.pcHeaderFound = true;
        diag.pcHeaderVaddr = md.pcHeaderVa;
      }
      typelinkStats = md.typelinkStats;
      typelinksPtr = md.typelinksVa;
      typelinksLen = md.typelinksLen;
      typelinksCap = md.typelinksCap;
      diag.steps.push(
        `Moduledata terpilih: ${hx(md.va)} (${md.layout}); ${mdScan.candidatesChecked} kandidat diperiksa.`,
      );
      diag.steps.push(
        `types=${hx(md.types)}, etypes=${hx(md.etypes)}, typelinks.ptr=${hx(md.typelinksVa)}, ` +
          `typelinks.len=${md.typelinksLen}, typelinks.cap=${md.typelinksCap}.`,
      );
    } else {
      diag.steps.push(
        `Moduledata: ${mdScan.candidatesChecked} kandidat diperiksa, tidak ada yang lolos validasi.`,
      );

      // Cadangan: section .typelink dan simbol runtime.types / runtime.etypes (biner tidak di-strip).
      const tlSec = elf.sectionByName.get('.typelink');
      const rodata = elf.sectionByName.get('.rodata');
      const symT = symbols.find((s) => s.fullName === 'runtime.types');
      const symE = symbols.find((s) => s.fullName === 'runtime.etypes');
      const baseVa = symT?.address ?? rodata?.addr ?? 0;
      const endVa = symE?.address ?? (rodata ? rodata.addr + rodata.size : 0);
      if (tlSec && tlSec.size >= 4 && baseVa > 0 && endVa > baseVa) {
        const count = Math.min(Math.floor(tlSec.size / 4), 200_000);
        for (let i = 0; i < count; i++) {
          const off = tlSec.offset + i * 4;
          if (off + 4 > elf.bytes.length) break;
          typelinkOffsets.push(elf.view.getInt32(off, elf.header.littleEndian));
        }
        typesVa = baseVa;
        etypesVa = endVa;
        diag.typesVaddr = baseVa;
        diag.etypesVaddr = endVa;
        diag.typelinkEntries = typelinkOffsets.length;
        diag.recoveryMethod = 'cadangan: section .typelink';
        diag.steps.push(
          `Cadangan: section .typelink dipakai (${typelinkOffsets.length} entri, types=${hx(baseVa)}).`,
        );
      }
    }

    if (typesVa === 0 || typelinkOffsets.length === 0) {
      return failure(diag, 'moduledata Go tidak ditemukan', typelinkOffsets.length);
    }

    // 5. Struktur tipe
    if (!typelinkStats) {
      typelinkStats = validateAllTypelinks(mem, typesVa, etypesVa, typelinkOffsets);
      typelinksLen = typelinkOffsets.length;
      typelinksCap = typelinkOffsets.length;
    }
    const ctx: TypeCtx = {
      mem,
      types: typesVa,
      etypes: etypesVa,
      headers: new Map(),
      failures: {},
      validTypes: 0,
      structKinds: 0,
      fieldsRejected: 0,
      lastRejection: '',
    };
    const { structs, stats: enumStats } = enumerateStructs(ctx, typelinkOffsets);
    const typeStats: GoTypeEnumStats = {
      typelinksPtr,
      typelinksLen,
      typelinksCap,
      typelinkProcessed: typelinkStats.total,
      typelinkValid: typelinkStats.valid,
      typelinkStructKind: typelinkStats.structKind,
      typelinkFailures: typelinkStats.failures,
      ...enumStats,
    };
    diag.typeStats = typeStats;
    diag.typesVisited = typeStats.traversalVisited;
    diag.structsRecovered = structs.length;
    diag.fieldsRejected = ctx.fieldsRejected;
    if (ctx.lastRejection) diag.lastRejection = ctx.lastRejection;

    const fmtFailures = (rec: Record<string, number>): string => {
      const entries = Object.entries(rec).sort((a, b) => b[1] - a[1]);
      return entries.length > 0 ? entries.map(([k, v]) => `${k}: ${v}`).join(', ') : 'tidak ada';
    };
    diag.steps.push(
      `Typelinks: ${typeStats.typelinkProcessed} entri diproses, ${typeStats.typelinkValid} _type valid, ` +
        `${typeStats.typelinkStructKind} berkind struct; gagal validasi per alasan: ${fmtFailures(typeStats.typelinkFailures)}.`,
    );
    diag.steps.push(
      `Penelusuran dari typelinks: ${typeStats.traversalVisited} tipe dikunjungi, ${typeStats.traversalValid} _type valid ` +
        `(${typeStats.traversalStructKinds} berkind struct), ${typeStats.traversalStructs} struct ditemukan; ` +
        `gagal validasi per alasan: ${fmtFailures(typeStats.traversalFailures)}` +
        `${typeStats.traversalTruncated ? '; traversal dipotong pada batas ' + MAX_VISITED_TYPES + ' tipe' : ''}.`,
    );
    diag.steps.push(
      `Pemindaian linear [types, etypes): ${typeStats.linearScanned} posisi dipindai, ${typeStats.linearCandidates} kandidat _type ` +
        `(${typeStats.linearStructKinds} berkind struct), ${typeStats.linearStructs} struct tambahan ditemukan.`,
    );
    diag.steps.push(
      `Hasil: ${structs.length} struct dipulihkan, ${ctx.fieldsRejected} field tidak valid dilewati.`,
    );

    if (structs.length === 0) {
      return failure(
        diag,
        `moduledata ditemukan tetapi tidak ada struct yang dapat di-decode (${diag.recoveryMethod})`,
        typelinkOffsets.length,
      );
    }

    let sparseWarning: string | undefined;
    if (structs.length < 10) {
      sparseWarning =
        `Hanya ${structs.length} struct yang dipulihkan. Kemungkinan penyebab: slice typelinks terlalu kecil atau salah, ` +
        `atau validasi _type terlalu ketat. Statistik: typelinks ${typeStats.typelinkProcessed} entri ` +
        `(${typeStats.typelinkValid} valid, ${typeStats.typelinkStructKind} berkind struct), ` +
        `${typeStats.traversalVisited} tipe ditelusuri, ${typeStats.linearCandidates} kandidat dari pemindaian linear.`;
    }
    return {
      found: true,
      structs,
      typelinkCount: typelinkOffsets.length,
      ...(sparseWarning ? { warning: sparseWarning } : {}),
      diagnostics: diag,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    diag.lastRejection = `exception: ${msg}`;
    return {
      found: false,
      structs: [],
      typelinkCount: 0,
      error: `Gagal mem-parse Go runtime type metadata: ${msg}`,
      diagnostics: diag,
    };
  }
}
