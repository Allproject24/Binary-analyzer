import type { DisasmInstruction, ElfProgramHeader } from '../../core/types/elf';
import { ptLoadOffset } from '../../core/elf';

export type NativeConstantKind =
  | 'movz_movk'
  | 'literal_pool'
  | 'mov_imm'
  | 'cmp_imm'
  | 'add_sub_imm'
  | 'adrp_add';

export interface NativeConstantEntry {
  value: string;
  hex: string;
  pc: number;
  reg: string;
  /** Sumber konstanta (MOVZ/MOVK, MOV imm, CMP imm, ADD/SUB imm, literal pool, ADRP+ADD). */
  kind?: NativeConstantKind;
  /** Catatan singkat sumber (mis. alamat literal pool atau alamat data hasil ADRP+ADD). */
  note?: string;
  /** Jumlah kemunculan nilai yang sama (kind sama) dalam fungsi; pc = kemunculan pertama. */
  occurrences?: number;
}

export type OffsetContext = 'stack' | 'jni' | 'data' | 'unknown';

export interface OffsetAccessEntry {
  func: string;
  funcAddr: number;
  pc: number;
  mnemonic: string;
  opStr: string;
  offsetHex: string;
  offsetDec: number;
  baseAddr: number | null;
  /** Register basis akses (stack/jni/data/unknown ditentukan dari basis ini). */
  baseReg: string;
  /** Konteks akses: stack (sp/x29), jni (tabel JNIEnv/fungsi indirect), data (base string/data jelas), unknown. */
  context: OffsetContext;
  note?: string;
}

const MASK_64 = (1n << 64n) - 1n;

function parseImmBigInt(token: string): bigint | null {
  const cleaned = token.trim().replace(/^#/, '');
  if (/^0x[0-9a-f]+$/i.test(cleaned)) {
    try {
      return BigInt(cleaned);
    } catch {
      return null;
    }
  }
  if (/^[0-9]+$/.test(cleaned)) {
    try {
      return BigInt(cleaned);
    } catch {
      return null;
    }
  }
  return null;
}

function parseShift(token: string | undefined): number {
  if (!token) return 0;
  const m = /lsl\s+#?(\d+|0x[0-9a-f]+)/i.exec(token.trim());
  if (!m) return 0;
  const val = m[1].startsWith('0x') ? Number.parseInt(m[1], 16) : Number.parseInt(m[1], 10);
  return val === 0 || val === 16 || val === 32 || val === 48 ? val : 0;
}

/**
 * Ekstrak konstanta integer 64-bit dari urutan instruksi ARM64 MOVZ/MOVK (dan MOV/MOVK).
 * Menggunakan BigInt agar representasi hex dan desimal tetap akurat hingga 64-bit.
 */
export function extractNativeConstants64(
  instructions: DisasmInstruction[],
): NativeConstantEntry[] {
  const active = new Map<string, bigint>();
  const results: NativeConstantEntry[] = [];

  for (const insn of instructions) {
    const mn = insn.mnemonic.toLowerCase();
    if (mn === 'movz' || mn === 'mov') {
      const parts = insn.opStr.split(',');
      if (parts.length < 2) continue;
      const reg = parts[0].trim().toLowerCase();
      if (!reg.startsWith('x') && !reg.startsWith('w')) continue;
      const imm = parseImmBigInt(parts[1]);
      if (imm === null) {
        active.delete(reg);
        continue;
      }
      const shift = parseShift(parts[2]);
      const fullVal = ((imm & 0xffffn) << BigInt(shift)) & MASK_64;
      active.set(reg, fullVal);
      continue;
    }

    if (mn === 'movk') {
      const parts = insn.opStr.split(',');
      if (parts.length < 2) continue;
      const reg = parts[0].trim().toLowerCase();
      const imm = parseImmBigInt(parts[1]);
      if (imm === null) continue;
      const shift = parseShift(parts[2]);
      const prev = active.get(reg);
      if (prev === undefined) continue;

      const clearMask = ~(0xffffn << BigInt(shift)) & MASK_64;
      const nextVal = ((prev & clearMask) | ((imm & 0xffffn) << BigInt(shift))) & MASK_64;
      active.set(reg, nextVal);

      results.push({
        value: nextVal.toString(10),
        hex: `0x${nextVal.toString(16)}`,
        pc: insn.address,
        reg,
        kind: 'movz_movk',
      });
      continue;
    }

    if (mn === 'bl' || mn === 'blr' || mn === 'ret' || mn === 'b' || mn === 'br') {
      active.clear();
    }
  }

  return results;
}

/**
 * Ekstrak konstanta 64-bit dan sisipkan anotasi inline (hex + desimal)
 * langsung pada instruksi MOVK pembentuk konstanta.
 */
export function annotateNativeConstantsInline(
  instructions: DisasmInstruction[],
): NativeConstantEntry[] {
  const constants = extractNativeConstants64(instructions);
  if (constants.length === 0) return constants;
  // Anotasi inline hanya untuk konstanta hasil MOVZ/MOVK (konstanta lain tidak ditempel agar disasm tetap ringkas).

  const byPc = new Map<number, NativeConstantEntry>();
  for (const c of constants) byPc.set(c.pc, c);

  for (const insn of instructions) {
    const hit = byPc.get(insn.address);
    if (!hit) continue;
    const tag = `const ${hit.hex} (${hit.value})`;
    if (!insn.annotation) {
      insn.annotation = tag;
    } else if (!insn.annotation.includes(hit.hex)) {
      insn.annotation = `${insn.annotation} | ${tag}`;
    }
  }

  return constants;
}

// ---------------------------------------------------------------------------
// Utilitas parsing operand
// ---------------------------------------------------------------------------

function splitOps(opStr: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of opStr) {
    if (ch === '[') depth++;
    if (ch === ']') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** Normalisasi nama register: w8 -> x8, wsp/sp -> sp, fp -> x29. Mengembalikan null bila bukan GPR. */
function normReg(token: string | undefined): string | null {
  const t = (token ?? '').trim().toLowerCase();
  if (t === 'sp' || t === 'wsp') return 'sp';
  if (t === 'fp') return 'x29';
  if (t === 'xzr' || t === 'wzr') return 'xzr';
  const m = /^[xw](\d+)$/.exec(t);
  if (!m) return null;
  const n = Number.parseInt(m[1], 10);
  return n >= 0 && n <= 30 ? `x${n}` : null;
}

/** Parse immediate yang WAJIB berawalan '#', sehingga nomor register tidak pernah terbaca sebagai nilai. */
function parseHashImm(token: string | undefined): number | null {
  const m = /^#\s*(-?)(0x[0-9a-f]+|\d+)$/i.exec((token ?? '').trim());
  if (!m) return null;
  const raw = m[2];
  const val = raw.toLowerCase().startsWith('0x') ? Number.parseInt(raw, 16) : Number.parseInt(raw, 10);
  if (!Number.isFinite(val)) return null;
  return m[1] === '-' ? -val : val;
}

function isStackReg(reg: string | null): boolean {
  return reg === 'sp' || reg === 'x29';
}

const STORE_OR_COMPARE = new Set([
  'str', 'strb', 'strh', 'stur', 'sturb', 'sturh', 'stp', 'stnp', 'stlr', 'stlrb', 'stlrh', 'stxr', 'stlxr',
  'cmp', 'cmn', 'tst', 'ccmp', 'ccmn', 'b', 'bl', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz', 'nop',
]);

const LOAD_MNEMONICS = new Set([
  'ldr', 'ldrb', 'ldrh', 'ldrsw', 'ldrsb', 'ldrsh', 'ldur', 'ldurb', 'ldurh', 'ldursw', 'ldp', 'ldpsw',
  'ldar', 'ldarb', 'ldarh', 'ldxr', 'ldaxr',
]);

const MEM_MNEMONICS = new Set([
  ...LOAD_MNEMONICS,
  'str', 'strb', 'strh', 'stur', 'sturb', 'sturh', 'stp', 'stnp',
]);

interface MemOperand {
  base: string | null;
  /** null bila tidak ada immediate (mis. [xN] atau [xN, xM]). */
  imm: number | null;
  regIndex: boolean;
}

/** Parse operand memori `[xN]`, `[xN, #imm]`, `[xN, #imm]!`, `[xN], #imm`, `[xN, xM, ...]`. */
function parseMemOperand(ops: string[]): MemOperand | null {
  const joined = ops.join(', ');
  const m = /\[\s*([^,\]\s]+)\s*(?:,\s*([^\]]*))?\]\s*!?\s*(?:,\s*(#\s*-?(?:0x[0-9a-f]+|\d+)))?/i.exec(joined);
  if (!m) return null;
  const base = normReg(m[1]);
  const inner = (m[2] ?? '').trim();
  if (inner) {
    const first = inner.split(',')[0].trim();
    const imm = parseHashImm(first);
    if (imm !== null) return { base, imm, regIndex: false };
    return { base, imm: null, regIndex: true };
  }
  if (m[3]) return { base, imm: parseHashImm(m[3]), regIndex: false };
  return { base, imm: null, regIndex: false };
}

/** Register tujuan utama sebuah instruksi (null untuk store/compare/branch). */
function destRegs(mn: string, ops: string[]): string[] {
  if (STORE_OR_COMPARE.has(mn)) return [];
  if (mn === 'ldp' || mn === 'ldpsw') {
    return [normReg(ops[0]), normReg(ops[1])].filter((r): r is string => r !== null);
  }
  const d = normReg(ops[0]);
  return d ? [d] : [];
}

function toConstEntry(value: bigint, pc: number, reg: string, kind: NativeConstantKind, note?: string): NativeConstantEntry {
  return {
    value: value.toString(10),
    hex: `0x${value.toString(16)}`,
    pc,
    reg,
    kind,
    note,
  };
}

const KIND_PRIORITY: Record<NativeConstantKind, number> = {
  movz_movk: 0,
  literal_pool: 1,
  mov_imm: 2,
  cmp_imm: 3,
  add_sub_imm: 4,
  adrp_add: 5,
};

export interface ExtractConstantsOptions {
  /** Pembaca nilai literal pool pada alamat virtual (4 atau 8 byte, little-endian). */
  readWord?: (vaddr: number, size: 4 | 8) => bigint | null;
  /** Batas jumlah entri hasil (default 120). Prioritas: MOVZ/MOVK, literal, MOV, CMP, ADD/SUB, ADRP+ADD. */
  maxItems?: number;
}

/**
 * Ekstrak konstanta dari sebuah fungsi yang sudah di-disasm penuh:
 * - MOVZ/MOVK (nilai 32/64-bit penuh),
 * - immediate MOV/MOVZ tunggal, CMP/CMN immediate, ADD/SUB immediate (non-stack, bukan pembentuk alamat),
 * - LDR literal (nilai dibaca dari literal pool bila readWord tersedia),
 * - ADRP+ADD (alamat data).
 * Nilai identik dengan kind yang sama digabung (occurrences) dan pc = kemunculan pertama.
 */
export function extractNativeConstants(
  instructions: DisasmInstruction[],
  options: ExtractConstantsOptions = {},
): NativeConstantEntry[] {
  const maxItems = options.maxItems ?? 120;
  const all: NativeConstantEntry[] = [...extractNativeConstants64(instructions)];
  const merged = new Map<string, NativeConstantEntry>();
  for (const c of all) {
    merged.set(`${c.kind}:${c.value}:${c.reg}`, { ...c, occurrences: 1 });
  }

  const addUnique = (entry: NativeConstantEntry): void => {
    const key = `${entry.kind}:${entry.value}`;
    const prev = merged.get(key);
    if (prev) {
      prev.occurrences = (prev.occurrences ?? 1) + 1;
      return;
    }
    merged.set(key, { ...entry, occurrences: 1 });
  };

  // Halaman ADRP aktif per register (untuk ADRP+ADD) dengan jendela pendek.
  const pages = new Map<string, { page: number; idx: number }>();

  for (let i = 0; i < instructions.length; i++) {
    const insn = instructions[i];
    const mn = insn.mnemonic.toLowerCase();
    const ops = splitOps(insn.opStr);

    if (mn === 'adrp') {
      const rd = normReg(ops[0]);
      const page = parseHashImm(ops[1]);
      if (rd && page !== null) pages.set(rd, { page, idx: i });
      continue;
    }

    if (mn === 'mov' || mn === 'movz') {
      const rd = normReg(ops[0]);
      const imm = parseHashImm(ops[1]);
      const maxImm = mn === 'movz' ? 0xffff : 0xffffffff;
      if (rd && rd !== 'xzr' && imm !== null && imm >= 4 && imm <= maxImm) {
        // Lewati bila segera dilengkapi MOVK pada register yang sama (sudah tercakup MOVZ/MOVK).
        let completedByMovk = false;
        for (let k = i + 1; k < Math.min(instructions.length, i + 4); k++) {
          if (instructions[k].mnemonic.toLowerCase() === 'movk' && normReg(splitOps(instructions[k].opStr)[0]) === rd) {
            completedByMovk = true;
            break;
          }
        }
        const shiftMatch = mn === 'movz' && ops[2] ? /lsl\s+#?(\d+)/i.exec(ops[2]) : null;
        const sh = shiftMatch ? Number.parseInt(shiftMatch[1], 10) : 0;
        const val = (BigInt(imm) << BigInt(sh)) & MASK_64;
        if (!completedByMovk) {
          addUnique(toConstEntry(val, insn.address, ops[0].toLowerCase(), 'mov_imm'));
        }
      }
      if (rd) pages.delete(rd);
      continue;
    }

    if (mn === 'cmp' || mn === 'cmn') {
      const imm = parseHashImm(ops[1]);
      if (imm !== null && imm >= 4 && imm <= 0xffffff) {
        addUnique(toConstEntry(BigInt(imm), insn.address, (ops[0] ?? '').toLowerCase(), 'cmp_imm'));
      }
      continue;
    }

    if (mn === 'add' || mn === 'sub') {
      const rd = normReg(ops[0]);
      const rn = normReg(ops[1]);
      const imm = parseHashImm(ops[2]);
      const shifted = ops.length >= 4 && /lsl/i.test(ops[3]);
      if (rd && rn && imm !== null && !shifted) {
        const page = pages.get(rn);
        if (mn === 'add' && page && i - page.idx <= 12) {
          addUnique(
            toConstEntry(BigInt(page.page + imm), insn.address, ops[0].toLowerCase(), 'adrp_add', 'alamat data (ADRP+ADD)'),
          );
        } else if (!isStackReg(rn) && rd !== 'sp' && imm >= 8 && insn.refStringAddr === undefined) {
          addUnique(toConstEntry(BigInt(imm), insn.address, ops[0].toLowerCase(), 'add_sub_imm', `${mn} imm`));
        }
        pages.delete(rd);
      } else if (rd) {
        pages.delete(rd);
      }
      continue;
    }

    if (mn === 'ldr' && ops.length >= 2 && !insn.opStr.includes('[')) {
      const rt = (ops[0] ?? '').toLowerCase();
      const target = parseHashImm(ops[1]);
      if (target !== null && target > 0 && options.readWord && (rt.startsWith('x') || rt.startsWith('w'))) {
        const size: 4 | 8 = rt.startsWith('x') ? 8 : 4;
        const v = options.readWord(target, size);
        if (v !== null && v >= 4n) {
          addUnique(toConstEntry(v, insn.address, rt, 'literal_pool', `literal pool @0x${target.toString(16)}`));
        }
      }
      continue;
    }

    if (mn === 'bl' || mn === 'blr' || mn === 'ret' || mn === 'b' || mn === 'br') {
      pages.clear();
    }
  }

  const list = Array.from(merged.values());
  list.sort((a, b) => KIND_PRIORITY[a.kind ?? 'adrp_add'] - KIND_PRIORITY[b.kind ?? 'adrp_add'] || a.pc - b.pc);
  const capped = list.slice(0, maxItems);
  capped.sort((a, b) => a.pc - b.pc);
  return capped;
}

// ---------------------------------------------------------------------------
// Akses offset dengan konteks (stack / jni / data / unknown)
// ---------------------------------------------------------------------------

const MAX_JNI_TABLE_OFFSET = 0x800;
const MAX_FIELD_OFFSET = 0x200;

export interface ExtractOffsetOptions {
  maxStack?: number;
  maxJni?: number;
  maxData?: number;
  maxUnknown?: number;
}

/**
 * Ekstrak akses offset immediate (#0x...) dari load/store/add/sub berbasis register.
 * - Register-index murni ([xN], [xN,xM], add xA,xB,xC) dan nomor register tidak pernah dibaca sebagai offset.
 * - Pembentukan alamat ADRP+ADD tidak dianggap offset field.
 * - Setiap akses diberi konteks: stack (sp/x29), jni (tabel JNIEnv / fungsi indirect), data (basis alamat data jelas),
 *   atau unknown. Hanya konteks `data` yang layak menjadi draft field.
 */
export function extractOffsetAccesses(
  instructions: DisasmInstruction[],
  funcName: string,
  funcAddr: number,
  maxItems = 80,
  options: ExtractOffsetOptions = {},
): OffsetAccessEntry[] {
  const caps: Record<OffsetContext, number> = {
    stack: options.maxStack ?? 8,
    jni: options.maxJni ?? 12,
    data: options.maxData ?? maxItems,
    unknown: options.maxUnknown ?? 24,
  };
  const counts: Record<OffsetContext, number> = { stack: 0, jni: 0, data: 0, unknown: 0 };
  const out: OffsetAccessEntry[] = [];
  const seen = new Set<string>();

  const envRegs = new Set<string>();
  if (/^Java_|^JNI_OnLoad/.test(funcName)) envRegs.add('x0');
  const tableRegs = new Set<string>();
  const tableCand = new Map<string, number>();
  const dataBase = new Map<string, number>();
  const pages = new Map<string, { page: number; idx: number }>();

  const push = (
    insn: DisasmInstruction,
    mn: string,
    offset: number,
    baseReg: string,
    context: OffsetContext,
    baseAddr: number | null,
    note?: string,
  ): void => {
    if (counts[context] >= caps[context]) return;
    const abs = Math.abs(offset);
    const offsetHex = `${offset < 0 ? '-' : ''}0x${abs.toString(16)}`;
    const key = `${insn.address}:${offsetHex}`;
    if (seen.has(key)) return;
    seen.add(key);
    counts[context]++;
    out.push({
      func: funcName,
      funcAddr,
      pc: insn.address,
      mnemonic: mn,
      opStr: insn.opStr,
      offsetHex,
      offsetDec: offset,
      baseAddr,
      baseReg,
      context,
      note,
    });
  };

  for (let i = 0; i < instructions.length; i++) {
    const insn = instructions[i];
    const mn = insn.mnemonic.toLowerCase();
    const ops = splitOps(insn.opStr);
    const dests = destRegs(mn, ops);

    let propagateEnv: string | null = null;
    let propagateTable: string | null = null;
    let propagateCand: string | null = null;
    let propagateData: { reg: string; addr: number } | null = null;
    let propagatePage: { reg: string; page: number } | null = null;

    if (mn === 'adrp') {
      const rd = normReg(ops[0]);
      const page = parseHashImm(ops[1]);
      if (rd && page !== null) propagatePage = { reg: rd, page };
    } else if (mn === 'mov') {
      const rd = normReg(ops[0]);
      const rs = normReg(ops[1]);
      if (rd && rs && envRegs.has(rs)) propagateEnv = rd;
      if (rd && rs && dataBase.has(rs)) propagateData = { reg: rd, addr: dataBase.get(rs)! };
    } else if (mn === 'add' || mn === 'sub') {
      const rd = normReg(ops[0]);
      const rn = normReg(ops[1]);
      const imm = parseHashImm(ops[2]);
      const shifted = ops.length >= 4 && /lsl/i.test(ops[3]);
      if (rd && rn && imm !== null && !shifted) {
        const page = pages.get(rn);
        if (mn === 'add' && (page || insn.refStringAddr !== undefined)) {
          // Pembentukan alamat (ADRP+ADD): bukan offset field; basis data diset untuk akses berikutnya.
          const addr = insn.refStringAddr !== undefined ? insn.refStringAddr : page!.page + imm;
          propagateData = { reg: rd, addr };
        } else if (rd === 'sp' && rn === 'sp') {
          // frame setup/teardown: diabaikan
        } else if (isStackReg(rn)) {
          if (Math.abs(imm) <= 0x1000) push(insn, mn, mn === 'sub' ? -imm : imm, rn, 'stack', null);
        } else if (dataBase.has(rn)) {
          const base = dataBase.get(rn)!;
          if (imm >= 4 && imm <= MAX_FIELD_OFFSET) push(insn, mn, imm, rn, 'data', base);
          propagateData = { reg: rd, addr: mn === 'add' ? base + imm : base - imm };
        } else if (envRegs.has(rn) || tableRegs.has(rn)) {
          // aritmetika pointer pada JNIEnv/tabel: bukan field data
        } else if (imm >= 4 && imm <= MAX_FIELD_OFFSET) {
          push(insn, mn, mn === 'sub' ? -imm : imm, rn, 'unknown', null, 'add/sub immediate pada register basis');
        }
      }
    } else if (MEM_MNEMONICS.has(mn)) {
      const mem = parseMemOperand(ops);
      if (mem && mem.base) {
        const base = mem.base;
        if (mem.imm === null) {
          // [xN] atau [xN, xM]: tidak ada offset immediate -> tidak dicatat sebagai offset.
          if (LOAD_MNEMONICS.has(mn) && !mem.regIndex && dests[0]) {
            if (envRegs.has(base)) propagateTable = dests[0];
            else if (!isStackReg(base)) propagateCand = dests[0];
          }
        } else {
          const off = mem.imm;
          if (isStackReg(base)) {
            if (Math.abs(off) <= 0x1000) push(insn, mn, off, base, 'stack', null);
          } else if (tableRegs.has(base)) {
            if (off >= 0 && off <= MAX_JNI_TABLE_OFFSET && off % 8 === 0) {
              push(insn, mn, off, base, 'jni', null, 'tabel fungsi JNIEnv');
            }
          } else if (tableCand.has(base) && LOAD_MNEMONICS.has(mn) && dests[0] && off >= 0 && off <= MAX_JNI_TABLE_OFFSET && off % 8 === 0) {
            let calls = false;
            for (let k = i + 1; k < Math.min(instructions.length, i + 5); k++) {
              const nx = instructions[k];
              if (nx.mnemonic.toLowerCase() === 'blr' && normReg(nx.opStr.split(',')[0]) === dests[0]) {
                calls = true;
                break;
              }
            }
            if (calls) push(insn, mn, off, base, 'jni', null, 'pola tabel fungsi indirect (JNIEnv/vtable) diikuti blr');
          } else if (dataBase.has(base)) {
            if (off >= 4 && off <= MAX_FIELD_OFFSET) push(insn, mn, off, base, 'data', dataBase.get(base)!);
          } else if (off >= 4 && off <= MAX_FIELD_OFFSET) {
            push(insn, mn, off, base, 'unknown', null);
          }
        }
      }
    }

    // Pembaruan state: tulis ke register tujuan menghapus pelacakan lama.
    for (const d of dests) {
      envRegs.delete(d);
      tableRegs.delete(d);
      tableCand.delete(d);
      dataBase.delete(d);
      pages.delete(d);
    }
    if (mn === 'bl' || mn === 'blr') {
      for (let r = 0; r <= 18; r++) {
        const rn = `x${r}`;
        envRegs.delete(rn);
        tableRegs.delete(rn);
        tableCand.delete(rn);
        dataBase.delete(rn);
        pages.delete(rn);
      }
    }
    if (propagateEnv) envRegs.add(propagateEnv);
    if (propagateTable) tableRegs.add(propagateTable);
    if (propagateCand) tableCand.set(propagateCand, i);
    if (propagateData) dataBase.set(propagateData.reg, propagateData.addr);
    if (propagatePage) pages.set(propagatePage.reg, { page: propagatePage.page, idx: i });
    // Kedaluwarsa kandidat tabel yang terlalu lama.
    for (const [reg, idx] of tableCand) {
      if (i - idx > 16) tableCand.delete(reg);
    }
    for (const [reg, p] of pages) {
      if (i - p.idx > 24) pages.delete(reg);
    }
  }

  out.sort((a, b) => a.pc - b.pc);
  return out;
}

/** Pembaca literal pool berbasis buffer ELF mentah + PT_LOAD (tanpa konteks worker). */
export function makeLiteralReader(
  rawBytes: Uint8Array | null,
  programHeaders: ElfProgramHeader[],
): ((vaddr: number, size: 4 | 8) => bigint | null) | undefined {
  if (!rawBytes || rawBytes.length === 0) return undefined;
  return (vaddr: number, size: 4 | 8): bigint | null => {
    const loc = ptLoadOffset(vaddr, programHeaders);
    if (!loc || loc.remaining < size || loc.offset + size > rawBytes.length) return null;
    let v = 0n;
    for (let k = size - 1; k >= 0; k--) v = (v << 8n) | BigInt(rawBytes[loc.offset + k]);
    return v;
  };
}
