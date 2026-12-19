import { disassembleFallbackArm64, type RawInstruction } from './arm64Fallback';
import capstoneWasmUrl from '@alexaltea/capstone-js/dist/capstone.wasm?url';

/**
 * Jembatan ke @alexaltea/capstone-js 5.0.9 (Capstone 5.0, ARM64) dengan DETAIL aktif.
 *
 * Catatan penting build 5.0.9: pembaca `insn.detail.op` bawaan wrapper JS memakai layout
 * struct v4 sehingga `detail.op` selalu kosong untuk ARM64, dan `regs_access()` adalah
 * method objek `Capstone` (butuh pointer insn dari buffer cs_disasm yang masih hidup),
 * bukan method `insn`. Karena itu operand dibaca langsung dari memori WASM (struct
 * cs_detail Capstone 5.0, wasm32) dan regs_access dipanggil lewat export `_cs_regs_access`
 * selama buffer instruksi belum dibebaskan. Layout divalidasi oleh self-test saat init;
 * bila gagal, seluruh pipeline jatuh ke decoder fallback manual.
 */

export type DetailOpType = 'reg' | 'imm' | 'mem' | 'other';

export interface DetailOp {
  type: DetailOpType;
  /** Nomor GPR 0..30 (fp=29, lr=30); -1 bila bukan GPR terlacak (sp, xzr, SIMD, dll). */
  reg: number;
  regName: string;
  /** Lebar register GPR: 32 (wN), 64 (xN/sp/fp/lr), 0 bila bukan GPR. */
  width: 0 | 32 | 64;
  /** Immediate (hanya type 'imm'); target branch/adr/adrp sudah berupa alamat absolut. */
  imm: number;
  shiftType: number;
  shiftValue: number;
  /** type 'mem': base (nomor GPR, -1 bila sp/lainnya), index (id register, 0 = tidak ada), disp. */
  base: number;
  baseName: string;
  index: number;
  disp: number;
}

export interface InsnDetail {
  address: number;
  size: number;
  /** Word 32-bit little-endian instruksi ini. */
  word: number;
  mnemonic: string;
  opStr: string;
  ops: DetailOp[];
  /** GPR (0..30) yang ditulis menurut regs_access(); null bila regs_access gagal untuk instruksi ini. */
  writeRegs: number[] | null;
}

export interface DetailedInstruction extends RawInstruction {
  /** null bila instruksi didekode oleh fallback manual. */
  detail: InsnDetail | null;
}

interface CsHandleObj {
  handle_ptr: number;
  option(option: number, value: number): void;
  reg_name(id: number): string | null;
  close(): void;
}

interface CsModule {
  Capstone: new (arch: number, mode: number) => CsHandleObj;
  ARCH_ARM64: number;
  MODE_ARM?: number;
  MODE_LITTLE_ENDIAN?: number;
  OPT_DETAIL: number;
  OPT_ON: number;
  getValue(ptr: number, type: string): number | bigint;
  UTF8ToString(ptr: number): string;
  writeArrayToMemory(arr: ArrayLike<number>, ptr: number): void;
  _malloc(n: number): number;
  _free(p: number): void;
  _cs_disasm(
    h: number,
    code: number,
    len: number,
    addr: bigint,
    count: number,
    out: number,
  ): number;
  _cs_free(p: number, n: number): void;
  _cs_regs_access(
    h: number,
    insn: number,
    regsRead: number,
    readCount: number,
    regsWrite: number,
    writeCount: number,
  ): number;
}

// --- Layout struct (Capstone 5.0, wasm32) ---
const INSN_SIZE = 240;
const OFF_ADDRESS = 8;
const OFF_SIZE = 16;
const OFF_MNEMONIC = 42;
const OFF_OPSTR = 74;
const OFF_DETAIL = 236;
/** cs_arm64 di dalam cs_detail: [cc, update_flags, post_index, is_doing_sme, op_count, operands...]. */
const OFF_ARM64 = 96;
const ARM64_MAX_OPS = 8;
const OP_FIRST = 8;
const OP_STRIDE = 56;
const OP_SHIFT_TYPE = 8;
const OP_SHIFT_VALUE = 12;
const OP_TYPE = 20;
const OP_UNION = 32;
const OP_T_REG = 1;
const OP_T_IMM = 2;
const OP_T_MEM = 3;

let initPromise: Promise<'capstone' | 'fallback'> | null = null;
let cs: CsModule | null = null;
let csHandle: CsHandleObj | null = null;
let csh = 0;
let scratch: { rr: number; rc: number; wr: number; wc: number; pp: number } | null = null;
let lastInitError: string | null = null;
const regCache = new Map<number, { name: string; gpr: number; width: 0 | 32 | 64 }>();

function formatBytes(bytes: number[] | Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push((bytes[i] & 0xff).toString(16).padStart(2, '0'));
  }
  return parts.join(' ');
}

function wordBytesHex(code: Uint8Array, off: number): string {
  return formatBytes(code.subarray(off, off + 4));
}

function regInfo(id: number): { name: string; gpr: number; width: 0 | 32 | 64 } {
  let r = regCache.get(id);
  if (r) return r;
  const name = id > 0 && csHandle ? (csHandle.reg_name(id) ?? '') : '';
  let gpr = -1;
  let width: 0 | 32 | 64 = 0;
  const m = /^([xw])(\d{1,2})$/.exec(name);
  if (m) {
    const n = Number.parseInt(m[2], 10);
    if (n <= 30) {
      gpr = n;
      width = m[1] === 'x' ? 64 : 32;
    }
  } else if (name === 'fp') {
    gpr = 29;
    width = 64;
  } else if (name === 'lr') {
    gpr = 30;
    width = 64;
  } else if (name === 'sp') {
    width = 64;
  } else if (name === 'wsp') {
    width = 32;
  }
  r = { name, gpr, width };
  regCache.set(id, r);
  return r;
}

function num(v: number | bigint): number {
  return typeof v === 'bigint' ? Number(v) : v;
}

function readOps(p: number): DetailOp[] | null {
  const m = cs as CsModule;
  const det = num(m.getValue(p + OFF_DETAIL, '*'));
  if (det === 0) return null;
  const info = det + OFF_ARM64;
  const n = num(m.getValue(info + 7, 'i8')) & 0xff;
  if (n > ARM64_MAX_OPS) return null;
  const ops: DetailOp[] = [];
  for (let i = 0; i < n; i++) {
    const o = info + OP_FIRST + i * OP_STRIDE;
    const t = num(m.getValue(o + OP_TYPE, 'i32'));
    const u = o + OP_UNION;
    const op: DetailOp = {
      type: 'other',
      reg: -1,
      regName: '',
      width: 0,
      imm: 0,
      shiftType: num(m.getValue(o + OP_SHIFT_TYPE, 'i32')),
      shiftValue: num(m.getValue(o + OP_SHIFT_VALUE, 'i32')),
      base: -1,
      baseName: '',
      index: 0,
      disp: 0,
    };
    if (t === OP_T_REG) {
      const ri = regInfo(num(m.getValue(u, 'i32')));
      op.type = 'reg';
      op.reg = ri.gpr;
      op.regName = ri.name;
      op.width = ri.width;
    } else if (t === OP_T_IMM) {
      op.type = 'imm';
      op.imm = num(m.getValue(u, 'i64'));
    } else if (t === OP_T_MEM) {
      const bi = regInfo(num(m.getValue(u, 'i32')));
      op.type = 'mem';
      op.base = bi.gpr;
      op.baseName = bi.name;
      op.index = num(m.getValue(u + 4, 'i32'));
      op.disp = num(m.getValue(u + 8, 'i32'));
    }
    ops.push(op);
  }
  return ops;
}

function readWriteRegs(p: number): number[] | null {
  const m = cs as CsModule;
  const s = scratch as NonNullable<typeof scratch>;
  const rc = m._cs_regs_access(csh, p, s.rr, s.rc, s.wr, s.wc);
  if (rc !== 0) return null;
  const k = num(m.getValue(s.wc, 'i8')) & 0xff;
  const out: number[] = [];
  for (let i = 0; i < k; i++) {
    const id = num(m.getValue(s.wr + i * 2, 'i16')) & 0xffff;
    const g = regInfo(id).gpr;
    if (g >= 0 && !out.includes(g)) out.push(g);
  }
  return out;
}

/**
 * Dekode seluruh buffer (kelipatan 4 byte) dengan Capstone detail. Satu entri per word;
 * null untuk word yang tidak bisa didekode Capstone. Melempar error bila API rusak.
 */
function decodeRangeRaw(code: Uint8Array, baseAddress: number): Array<InsnDetail | null> {
  const m = cs as CsModule;
  const s = scratch as NonNullable<typeof scratch>;
  const nWords = Math.floor(code.length / 4);
  const out: Array<InsnDetail | null> = new Array<InsnDetail | null>(nWords).fill(null);
  if (nWords === 0) return out;

  const codePtr = m._malloc(nWords * 4);
  try {
    m.writeArrayToMemory(code.subarray(0, nWords * 4), codePtr);
    let idx = 0;
    while (idx < nWords) {
      const count = m._cs_disasm(
        csh,
        codePtr + idx * 4,
        (nWords - idx) * 4,
        BigInt(baseAddress + idx * 4),
        0,
        s.pp,
      );
      if (count === 0) {
        idx += 1; // word tak dikenal: tetap null, lanjut word berikutnya
        continue;
      }
      const arr = num(m.getValue(s.pp, '*'));
      try {
        for (let i = 0; i < count && idx + i < nWords; i++) {
          const p = arr + i * INSN_SIZE;
          const k = idx + i;
          const w =
            (code[k * 4] | (code[k * 4 + 1] << 8) | (code[k * 4 + 2] << 16) | (code[k * 4 + 3] << 24)) >>> 0;
          out[k] = {
            address: num(m.getValue(p + OFF_ADDRESS, 'i64')),
            size: num(m.getValue(p + OFF_SIZE, 'i16')) & 0xffff,
            word: w,
            mnemonic: m.UTF8ToString(p + OFF_MNEMONIC),
            opStr: m.UTF8ToString(p + OFF_OPSTR),
            ops: readOps(p) ?? [],
            writeRegs: readWriteRegs(p),
          };
        }
      } finally {
        m._cs_free(arr, count);
      }
      idx += count;
    }
  } finally {
    m._free(codePtr);
  }
  return out;
}

function selfTest(): void {
  // adrp x8,#0x2000 ; add x8,x8,#0x2a ; bl #0x1048 ; ldr x0,[x8,#8] ; mov x1,#2 (di 0x1000)
  const code = Uint8Array.of(
    0x08, 0x00, 0x00, 0xb0,
    0x08, 0xa9, 0x00, 0x91,
    0x10, 0x00, 0x00, 0x94,
    0x00, 0x05, 0x40, 0xf9,
    0x41, 0x00, 0x80, 0xd2,
  );
  const r = decodeRangeRaw(code, 0x1000);
  const [adrp, add, bl, ldr, mov] = r;
  const ok =
    adrp?.mnemonic === 'adrp' &&
    adrp.ops.length === 2 &&
    adrp.ops[0].reg === 8 &&
    adrp.ops[1].type === 'imm' &&
    adrp.ops[1].imm === 0x2000 &&
    adrp.writeRegs?.includes(8) === true &&
    add?.mnemonic === 'add' &&
    add.ops.length === 3 &&
    add.ops[2].imm === 0x2a &&
    bl?.mnemonic === 'bl' &&
    bl.ops[0]?.imm === 0x1008 + 0x40 &&
    bl.writeRegs?.includes(30) === true &&
    ldr?.ops[1]?.type === 'mem' &&
    ldr.ops[1].base === 8 &&
    ldr.ops[1].disp === 8 &&
    ldr.writeRegs?.includes(0) === true &&
    mov?.ops[1]?.type === 'imm' &&
    mov.ops[1].imm === 2;
  if (!ok) throw new Error('Self-test Capstone detail API (operand/regs_access) gagal.');
}

export async function ensureDisasmEngine(): Promise<{
  engine: 'capstone' | 'fallback';
  error: string | null;
}> {
  if (!initPromise) {
    initPromise = (async () => {
      try {
        const mod = (await import('@alexaltea/capstone-js')) as unknown as {
          default?: (arg?: Record<string, unknown>) => Promise<unknown>;
        };
        const factory =
          typeof mod.default === 'function'
            ? mod.default
            : (mod as unknown as (arg?: Record<string, unknown>) => Promise<unknown>);
        const m = (await factory({
          locateFile: (path: string) => (path.endsWith('.wasm') ? capstoneWasmUrl : path),
        })) as CsModule;

        if (typeof m.Capstone !== 'function' || typeof m.ARCH_ARM64 !== 'number') {
          throw new Error('Konstanta ARM64 atau konstruktor Capstone tidak tersedia.');
        }
        if (
          typeof m._cs_disasm !== 'function' ||
          typeof m._cs_regs_access !== 'function' ||
          typeof m._cs_free !== 'function'
        ) {
          throw new Error('Ekspor cs_disasm/cs_regs_access tidak tersedia di build Capstone.js ini.');
        }

        const handle = new m.Capstone(m.ARCH_ARM64, (m.MODE_ARM ?? 0) | (m.MODE_LITTLE_ENDIAN ?? 0));
        // Detail aktif sebelum disasm (setara cs.detail = true).
        handle.option(m.OPT_DETAIL, m.OPT_ON);

        cs = m;
        csHandle = handle;
        csh = num(m.getValue(handle.handle_ptr, '*'));
        scratch = {
          rr: m._malloc(128),
          rc: m._malloc(4),
          wr: m._malloc(128),
          wc: m._malloc(4),
          pp: m._malloc(4),
        };
        regCache.clear();
        selfTest();
        lastInitError = null;
        return 'capstone';
      } catch (err) {
        cs = null;
        csHandle = null;
        csh = 0;
        lastInitError =
          err instanceof Error
            ? err.message
            : 'Gagal menginisialisasi Capstone.js; menggunakan decoder fallback.';
        return 'fallback';
      }
    })();
  }

  const engine = await initPromise;
  return { engine, error: lastInitError };
}

/** true bila Capstone detail API siap dipakai (sinkron; panggil setelah ensureDisasmEngine). */
export function isDetailApiReady(): boolean {
  return cs !== null && csHandle !== null && scratch !== null;
}

/**
 * Dekode buffer ARM64 dengan Capstone detail. Satu entri per word (null = tak dikenal).
 * Mengembalikan null bila API belum siap atau gagal saat runtime; pemanggil lalu memakai
 * decoder word manual (regtrack/arm64Fallback) sebagai fallback.
 */
export function decodeDetailRange(
  code: Uint8Array,
  baseAddress: number,
): Array<InsnDetail | null> | null {
  if (!isDetailApiReady()) return null;
  try {
    return decodeRangeRaw(code, baseAddress);
  } catch {
    return null;
  }
}

/**
 * Disassemble the entire ARM64 buffer from baseAddress to baseAddress + code.byteLength.
 *
 * Bug 1 fix (dipertahankan): Capstone dapat berhenti di opcode ARMv8.3+/v8.5+ tertentu.
 * Dekode dilakukan per word; word yang gagal didekode Capstone didekode oleh fallback, dan
 * bila itu pun gagal ditulis `.word 0xXXXXXXXX`. Seluruh rentang fungsi selalu dikembalikan.
 */
export async function disassembleArm64(
  code: Uint8Array,
  baseAddress: number,
  maxInstructions = 2000,
): Promise<{
  engine: 'capstone' | 'fallback';
  instructions: DetailedInstruction[];
  warning: string | null;
}> {
  const { engine, error } = await ensureDisasmEngine();
  const totalBytes = Math.min(code.byteLength, maxInstructions * 4);
  const alignedBytes = totalBytes - (totalBytes % 4);

  if (alignedBytes <= 0) {
    return { engine, instructions: [], warning: null };
  }

  const out: DetailedInstruction[] = [];
  let fallbackCount = 0;
  let wordCount = 0;

  const emitFallbackWord = (off: number): void => {
    const word = code.subarray(off, off + 4);
    let decoded: RawInstruction[] = [];
    try {
      decoded = disassembleFallbackArm64(word, baseAddress + off, 1);
    } catch {
      decoded = [];
    }
    if (decoded.length > 0) {
      out.push({ ...decoded[0], detail: null });
      fallbackCount++;
      return;
    }
    const u = (word[0] | (word[1] << 8) | (word[2] << 16) | (word[3] << 24)) >>> 0;
    out.push({
      address: baseAddress + off,
      bytesHex: wordBytesHex(code, off),
      mnemonic: '.word',
      opStr: `0x${u.toString(16).padStart(8, '0')}`,
      engine: 'fallback',
      detail: null,
    });
    wordCount++;
  };

  let runtimeFailure = false;
  if (engine === 'capstone') {
    const details = decodeDetailRange(code.subarray(0, alignedBytes), baseAddress);
    if (details) {
      for (let k = 0; k < details.length && out.length < maxInstructions; k++) {
        const d = details[k];
        if (d && d.size === 4) {
          out.push({
            address: d.address,
            bytesHex: wordBytesHex(code, k * 4),
            mnemonic: d.mnemonic,
            opStr: d.opStr,
            engine: 'capstone',
            detail: d,
          });
        } else {
          emitFallbackWord(k * 4);
        }
      }

      const notes: string[] = [];
      if (fallbackCount > 0) {
        notes.push(
          `${fallbackCount} instruksi ARMv8.x didekode via fallback agar seluruh rentang fungsi tampil.`,
        );
      }
      if (wordCount > 0) {
        notes.push(`${wordCount} word tidak dikenali dirender sebagai .word.`);
      }
      return {
        engine: 'capstone',
        instructions: out,
        warning: notes.length > 0 ? notes.join(' ') : null,
      };
    }
    runtimeFailure = true;
  }

  const fb = disassembleFallbackArm64(code.subarray(0, alignedBytes), baseAddress, maxInstructions);
  return {
    engine: 'fallback',
    instructions: fb.map((r) => ({ ...r, detail: null })),
    warning: runtimeFailure
      ? 'Capstone detail API gagal saat runtime; menggunakan fallback decoder ARM64.'
      : error
        ? `Menggunakan fallback decoder ARM64 (${error}).`
        : null,
  };
}
