/**
 * Helper tingkat-word ARM64 yang dipakai bersama oleh annotator.ts (detail fungsi)
 * dan xrefIndex.ts (indeks string xref / call graph).
 *
 * Jalur UTAMA memakai Capstone detail API (operand `insn.detail.op`, register tertulis dari
 * `regs_access()` -> writeRegs). Decoder word manual (decodeBranch/gprWriteMask/decodeMovImm/
 * semFromWord) HANYA dipakai bila API Capstone gagal saat runtime atau tidak tersedia.
 *
 * Semua keputusan bersifat KONSERVATIF: bila ragu apakah sebuah instruksi menulis suatu
 * register, register itu dianggap tertimpa (tidak dianotasi).
 */

import type { DetailOp, InsnDetail } from './capstoneBridge';
import { movImmFromDetail, adrTargetFromDetail } from '../strings/rodata';

export const MIN_STR_LEN = 3;
export const MAX_STR_LEN = 4096;
export const ALL_GPR_MASK = 0x7fffffff; // x0..x30
/** Register caller-saved yang dianggap rusak setelah bl/blr: x0..x18 (x30/lr ikut lewat regs_access). */
export const CALLER_SAVED_MASK = 0x7ffff;

export type BranchKind = 'call' | 'jump' | 'cond' | 'indirect' | 'ret';

export interface BranchInfo {
  kind: BranchKind;
  /** Target absolut untuk b/bl/b.cond/cbz/cbnz/tbz/tbnz; undefined untuk br/blr/ret. */
  target?: number;
}

function signExtend(val: number, bits: number): number {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

/** Decode instruksi kontrol-alur. null bila bukan branch. */
export function decodeBranch(u: number, pc: number): BranchInfo | null {
  if ((u & 0xfc000000) >>> 0 === 0x94000000) {
    return { kind: 'call', target: pc + signExtend(u & 0x03ffffff, 26) * 4 };
  }
  if ((u & 0xfc000000) >>> 0 === 0x14000000) {
    return { kind: 'jump', target: pc + signExtend(u & 0x03ffffff, 26) * 4 };
  }
  // b.cond / bc.cond
  if ((u & 0xff000000) >>> 0 === 0x54000000) {
    return { kind: 'cond', target: pc + signExtend((u >>> 5) & 0x7ffff, 19) * 4 };
  }
  // cbz / cbnz
  if ((u & 0x7e000000) >>> 0 === 0x34000000) {
    return { kind: 'cond', target: pc + signExtend((u >>> 5) & 0x7ffff, 19) * 4 };
  }
  // tbz / tbnz
  if ((u & 0x7e000000) >>> 0 === 0x36000000) {
    return { kind: 'cond', target: pc + signExtend((u >>> 5) & 0x3fff, 14) * 4 };
  }
  // br / blr / ret / eret / braa / blraa ...
  if ((u & 0xfe000000) >>> 0 === 0xd6000000) {
    const opc = (u >>> 21) & 0xf;
    if (opc === 1 || opc === 9) return { kind: 'call' };
    if (opc === 2 || opc === 4 || opc === 10 || opc === 11) return { kind: 'ret' };
    return { kind: 'indirect' };
  }
  return null;
}

/** true bila instruksi mengakhiri aliran lurus (b, br, ret): instruksi berikutnya tak pasti. */
export function isTerminator(br: BranchInfo | null): boolean {
  return br !== null && (br.kind === 'jump' || br.kind === 'indirect' || br.kind === 'ret');
}

/**
 * Bitmask (bit r = xr, r 0..30) dari register umum yang MUNGKIN ditulis instruksi.
 * bl/blr menghasilkan ALL_GPR_MASK (semua register dianggap rusak setelah call).
 * Penulisan ke xzr/sp (nomor 31) diabaikan karena tidak pernah dilacak.
 */
export function gprWriteMask(u: number): number {
  const op0 = (u >>> 25) & 0xf;
  const rd = u & 0x1f;
  const rn = (u >>> 5) & 0x1f;
  const rt2 = (u >>> 10) & 0x1f;
  const rs = (u >>> 16) & 0x1f;
  let m = 0;
  const add = (r: number): void => {
    if (r < 31) m |= 1 << r;
  };

  // Data-processing immediate (adr/adrp, add/sub, logical, mov wide, bitfield, extract).
  if (op0 === 0x8 || op0 === 0x9) {
    add(rd);
    return m;
  }

  // Branch / system / exception.
  if (op0 === 0xa || op0 === 0xb) {
    const br = decodeBranch(u, 0);
    if (br && br.kind === 'call') return ALL_GPR_MASK;
    if ((u & 0xffc00000) >>> 0 === 0xd5000000 && ((u >>> 21) & 1) === 1) {
      add(rd); // mrs / sysl menulis Rt
    }
    return m;
  }

  // Loads / stores.
  if ((op0 & 5) === 4) {
    // AdvSIMD load/store structure: hanya writeback basis yang menyentuh GPR.
    const top = (u & 0xbf000000) >>> 0;
    if (top === 0x0c000000 || top === 0x0d000000) {
      if (((u >>> 23) & 1) === 1) add(rn);
      return m;
    }
    const v = (u >>> 26) & 1;
    switch ((u >>> 27) & 7) {
      case 1: // exclusive / ordered / CAS: Rs (status/compare), Rt, Rt2
        add(rd);
        add(rt2);
        add(rs);
        break;
      case 3: // literal
        if (v === 0) add(rd);
        break;
      case 5: {
        // pair
        if (v === 0 && ((u >>> 22) & 1) === 1) {
          add(rd);
          add(rt2);
        }
        const wb = (u >>> 23) & 3;
        if (wb === 1 || wb === 3) add(rn);
        break;
      }
      case 7: {
        const isLoad = ((u >>> 22) & 3) !== 0;
        if (((u >>> 24) & 1) === 1) {
          // unsigned offset
          if (v === 0 && isLoad) add(rd);
        } else if (((u >>> 21) & 1) === 0) {
          // imm9: unscaled / post / unprivileged / pre
          if (v === 0 && isLoad) add(rd);
          const w = (u >>> 10) & 3;
          if (w === 1 || w === 3) add(rn);
        } else {
          const sel = (u >>> 10) & 3;
          if (sel === 2) {
            if (v === 0 && isLoad) add(rd); // register offset
          } else if (sel === 0) {
            add(rd); // atomic memory ops (ldadd/swp/...): Rt, Rs
            add(rs);
          } else {
            add(rd); // ldraa/ldrab (+ writeback)
            if (((u >>> 11) & 1) === 1) add(rn);
          }
        }
        break;
      }
      default:
        add(rd); // tidak dikenal: konservatif
        break;
    }
    return m;
  }

  // Data-processing register.
  if ((op0 & 7) === 5) {
    // ccmn/ccmp: bits 4:0 = nzcv, bukan Rd.
    if ((u & 0x3fe00000) >>> 0 === 0x3a400000) return 0;
    add(rd);
    return m;
  }

  // SIMD / FP: hanya FP->int, umov, smov yang menulis GPR.
  if ((op0 & 7) === 7) {
    if ((u & 0x7f200000) >>> 0 === 0x1e200000 && ((u >>> 10) & 0x3f) === 0) {
      const opcode = (u >>> 16) & 7;
      if (opcode !== 2 && opcode !== 3 && opcode !== 7) add(rd);
      return m;
    }
    const simd = (u & 0xbfe0fc00) >>> 0;
    if (simd === 0x0e003c00 || simd === 0x0e002c00) add(rd);
    return m;
  }

  // Grup lain (SVE, reserved, SME): konservatif, anggap Rd tertulis.
  add(rd);
  return m;
}

/** `mov/movz xN, #imm` (hw = 0). */
export function decodeMovImm(u: number): { rd: number; imm: number } | null {
  if ((u & 0x7f800000) >>> 0 !== 0x52800000) return null;
  if (((u >>> 21) & 3) !== 0) return null;
  const rd = u & 0x1f;
  if (rd >= 31) return null;
  return { rd, imm: (u >>> 5) & 0xffff };
}

/** Ambil word LE dari "aa bb cc dd". null bila format tak valid. */
export function wordFromBytesHex(hex: string): number | null {
  const parts = hex.trim().split(/\s+/);
  if (parts.length !== 4) return null;
  let u = 0;
  for (let i = 3; i >= 0; i--) {
    const b = Number.parseInt(parts[i], 16);
    if (!Number.isFinite(b) || b < 0 || b > 255) return null;
    u = u * 256 + b;
  }
  return u;
}

function lenOrUndefined(imm: number): number | undefined {
  return imm >= MIN_STR_LEN && imm <= MAX_STR_LEN ? imm : undefined;
}

// ---------------------------------------------------------------------------
// Pandangan instruksi: branch, register tertulis, konstanta mov #imm.
// ---------------------------------------------------------------------------

export interface InsnView {
  branch: BranchInfo | null;
  /** Bitmask GPR (bit r = xr) yang MUNGKIN tertimpa instruksi ini (sudah termasuk clobber call). */
  writeMask: number;
  /** `mov xN, #imm` (MOVZ/MOVN/MOV/ORR) bila ada. */
  movImm: { rd: number; imm: number } | null;
}

function immOf(op: DetailOp | undefined): number | null {
  return op !== undefined && op.type === 'imm' ? op.imm : null;
}

/** Klasifikasi branch dari mnemonik + operand Capstone (target = op imm absolut). */
export function branchFromDetail(d: InsnDetail): BranchInfo | null {
  const mn = d.mnemonic;
  const ops = d.ops;
  switch (mn) {
    case 'bl':
      return { kind: 'call', target: immOf(ops[0]) ?? undefined };
    case 'b':
      return { kind: 'jump', target: immOf(ops[0]) ?? undefined };
    case 'cbz':
    case 'cbnz':
      return { kind: 'cond', target: immOf(ops[1]) ?? undefined };
    case 'tbz':
    case 'tbnz':
      return { kind: 'cond', target: immOf(ops[2]) ?? undefined };
    case 'blr':
    case 'blraa':
    case 'blraaz':
    case 'blrab':
    case 'blrabz':
      return { kind: 'call' };
    case 'br':
    case 'braa':
    case 'braaz':
    case 'brab':
    case 'brabz':
    case 'drps':
      return { kind: 'indirect' };
    case 'ret':
    case 'retaa':
    case 'retab':
    case 'eret':
    case 'eretaa':
    case 'eretab':
      return { kind: 'ret' };
    default:
      break;
  }
  if (mn.startsWith('b.') || mn.startsWith('bc.')) {
    return { kind: 'cond', target: immOf(ops[0]) ?? undefined };
  }
  return null;
}

/** Pandangan dari Capstone detail: register tertulis dari regs_access() -> writeRegs. */
export function viewFromDetail(d: InsnDetail): InsnView {
  const branch = branchFromDetail(d);
  let mask = 0;
  if (d.writeRegs === null) {
    // regs_access gagal untuk instruksi ini: jatuh ke decoder manual (konservatif).
    mask = gprWriteMask(d.word);
  } else {
    for (const r of d.writeRegs) if (r >= 0 && r < 31) mask |= 1 << r;
  }
  // Setelah bl/blr hanya register callee-saved yang dianggap selamat: invalidasi x0..x18 (+lr).
  if (branch !== null && branch.kind === 'call') mask |= CALLER_SAVED_MASK | (1 << 30);
  return { branch, writeMask: mask, movImm: movImmFromDetail(d) };
}

/** Pandangan dari decoder word manual (FALLBACK saat Capstone detail API tidak tersedia). */
export function viewFromWord(u: number, pc: number): InsnView {
  return { branch: decodeBranch(u, pc), writeMask: gprWriteMask(u), movImm: decodeMovImm(u) };
}

/**
 * Pasangan Go (ptr, len): pointer di xN (hasil ADRP+ADD/ADR), panjang di x(N+1) lewat
 * `mov/movz x(N+1), #imm` dalam blok lurus yang sama (sebelum call printslice/printstring
 * dan sejenisnya). Memindai ke depan lebih dulu, lalu ke belakang; berhenti di branch,
 * call, branch-target, atau penulisan ke xN/x(N+1) selain mov #imm itu sendiri.
 * Hanya menerima 3 <= len <= 4096.
 */
export function findExplicitLen(
  getView: (idx: number) => InsnView | null,
  isTarget: (idx: number) => boolean,
  count: number,
  idx: number,
  destReg: number,
): number | undefined {
  if (destReg < 0 || destReg + 1 > 30) return undefined;
  const lenReg = destReg + 1;
  const lenBit = 1 << lenReg;
  const destBit = 1 << destReg;

  for (let k = idx + 1; k < count && k <= idx + 8; k++) {
    if (isTarget(k)) break;
    const v = getView(k);
    if (v === null) break;
    if (v.movImm && v.movImm.rd === lenReg) return lenOrUndefined(v.movImm.imm);
    if (v.branch !== null) break;
    if ((v.writeMask & (lenBit | destBit)) !== 0) break;
  }

  for (let k = idx - 1; k >= 0 && k >= idx - 8; k--) {
    if (isTarget(k + 1)) break;
    const v = getView(k);
    if (v === null) break;
    if (v.branch !== null) break;
    if (v.movImm && v.movImm.rd === lenReg) return lenOrUndefined(v.movImm.imm);
    if ((v.writeMask & lenBit) !== 0) break;
  }

  return undefined;
}

// ---------------------------------------------------------------------------
// Semantik instruksi untuk xref/anotasi (ADRP/ADR/ADD/LDR/BL/B).
// ---------------------------------------------------------------------------

export type Sem =
  | { k: 'branch'; mn: string; target: number | null }
  | { k: 'cbranch'; target: number | null }
  | { k: 'adr'; rd: number | null; target: number | null }
  | { k: 'adrp'; rd: number | null; page: number | null }
  | { k: 'add'; rd: number | null; rn: number | null; imm: number | null }
  | { k: 'ldr'; base: number | null; off: number | null }
  | { k: 'ldrlit'; target: number | null }
  | { k: 'none' };

const SEM_NONE: Sem = { k: 'none' };

function xReg(op: DetailOp | undefined): number | null {
  return op !== undefined && op.type === 'reg' && op.width === 64 && op.reg >= 0 && op.reg < 31
    ? op.reg
    : null;
}

/** Semantik dari Capstone detail (jalur utama): semua nilai dari insn.detail.op. */
export function semFromDetail(d: InsnDetail): Sem {
  const mn = d.mnemonic;
  const ops = d.ops;
  switch (mn) {
    case 'bl':
    case 'b':
      return { k: 'branch', mn, target: immOf(ops[0]) };
    case 'cbz':
    case 'cbnz':
      return { k: 'cbranch', target: immOf(ops[1]) };
    case 'tbz':
    case 'tbnz':
      return { k: 'cbranch', target: immOf(ops[2]) };
    case 'adrp':
    case 'adr': {
      const t = adrTargetFromDetail(d);
      if (!t) return mn === 'adr' ? { k: 'adr', rd: null, target: null } : { k: 'adrp', rd: null, page: null };
      return t.page
        ? { k: 'adrp', rd: t.rd, page: t.target }
        : { k: 'adr', rd: t.rd, target: t.target };
    }
    case 'add': {
      if (ops.length < 3 || ops[2].type !== 'imm') return SEM_NONE;
      let imm: number | null = ops[2].imm;
      // add xd, xn, #imm, lsl #12 — shift lain dianggap tidak pasti.
      if (ops[2].shiftValue === 12) imm *= 4096;
      else if (ops[2].shiftValue !== 0) imm = null;
      return { k: 'add', rd: xReg(ops[0]), rn: xReg(ops[1]), imm };
    }
    case 'ldr':
    case 'ldrb':
    case 'ldrh': {
      const o1 = ops[1];
      if (o1 === undefined) return SEM_NONE;
      if (o1.type === 'imm') return { k: 'ldrlit', target: o1.imm };
      if (o1.type === 'mem') {
        const base = o1.base >= 0 && o1.base < 31 ? o1.base : null;
        return { k: 'ldr', base, off: o1.index === 0 ? o1.disp : null };
      }
      return SEM_NONE;
    }
    default:
      break;
  }
  if (mn.startsWith('b.')) return { k: 'branch', mn, target: immOf(ops[0]) };
  return SEM_NONE;
}

/**
 * Semantik dari word mentah (FALLBACK manual saat Capstone detail API tidak tersedia).
 * Hanya bentuk yang dipakai indeks xref: BL/B, ADR, ADRP, ADD imm 64-bit, LDR literal.
 */
export function semFromWord(u: number, pc: number): Sem {
  const br = decodeBranch(u, pc);
  if (br && (br.kind === 'call' || br.kind === 'jump') && br.target !== undefined) {
    return { k: 'branch', mn: br.kind === 'call' ? 'bl' : 'b', target: br.target };
  }
  if ((u & 0x9f000000) >>> 0 === 0x10000000) {
    const imm = signExtend((((u >>> 5) & 0x7ffff) << 2) | ((u >>> 29) & 0x3), 21);
    const rd = u & 0x1f;
    return { k: 'adr', rd: rd < 31 ? rd : null, target: pc + imm };
  }
  if ((u & 0xff800000) >>> 0 === 0x91000000) {
    const rn = (u >>> 5) & 0x1f;
    const rd = u & 0x1f;
    const imm12 = (u >>> 10) & 0xfff;
    return {
      k: 'add',
      rd: rd < 31 ? rd : null,
      rn: rn < 31 ? rn : null,
      imm: ((u >>> 22) & 1) === 1 ? imm12 * 4096 : imm12,
    };
  }
  if ((u & 0xbf000000) >>> 0 === 0x18000000) {
    return { k: 'ldrlit', target: pc + signExtend((u >>> 5) & 0x7ffff, 19) * 4 };
  }
  if ((u & 0x9f000000) >>> 0 === 0x90000000) {
    const imm = signExtend((((u >>> 5) & 0x7ffff) << 2) | ((u >>> 29) & 0x3), 21);
    const rd = u & 0x1f;
    return {
      k: 'adrp',
      rd: rd < 31 ? rd : null,
      page: Math.floor(pc / 4096) * 4096 + imm * 4096,
    };
  }
  return SEM_NONE;
}
