/**
 * Helper tingkat-word ARM64 yang dipakai bersama oleh annotator.ts (detail fungsi)
 * dan xrefIndex.ts (indeks string xref / call graph).
 *
 * Semua keputusan di sini bersifat KONSERVATIF: bila ragu apakah sebuah instruksi menulis
 * suatu register, register itu dianggap tertimpa (tidak dianotasi). Tidak ada regex string.
 */

export const MIN_STR_LEN = 3;
export const MAX_STR_LEN = 4096;
export const ALL_GPR_MASK = 0x7fffffff; // x0..x30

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

/**
 * Pasangan Go (ptr, len): pointer di xN (hasil ADRP+ADD/ADR), panjang di x(N+1) lewat
 * `mov/movz x(N+1), #imm` dalam blok lurus yang sama (sebelum call printslice/printstring
 * dan sejenisnya). Memindai ke depan lebih dulu, lalu ke belakang; berhenti di branch,
 * call, branch-target, atau penulisan ke xN/x(N+1) selain mov #imm itu sendiri.
 * Hanya menerima 3 <= len <= 4096.
 */
export function findExplicitLen(
  getWord: (idx: number) => number | null,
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
    const u = getWord(k);
    if (u === null) break;
    const mi = decodeMovImm(u);
    if (mi && mi.rd === lenReg) return lenOrUndefined(mi.imm);
    if (decodeBranch(u, 0) !== null) break;
    if ((gprWriteMask(u) & (lenBit | destBit)) !== 0) break;
  }

  for (let k = idx - 1; k >= 0 && k >= idx - 8; k--) {
    if (isTarget(k + 1)) break;
    const u = getWord(k);
    if (u === null) break;
    if (decodeBranch(u, 0) !== null) break;
    const mi = decodeMovImm(u);
    if (mi && mi.rd === lenReg) return lenOrUndefined(mi.imm);
    if ((gprWriteMask(u) & lenBit) !== 0) break;
  }

  return undefined;
}
