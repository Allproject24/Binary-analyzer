import type { DisasmInstruction } from '../../core/types/elf';
import type { GoConstantEntry } from '../types';

const MASK_64 = (1n << 64n) - 1n;

function parseImmHexOrDec(token: string): bigint | null {
  const cleaned = token.trim().replace(/^#/, '');
  if (/^0x[0-9a-f]+$/i.test(cleaned)) {
    try {
      return BigInt(cleaned);
    } catch {
      return null;
    }
  }
  if (/^-?[0-9]+$/.test(cleaned)) {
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
 * Extract 64-bit integer constants built by ARM64 MOVZ + MOVK sequences.
 * Uses BigInt for exact 64-bit decimal and hex representation.
 */
export function extractGoConstants64(
  instructions: DisasmInstruction[],
): GoConstantEntry[] {
  const active = new Map<string, { val: bigint; shiftSeen: number }>();
  const results: GoConstantEntry[] = [];

  for (const insn of instructions) {
    const mn = insn.mnemonic.toLowerCase();
    if (mn === 'movz' || mn === 'mov') {
      const parts = insn.opStr.split(',');
      if (parts.length < 2) continue;
      const reg = parts[0].trim().toLowerCase();
      if (!reg.startsWith('x') && !reg.startsWith('w')) continue;
      const imm = parseImmHexOrDec(parts[1]);
      if (imm === null) {
        active.delete(reg);
        continue;
      }
      const shift = parseShift(parts[2]);
      const fullVal = ((imm & 0xffffn) << BigInt(shift)) & MASK_64;
      active.set(reg, { val: fullVal, shiftSeen: 1 });
      continue;
    }

    if (mn === 'movk') {
      const parts = insn.opStr.split(',');
      if (parts.length < 2) continue;
      const reg = parts[0].trim().toLowerCase();
      const imm = parseImmHexOrDec(parts[1]);
      if (imm === null) continue;
      const shift = parseShift(parts[2]);
      const prev = active.get(reg);
      if (!prev) continue;

      const clearMask = ~(0xffffn << BigInt(shift)) & MASK_64;
      const nextVal = ((prev.val & clearMask) | ((imm & 0xffffn) << BigInt(shift))) & MASK_64;
      const nextSeen = prev.shiftSeen + 1;
      active.set(reg, { val: nextVal, shiftSeen: nextSeen });

      const hexStr = `0x${nextVal.toString(16)}`;
      results.push({
        value: nextVal.toString(10),
        hex: hexStr,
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
 * Extended constant extraction for priority Go functions:
 * - MOVZ/MOVK 64-bit sequences
 * - MOV/ADD/SUB immediate values
 * - CMP/CMN immediate comparisons
 * - ADRP+ADD PC-relative addresses
 * - LDR literal pool PC-relative addresses
 */
export function extractGoPriorityConstants(
  instructions: DisasmInstruction[],
  maxPerFunc = 64,
): GoConstantEntry[] {
  const results: GoConstantEntry[] = [];
  const seen = new Set<string>();
  const movActive = new Map<string, { val: bigint; shiftSeen: number }>();
  const adrpPages = new Map<string, number>();

  const push = (entry: GoConstantEntry) => {
    if (results.length >= maxPerFunc) return;
    const key = `${entry.kind ?? ''}:${entry.reg}:${entry.hex}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push(entry);
  };

  for (const insn of instructions) {
    if (results.length >= maxPerFunc) break;
    const mn = insn.mnemonic.toLowerCase();
    const opStr = insn.opStr;
    const parts = opStr.split(',').map((p) => p.trim());

    if (mn === 'adrp' && parts.length >= 2) {
      const reg = parts[0].toLowerCase();
      const target = parseImmHexOrDec(parts[1]);
      if (target !== null && target >= 0n) {
        adrpPages.set(reg, Number(target));
      }
      continue;
    }

    if (mn === 'movz' || mn === 'mov') {
      if (parts.length < 2) continue;
      const reg = parts[0].toLowerCase();
      if (!reg.startsWith('x') && !reg.startsWith('w')) continue;
      const imm = parseImmHexOrDec(parts[1]);
      if (imm === null) {
        movActive.delete(reg);
        continue;
      }
      const shift = parseShift(parts[2]);
      const fullVal = ((imm & 0xffffn) << BigInt(shift)) & MASK_64;
      movActive.set(reg, { val: fullVal, shiftSeen: 1 });
      // Skip trivial 0/1/2 constants to keep constants.json high-signal
      if (fullVal > 3n || mn === 'movz') {
        push({
          value: fullVal.toString(10),
          hex: `0x${fullVal.toString(16)}`,
          pc: insn.address,
          reg,
          kind: 'imm',
          insn: mn,
        });
      }
      continue;
    }

    if (mn === 'movk' && parts.length >= 2) {
      const reg = parts[0].toLowerCase();
      const imm = parseImmHexOrDec(parts[1]);
      if (imm === null) continue;
      const shift = parseShift(parts[2]);
      const prev = movActive.get(reg);
      if (!prev) continue;
      const clearMask = ~(0xffffn << BigInt(shift)) & MASK_64;
      const nextVal = ((prev.val & clearMask) | ((imm & 0xffffn) << BigInt(shift))) & MASK_64;
      movActive.set(reg, { val: nextVal, shiftSeen: prev.shiftSeen + 1 });
      push({
        value: nextVal.toString(10),
        hex: `0x${nextVal.toString(16)}`,
        pc: insn.address,
        reg,
        kind: 'movz_movk',
        insn: 'movk',
      });
      continue;
    }

    if ((mn === 'add' || mn === 'sub') && parts.length >= 3) {
      const rd = parts[0].toLowerCase();
      const rn = parts[1].toLowerCase();
      const imm = parseImmHexOrDec(parts[2]);
      if (imm === null) continue;
      // ADRP+ADD address resolution
      if (mn === 'add' && adrpPages.has(rn) && imm >= 0n && imm <= 0xfffn) {
        const addr = adrpPages.get(rn)! + Number(imm);
        adrpPages.delete(rn);
        push({
          value: String(addr),
          hex: `0x${addr.toString(16)}`,
          pc: insn.address,
          reg: rd,
          kind: 'adrp_add',
          insn: 'adrp+add',
        });
        continue;
      }
      if (imm > 1n && rn !== 'sp' && rd !== 'sp') {
        push({
          value: imm.toString(10),
          hex: `0x${(imm & MASK_64).toString(16)}`,
          pc: insn.address,
          reg: rd,
          kind: 'imm',
          insn: mn,
        });
      }
      continue;
    }

    if ((mn === 'cmp' || mn === 'cmn') && parts.length >= 2) {
      const reg = parts[0].toLowerCase();
      const imm = parseImmHexOrDec(parts[1]);
      if (imm !== null && imm > 1n) {
        push({
          value: imm.toString(10),
          hex: `0x${(imm & MASK_64).toString(16)}`,
          pc: insn.address,
          reg,
          kind: 'cmp_imm',
          insn: mn,
        });
      }
      continue;
    }

    if (mn === 'ldr' && parts.length >= 2 && !parts[1].includes('[')) {
      const reg = parts[0].toLowerCase();
      const target = parseImmHexOrDec(parts[1]);
      if (target !== null && target > 0n) {
        push({
          value: target.toString(10),
          hex: `0x${target.toString(16)}`,
          pc: insn.address,
          reg,
          kind: 'literal_pool',
          insn: 'ldr',
        });
      }
      continue;
    }

    if (mn === 'bl' || mn === 'blr' || mn === 'ret' || mn === 'b' || mn === 'br') {
      movActive.clear();
      adrpPages.clear();
    }
  }

  return results;
}
