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
      if (mn === 'movz' && shift >= 16) {
        // Defer emitting until MOVK sequence finishes or emits on each MOVK
      }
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
      });
      continue;
    }

    // Clear tracking on branch or call boundaries
    if (mn === 'bl' || mn === 'blr' || mn === 'ret' || mn === 'b' || mn === 'br') {
      active.clear();
    }
  }

  return results;
}
