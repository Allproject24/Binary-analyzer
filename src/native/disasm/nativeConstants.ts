import type { DisasmInstruction } from '../../core/types/elf';

export interface NativeConstantEntry {
  value: string;
  hex: string;
  pc: number;
  reg: string;
}

export interface OffsetAccessEntry {
  func: string;
  funcAddr: number;
  pc: number;
  mnemonic: string;
  opStr: string;
  offsetHex: string;
  offsetDec: number;
  baseAddr: number | null;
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

/**
 * Ekstrak pola akses offset immediate (mis. add ..., #0x10 / ldr ..., [xN, #0x18])
 * pada rentang offset field header/protokol yang umum (0x04..0x200).
 */
export function extractOffsetAccesses(
  instructions: DisasmInstruction[],
  funcName: string,
  funcAddr: number,
  maxItems = 80,
): OffsetAccessEntry[] {
  const out: OffsetAccessEntry[] = [];
  const seen = new Set<string>();

  for (const insn of instructions) {
    if (out.length >= maxItems) break;
    const mn = insn.mnemonic.toLowerCase();
    if (mn !== 'add' && mn !== 'ldr' && mn !== 'ldrb' && mn !== 'ldrh' && mn !== 'str') continue;
    if (/lsl\s+#?12/i.test(insn.opStr)) continue;

    let offsetDec: number | null = null;
    const m = /#?(0x[0-9a-f]+|\d+)\s*\]?$/i.exec(insn.opStr.trim());
    if (m) {
      const raw = m[1];
      offsetDec = raw.toLowerCase().startsWith('0x')
        ? Number.parseInt(raw, 16)
        : Number.parseInt(raw, 10);
    }
    if (offsetDec === null || !Number.isFinite(offsetDec)) continue;
    if (offsetDec < 4 || offsetDec > 0x200) continue;

    const offsetHex = `0x${offsetDec.toString(16)}`;
    const key = `${insn.address}:${offsetHex}`;
    if (seen.has(key)) continue;
    seen.add(key);

    out.push({
      func: funcName,
      funcAddr,
      pc: insn.address,
      mnemonic: mn,
      opStr: insn.opStr,
      offsetHex,
      offsetDec,
      baseAddr: insn.refStringAddr ?? null,
    });
  }

  return out;
}
