export interface RawInstruction {
  address: number;
  bytesHex: string;
  mnemonic: string;
  opStr: string;
  engine: 'capstone' | 'fallback';
}

const COND_NAMES = [
  'eq', 'ne', 'cs', 'cc', 'mi', 'pl', 'vs', 'vc',
  'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al', 'nv',
];

function regName64(r: number): string {
  if (r === 31) return 'sp';
  return `x${r}`;
}

function regName64Zr(r: number): string {
  if (r === 31) return 'xzr';
  return `x${r}`;
}

function regName32Zr(r: number): string {
  if (r === 31) return 'wzr';
  return `w${r}`;
}

function signExtend(val: number, bits: number): number {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function hexBytesLE(val: number): string {
  const b0 = (val & 0xff).toString(16).padStart(2, '0');
  const b1 = ((val >>> 8) & 0xff).toString(16).padStart(2, '0');
  const b2 = ((val >>> 16) & 0xff).toString(16).padStart(2, '0');
  const b3 = ((val >>> 24) & 0xff).toString(16).padStart(2, '0');
  return `${b0} ${b1} ${b2} ${b3}`;
}

function decodeOneArm64(insn: number, pc: number): { mnemonic: string; opStr: string } {
  const u = insn >>> 0;

  // Common exact encodings
  if (u === 0xd503201f) return { mnemonic: 'nop', opStr: '' };
  if (u === 0xd65f03c0) return { mnemonic: 'ret', opStr: '' };
  if (u === 0xd503233f) return { mnemonic: 'paciasp', opStr: '' };
  if (u === 0xd50323bf) return { mnemonic: 'autiasp', opStr: '' };
  if (u === 0xd503245f) return { mnemonic: 'bti', opStr: 'c' };
  if (u === 0xd503205f) return { mnemonic: 'wfe', opStr: '' };
  if (u === 0xd503203f) return { mnemonic: 'yield', opStr: '' };

  // ADRP: 1 immlo[30:29] 10000 immhi[23:5] Rd[4:0]
  if ((u & 0x9f000000) === 0x90000000) {
    const immlo = (u >>> 29) & 0x3;
    const immhi = (u >>> 5) & 0x7ffff;
    const imm = signExtend((immhi << 2) | immlo, 21);
    const rd = u & 0x1f;
    const pageBase = Math.floor(pc / 4096) * 4096 + imm * 4096;
    return {
      mnemonic: 'adrp',
      opStr: `${regName64Zr(rd)}, #0x${pageBase.toString(16)}`,
    };
  }

  // ADR: 0 immlo[30:29] 10000 immhi[23:5] Rd[4:0]
  if ((u & 0x9f000000) === 0x10000000) {
    const immlo = (u >>> 29) & 0x3;
    const immhi = (u >>> 5) & 0x7ffff;
    const imm = signExtend((immhi << 2) | immlo, 21);
    const rd = u & 0x1f;
    const target = pc + imm;
    return {
      mnemonic: 'adr',
      opStr: `${regName64Zr(rd)}, #0x${target.toString(16)}`,
    };
  }

  // BL imm26
  if ((u & 0xfc000000) === 0x94000000) {
    const imm26 = signExtend(u & 0x03ffffff, 26);
    const target = pc + imm26 * 4;
    return { mnemonic: 'bl', opStr: `#0x${target.toString(16)}` };
  }

  // B imm26
  if ((u & 0xfc000000) === 0x14000000) {
    const imm26 = signExtend(u & 0x03ffffff, 26);
    const target = pc + imm26 * 4;
    return { mnemonic: 'b', opStr: `#0x${target.toString(16)}` };
  }

  // B.cond imm19
  if ((u & 0xff000010) === 0x54000000) {
    const imm19 = signExtend((u >>> 5) & 0x7ffff, 19);
    const cond = COND_NAMES[u & 0xf] ?? 'al';
    const target = pc + imm19 * 4;
    return { mnemonic: `b.${cond}`, opStr: `#0x${target.toString(16)}` };
  }

  // CBZ / CBNZ
  if ((u & 0x7e000000) === 0x34000000) {
    const sf = (u >>> 31) & 1;
    const op = (u >>> 24) & 1;
    const imm19 = signExtend((u >>> 5) & 0x7ffff, 19);
    const rt = u & 0x1f;
    const target = pc + imm19 * 4;
    return {
      mnemonic: op ? 'cbnz' : 'cbz',
      opStr: `${sf ? regName64Zr(rt) : regName32Zr(rt)}, #0x${target.toString(16)}`,
    };
  }

  // TBZ / TBNZ
  if ((u & 0x7e000000) === 0x36000000) {
    const op = (u >>> 24) & 1;
    const b5 = (u >>> 31) & 1;
    const b40 = (u >>> 19) & 0x1f;
    const bit = (b5 << 5) | b40;
    const imm14 = signExtend((u >>> 5) & 0x3fff, 14);
    const rt = u & 0x1f;
    const target = pc + imm14 * 4;
    return {
      mnemonic: op ? 'tbnz' : 'tbz',
      opStr: `${regName64Zr(rt)}, #${bit}, #0x${target.toString(16)}`,
    };
  }

  // BLR / BR / RET
  if ((u & 0xfffffc1f) === 0xd63f0000) {
    const rn = (u >>> 5) & 0x1f;
    return { mnemonic: 'blr', opStr: regName64Zr(rn) };
  }
  if ((u & 0xfffffc1f) === 0xd61f0000) {
    const rn = (u >>> 5) & 0x1f;
    return { mnemonic: 'br', opStr: regName64Zr(rn) };
  }
  if ((u & 0xfffffc1f) === 0xd65f0000) {
    const rn = (u >>> 5) & 0x1f;
    return { mnemonic: 'ret', opStr: rn === 30 ? '' : regName64Zr(rn) };
  }

  // LDR literal (32-bit or 64-bit)
  if ((u & 0xbf000000) === 0x18000000) {
    const opc = (u >>> 30) & 3;
    const imm19 = signExtend((u >>> 5) & 0x7ffff, 19);
    const rt = u & 0x1f;
    const target = pc + imm19 * 4;
    const reg = opc === 1 ? regName64Zr(rt) : regName32Zr(rt);
    return {
      mnemonic: 'ldr',
      opStr: `${reg}, #0x${target.toString(16)}`,
    };
  }

  // ADD / SUB immediate
  if ((u & 0x1f800000) === 0x11000000) {
    const sf = (u >>> 31) & 1;
    const op = (u >>> 30) & 1;
    const S = (u >>> 29) & 1;
    const sh = (u >>> 22) & 1;
    const imm12 = (u >>> 10) & 0xfff;
    const rn = (u >>> 5) & 0x1f;
    const rd = u & 0x1f;
    const val = sh ? imm12 << 12 : imm12;
    const rdStr = sf ? regName64(rd) : rd === 31 ? 'wsp' : `w${rd}`;
    const rnStr = sf ? regName64(rn) : rn === 31 ? 'wsp' : `w${rn}`;
    if (op === 1 && S === 1 && rd === 31) {
      return { mnemonic: 'cmp', opStr: `${rnStr}, #0x${val.toString(16)}` };
    }
    if (op === 0 && S === 0 && imm12 === 0 && sh === 0 && (rd === 31 || rn === 31)) {
      return { mnemonic: 'mov', opStr: `${rdStr}, ${rnStr}` };
    }
    const mn = op ? (S ? 'subs' : 'sub') : S ? 'adds' : 'add';
    return {
      mnemonic: mn,
      opStr: `${rdStr}, ${rnStr}, #0x${val.toString(16)}`,
    };
  }

  // MOVZ / MOVN / MOVK
  if ((u & 0x1f800000) === 0x12800000) {
    const sf = (u >>> 31) & 1;
    const opc = (u >>> 29) & 3;
    const hw = (u >>> 21) & 3;
    const imm16 = (u >>> 5) & 0xffff;
    const rd = u & 0x1f;
    const reg = sf ? regName64Zr(rd) : regName32Zr(rd);
    const mn = opc === 0 ? 'movn' : opc === 2 ? 'movz' : opc === 3 ? 'movk' : 'mov';
    const shift = hw > 0 ? `, lsl #${hw * 16}` : '';
    return {
      mnemonic: mn,
      opStr: `${reg}, #0x${imm16.toString(16)}${shift}`,
    };
  }

  // ORR shifted register (covers MOV reg, reg)
  if ((u & 0x7f200000) === 0x2a000000) {
    const sf = (u >>> 31) & 1;
    const rm = (u >>> 16) & 0x1f;
    const rn = (u >>> 5) & 0x1f;
    const rd = u & 0x1f;
    const r = sf ? regName64Zr : regName32Zr;
    if (rn === 31) {
      return { mnemonic: 'mov', opStr: `${r(rd)}, ${r(rm)}` };
    }
    return { mnemonic: 'orr', opStr: `${r(rd)}, ${r(rn)}, ${r(rm)}` };
  }

  // LDR / STR unsigned offset (64-bit & 32-bit)
  if ((u & 0x3b000000) === 0x39000000) {
    const size = (u >>> 30) & 3;
    const opc = (u >>> 22) & 3;
    const imm12 = (u >>> 10) & 0xfff;
    const rn = (u >>> 5) & 0x1f;
    const rt = u & 0x1f;
    const scale = 1 << size;
    const offset = imm12 * scale;
    const isLoad = opc === 1 || opc === 2 || opc === 3;
    const mn =
      size === 0
        ? isLoad ? 'ldrb' : 'strb'
        : size === 1
          ? isLoad ? 'ldrh' : 'strh'
          : isLoad ? 'ldr' : 'str';
    const rtStr = size === 3 ? regName64Zr(rt) : regName32Zr(rt);
    const base = regName64(rn);
    const addr = offset > 0 ? `[${base}, #0x${offset.toString(16)}]` : `[${base}]`;
    return { mnemonic: mn, opStr: `${rtStr}, ${addr}` };
  }

  // LDP / STP (64-bit)
  if ((u & 0x3a000000) === 0x28000000) {
    const opc = (u >>> 30) & 3;
    const isLoad = (u >>> 22) & 1;
    const mode = (u >>> 23) & 3;
    const imm7 = signExtend((u >>> 15) & 0x7f, 7);
    const rt2 = (u >>> 10) & 0x1f;
    const rn = (u >>> 5) & 0x1f;
    const rt = u & 0x1f;
    const is64 = opc === 2;
    const scale = is64 ? 8 : 4;
    const off = imm7 * scale;
    const r = is64 ? regName64Zr : regName32Zr;
    const mn = isLoad ? 'ldp' : 'stp';
    const offStr = off === 0 ? '' : off < 0 ? `, #-0x${(-off).toString(16)}` : `, #0x${off.toString(16)}`;
    let mem = `[${regName64(rn)}${offStr}]`;
    if (mode === 3) mem = `[${regName64(rn)}${offStr}]!`;
    else if (mode === 1) mem = `[${regName64(rn)}]${offStr}`;
    return { mnemonic: mn, opStr: `${r(rt)}, ${r(rt2)}, ${mem}` };
  }

  // SVC / BRK
  if ((u & 0xffe0001f) === 0xd4000001) {
    return { mnemonic: 'svc', opStr: `#0x${((u >>> 5) & 0xffff).toString(16)}` };
  }
  if ((u & 0xffe0001f) === 0xd4200000) {
    return { mnemonic: 'brk', opStr: `#0x${((u >>> 5) & 0xffff).toString(16)}` };
  }

  return { mnemonic: '.word', opStr: `0x${u.toString(16).padStart(8, '0')}` };
}

export function disassembleFallbackArm64(
  code: Uint8Array,
  baseAddress: number,
  maxInstructions = 2000,
): RawInstruction[] {
  const view = new DataView(code.buffer, code.byteOffset, code.byteLength);
  const count = Math.min(Math.floor(code.byteLength / 4), maxInstructions);
  const out: RawInstruction[] = [];

  for (let i = 0; i < count; i++) {
    const off = i * 4;
    const word = view.getUint32(off, true);
    const pc = baseAddress + off;
    const decoded = decodeOneArm64(word, pc);
    out.push({
      address: pc,
      bytesHex: hexBytesLE(word),
      mnemonic: decoded.mnemonic,
      opStr: decoded.opStr,
      engine: 'fallback',
    });
  }

  return out;
}
