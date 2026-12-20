import type { DisasmFunctionResult, DisasmInstruction } from '../../core/types/elf';
import { formatHex } from '../../core/ui/format';
import type { GoFuncSignature, GoStructType } from '../types';

export type LiftConfidence = 'high' | 'medium' | 'low';

export interface LiftedControlStructure {
  kind: 'if' | 'for' | 'switch' | 'return';
  blockIndex: number;
  targetBlockIndex?: number;
  confidence: LiftConfidence;
  reason: string;
}

export interface LiftedBasicBlock {
  index: number;
  startAddr: number;
  endAddr: number;
  insnCount: number;
  branchKind: 'none' | 'uncond' | 'cond' | 'call' | 'ret';
  branchTarget: number | null;
  fallthroughAddr: number | null;
  statements: string[];
}

export interface LiftedFunction {
  symbolName: string;
  pkgName: string;
  addr: number;
  endAddr: number;
  insnCount: number;
  signatureLine: string;
  blocks: LiftedBasicBlock[];
  structures: LiftedControlStructure[];
  calls: string[];
  pseudoCode: string;
}

export interface LiftSummaryStats {
  liftedFunctions: number;
  totalBasicBlocks: number;
  controlFlowByConfidence: Record<LiftConfidence, number>;
}

const BRANCH_COND_RE = /^(b\.(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|cbz|cbnz|tbz|tbnz)$/;

function parseBranchTarget(opStr: string): number | null {
  const m = /0x([0-9a-f]+)/i.exec(opStr);
  if (!m) return null;
  const val = Number.parseInt(m[1], 16);
  return Number.isFinite(val) && val > 0 ? val : null;
}

function formatConstToken(token: string): string {
  const clean = token.trim().replace(/^#/, '');
  if (/^0x[0-9a-f]+$/i.test(clean)) {
    try {
      const bi = BigInt(clean);
      if (bi >= 256n) return `${bi.toString(10)} /* ${clean} */`;
      return bi.toString(10);
    } catch {
      return clean;
    }
  }
  if (/^-?[0-9]+$/.test(clean)) {
    try {
      const bi = BigInt(clean);
      if (bi >= 256n || bi <= -256n) return `${bi.toString(10)} /* 0x${(bi < 0n ? -bi : bi).toString(16)} */`;
    } catch {
      return clean;
    }
  }
  return clean;
}

function formatRegOrArg(reg: string, argNames: Map<string, string>): string {
  const r = reg.trim().toLowerCase();
  if (argNames.has(r)) return argNames.get(r)!;
  return r;
}

function parseMemOperand(
  op: string,
  argNames: Map<string, string>,
  fieldLookup: (offset: number) => string | null,
): string {
  const m = /^\[\s*([a-z0-9]+)(?:\s*,\s*#?(-?(?:0x[0-9a-f]+|\d+)))?\s*\]!?$/i.exec(op.trim());
  if (!m) return op.trim();
  const base = formatRegOrArg(m[1], argNames);
  if (!m[2]) return `*${base}`;
  const offRaw = m[2];
  const off = offRaw.startsWith('0x') || offRaw.startsWith('-0x')
    ? Number.parseInt(offRaw, 16)
    : Number.parseInt(offRaw, 10);
  if (Number.isFinite(off) && off >= 0) {
    const field = fieldLookup(off);
    if (field) return `${base}.${field}`;
    return `${base}[+${formatHex(off)}]`;
  }
  return `${base}[${offRaw}]`;
}

function buildFieldOffsetLookup(structs: GoStructType[], pkgName: string): (off: number) => string | null {
  const counts = new Map<number, Map<string, number>>();
  for (const st of structs) {
    if (pkgName && st.pkgPath && st.pkgPath !== pkgName) continue;
    for (const f of st.fields) {
      if (!f.name || f.offset < 0) continue;
      let m = counts.get(f.offset);
      if (!m) {
        m = new Map();
        counts.set(f.offset, m);
      }
      m.set(f.name, (m.get(f.name) ?? 0) + 1);
    }
  }
  return (offset: number): string | null => {
    const m = counts.get(offset);
    if (!m || m.size !== 1) return null; // Only map when unambiguous within package
    return Array.from(m.keys())[0];
  };
}

function buildSignatureLine(
  symName: string,
  sig: GoFuncSignature | undefined,
): { line: string; argNames: Map<string, string> } {
  const shortFn = symName.replace(/[^a-zA-Z0-9_]/g, '_');
  const argNames = new Map<string, string>();
  if (!sig) {
    return { line: `func ${shortFn}(/* signature unavailable */)`, argNames };
  }

  const paramsList = sig.params ?? [];
  const paramsStr = paramsList
    .map((p, idx) => {
      const name = p.name || `arg${idx}`;
      if (idx < 8) argNames.set(`x${idx}`, name);
      if (idx < 8) argNames.set(`w${idx}`, name);
      return `${name} ${p.typ}`;
    })
    .join(', ');

  let retStr = '';
  if (sig.returns === null) {
    retStr = ' /* returns: unknown */';
  } else if (sig.returns.length === 1) {
    retStr = ` ${sig.returns[0].typ}`;
  } else if (sig.returns.length > 1) {
    retStr = ` (${sig.returns.map((r) => r.typ).join(', ')})`;
  }

  return { line: `func ${shortFn}(${paramsStr})${retStr}`, argNames };
}

function liftInstruction(
  insn: DisasmInstruction,
  argNames: Map<string, string>,
  fieldLookup: (off: number) => string | null,
  callsOut: Set<string>,
): string | null {
  const mn = insn.mnemonic.toLowerCase();
  const parts = insn.opStr.split(',').map((s) => s.trim());
  const note = insn.annotation ? ` // ${insn.annotation}` : '';

  if (mn === 'nop' || mn === 'hint' || mn === 'bti' || mn === 'pacibsp' || mn === 'autibsp') {
    return null;
  }

  if (mn === 'bl' || mn === 'blr') {
    let target = parts[0] || 'fn';
    if (insn.annotation) {
      const symMatch = /->\s*([^\s(]+)/.exec(insn.annotation);
      if (symMatch) target = symMatch[1];
    }
    callsOut.add(target);
    return `call ${target}(x0..x7)${note}`;
  }

  if (mn === 'ret') {
    return `return x0${note}`;
  }

  if (mn === 'mov' || mn === 'movz' || mn === 'movn') {
    if (parts.length >= 2) {
      const dst = formatRegOrArg(parts[0], argNames);
      const src = formatConstToken(formatRegOrArg(parts[1], argNames));
      return `${dst} = ${src}${note}`;
    }
  }

  if (mn === 'movk' && parts.length >= 2) {
    const dst = formatRegOrArg(parts[0], argNames);
    const imm = formatConstToken(parts[1]);
    return `${dst} |= ${imm}${note}`;
  }

  if (mn === 'add' || mn === 'sub' || mn === 'mul' || mn === 'and' || mn === 'orr' || mn === 'eor' || mn === 'lsl' || mn === 'lsr' || mn === 'asr') {
    const ops: Record<string, string> = {
      add: '+',
      sub: '-',
      mul: '*',
      and: '&',
      orr: '|',
      eor: '^',
      lsl: '<<',
      lsr: '>>',
      asr: '>>',
    };
    if (parts.length >= 3) {
      const d = formatRegOrArg(parts[0], argNames);
      const a = formatRegOrArg(parts[1], argNames);
      const b = formatConstToken(formatRegOrArg(parts[2], argNames));
      return `${d} = ${a} ${ops[mn]} ${b}${note}`;
    }
  }

  if (mn === 'cmp' || mn === 'cmn') {
    if (parts.length >= 2) {
      const a = formatRegOrArg(parts[0], argNames);
      const b = formatConstToken(formatRegOrArg(parts[1], argNames));
      return `cond := (${a} ${mn === 'cmp' ? '==' : '!='} ${b})${note}`;
    }
  }

  if (mn === 'cset' && parts.length >= 2) {
    const d = formatRegOrArg(parts[0], argNames);
    return `${d} = bool(cond:${parts[1]})${note}`;
  }

  if (mn === 'ldr' || mn === 'ldrb' || mn === 'ldrh' || mn === 'ldur') {
    if (parts.length >= 2) {
      const d = formatRegOrArg(parts[0], argNames);
      const mem = parseMemOperand(parts.slice(1).join(', '), argNames, fieldLookup);
      return `${d} = ${mem}${note}`;
    }
  }

  if (mn === 'ldp' && parts.length >= 3) {
    const r1 = formatRegOrArg(parts[0], argNames);
    const r2 = formatRegOrArg(parts[1], argNames);
    const mem = parseMemOperand(parts.slice(2).join(', '), argNames, fieldLookup);
    return `${r1}, ${r2} = pair(${mem})${note}`;
  }

  if (mn === 'str' || mn === 'strb' || mn === 'strh' || mn === 'stur') {
    if (parts.length >= 2) {
      const s = formatRegOrArg(parts[0], argNames);
      const mem = parseMemOperand(parts.slice(1).join(', '), argNames, fieldLookup);
      return `${mem} = ${s}${note}`;
    }
  }

  if (mn === 'stp' && parts.length >= 3) {
    const r1 = formatRegOrArg(parts[0], argNames);
    const r2 = formatRegOrArg(parts[1], argNames);
    const mem = parseMemOperand(parts.slice(2).join(', '), argNames, fieldLookup);
    return `pair(${mem}) = ${r1}, ${r2}${note}`;
  }

  if (mn === 'adrp' || mn === 'adr') {
    if (parts.length >= 2) {
      const d = formatRegOrArg(parts[0], argNames);
      return `${d} = addr(${parts[1]})${note}`;
    }
  }

  if (mn === 'b' || BRANCH_COND_RE.test(mn)) {
    return `${mn} ${parts.join(', ')}${note}`;
  }

  return `// ${mn} ${insn.opStr}${note}`;
}

/**
 * Lift a disassembled ARM64 Go function into CFG basic blocks, inferred control
 * structures (with confidence labels), and readable Go-like pseudocode.
 */
export function liftGoFunctionToPseudo(
  fn: DisasmFunctionResult,
  sig: GoFuncSignature | undefined,
  structs: GoStructType[],
): LiftedFunction {
  const insns = fn.instructions;
  const { line: signatureLine, argNames } = buildSignatureLine(fn.symbolName, sig);
  const fieldLookup = buildFieldOffsetLookup(structs, fn.pkgName);
  const callsOut = new Set<string>();

  if (insns.length === 0) {
    return {
      symbolName: fn.symbolName,
      pkgName: fn.pkgName,
      addr: fn.symbolAddress,
      endAddr: fn.endAddress,
      insnCount: 0,
      signatureLine,
      blocks: [],
      structures: [],
      calls: [],
      pseudoCode: `// pseudo-generated: verify\n${signatureLine} {\n\t// (tidak ada instruksi)\n}`,
    };
  }

  // 1. Identify basic block leaders
  const addrToIdx = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    addrToIdx.set(insns[i].address, i);
  }

  const leaders = new Set<number>([0]);
  for (let i = 0; i < insns.length; i++) {
    const mn = insns[i].mnemonic.toLowerCase();
    const isUncond = mn === 'b' || mn === 'br';
    const isCond = BRANCH_COND_RE.test(mn);
    const isRet = mn === 'ret';
    if (isUncond || isCond) {
      const target = parseBranchTarget(insns[i].opStr);
      if (target !== null && addrToIdx.has(target)) {
        leaders.add(addrToIdx.get(target)!);
      }
      if (i + 1 < insns.length) leaders.add(i + 1);
    } else if (isRet && i + 1 < insns.length) {
      leaders.add(i + 1);
    }
  }

  const sortedLeaders = Array.from(leaders).sort((a, b) => a - b);
  const leaderToBlock = new Map<number, number>();
  const blocks: LiftedBasicBlock[] = [];

  for (let b = 0; b < sortedLeaders.length; b++) {
    const startIdx = sortedLeaders[b];
    const endIdx = b + 1 < sortedLeaders.length ? sortedLeaders[b + 1] - 1 : insns.length - 1;
    const slice = insns.slice(startIdx, endIdx + 1);
    const last = slice[slice.length - 1];
    const lastMn = last.mnemonic.toLowerCase();

    let branchKind: LiftedBasicBlock['branchKind'] = 'none';
    let branchTarget: number | null = null;
    if (lastMn === 'ret') {
      branchKind = 'ret';
    } else if (lastMn === 'b' || lastMn === 'br') {
      branchKind = 'uncond';
      branchTarget = parseBranchTarget(last.opStr);
    } else if (BRANCH_COND_RE.test(lastMn)) {
      branchKind = 'cond';
      branchTarget = parseBranchTarget(last.opStr);
    } else if (lastMn === 'bl' || lastMn === 'blr') {
      branchKind = 'call';
    }

    const fallthroughAddr =
      branchKind === 'uncond' || branchKind === 'ret' || endIdx + 1 >= insns.length
        ? null
        : insns[endIdx + 1].address;

    const statements: string[] = [];
    for (const ins of slice) {
      const lifted = liftInstruction(ins, argNames, fieldLookup, callsOut);
      if (lifted) statements.push(lifted);
    }

    leaderToBlock.set(startIdx, b);
    blocks.push({
      index: b,
      startAddr: slice[0].address,
      endAddr: last.address,
      insnCount: slice.length,
      branchKind,
      branchTarget,
      fallthroughAddr,
      statements,
    });
  }

  // 2. Infer control flow structures with confidence labels
  const structures: LiftedControlStructure[] = [];
  let chainedCmpEq = 0;
  for (const blk of blocks) {
    const targetIdx =
      blk.branchTarget !== null && addrToIdx.has(blk.branchTarget)
        ? leaderToBlock.get(addrToIdx.get(blk.branchTarget)!)
        : undefined;

    if (blk.branchKind === 'ret') {
      structures.push({
        kind: 'return',
        blockIndex: blk.index,
        confidence: 'high',
        reason: 'RET langsung pada akhir blok',
      });
    } else if (blk.branchTarget !== null && blk.branchTarget <= blk.startAddr) {
      structures.push({
        kind: 'for',
        blockIndex: blk.index,
        targetBlockIndex: targetIdx,
        confidence: blk.branchKind === 'cond' ? 'high' : 'medium',
        reason: 'backward branch menuju alamat lebih awal (pola loop)',
      });
    } else if (blk.branchKind === 'cond') {
      const lastStmt = blk.statements[blk.statements.length - 1] ?? '';
      if (/^b\.eq\b/i.test(lastStmt)) {
        chainedCmpEq++;
      } else {
        chainedCmpEq = 0;
      }
      if (chainedCmpEq >= 2) {
        structures.push({
          kind: 'switch',
          blockIndex: blk.index,
          targetBlockIndex: targetIdx,
          confidence: 'medium',
          reason: 'rangkaian CMP + b.eq berurutan (kandidat switch)',
        });
      } else {
        structures.push({
          kind: 'if',
          blockIndex: blk.index,
          targetBlockIndex: targetIdx,
          confidence: targetIdx !== undefined ? 'medium' : 'low',
          reason: 'cabang kondisional (cbz/cbnz/tbz/tbnz/b.cond)',
        });
      }
    }
  }

  // 3. Format Go-like pseudocode output
  const lines: string[] = [
    '// pseudo-generated: verify',
    `// ${fn.symbolName} @ ${formatHex(fn.symbolAddress)}-${formatHex(fn.endAddress)} (${fn.insnCount} insn, ${blocks.length} basic blocks)`,
    `${signatureLine} {`,
  ];

  for (const blk of blocks) {
    const structsHere = structures.filter((s) => s.blockIndex === blk.index);
    const structLabel =
      structsHere.length > 0
        ? ` | ${structsHere.map((s) => `${s.kind} [${s.confidence}: ${s.reason}]`).join('; ')}`
        : '';
    lines.push(
      `\t// BB${blk.index} ${formatHex(blk.startAddr)}-${formatHex(blk.endAddr)} (${blk.insnCount} insn)${structLabel}`,
    );
    const maxStmts = 32;
    for (const stmt of blk.statements.slice(0, maxStmts)) {
      lines.push(`\t${stmt}`);
    }
    if (blk.statements.length > maxStmts) {
      lines.push(`\t// ... (${blk.statements.length - maxStmts} pernyataan lainnya di disasm_resolved.txt)`);
    }
    if (structsHere.some((s) => s.confidence === 'low')) {
      lines.push('\t// TODO verify control flow target');
    }
  }
  lines.push('}');

  return {
    symbolName: fn.symbolName,
    pkgName: fn.pkgName,
    addr: fn.symbolAddress,
    endAddr: fn.endAddress,
    insnCount: fn.insnCount,
    signatureLine,
    blocks,
    structures,
    calls: Array.from(callsOut),
    pseudoCode: lines.join('\n'),
  };
}

export function liftGoFunctionsBatch(
  disasms: DisasmFunctionResult[],
  signatures: GoFuncSignature[],
  structs: GoStructType[],
): { lifted: LiftedFunction[]; stats: LiftSummaryStats } {
  const sigByAddr = new Map<number, GoFuncSignature>();
  for (const s of signatures) sigByAddr.set(s.addr, s);

  const lifted: LiftedFunction[] = [];
  let totalBasicBlocks = 0;
  const controlFlowByConfidence: Record<LiftConfidence, number> = {
    high: 0,
    medium: 0,
    low: 0,
  };

  for (const fn of disasms) {
    const lf = liftGoFunctionToPseudo(fn, sigByAddr.get(fn.symbolAddress), structs);
    lifted.push(lf);
    totalBasicBlocks += lf.blocks.length;
    for (const st of lf.structures) {
      controlFlowByConfidence[st.confidence]++;
    }
  }

  return {
    lifted,
    stats: {
      liftedFunctions: lifted.length,
      totalBasicBlocks,
      controlFlowByConfidence,
    },
  };
}
