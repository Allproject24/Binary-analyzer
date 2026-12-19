import type {
  CallGraphRef,
  DisasmFunctionResult,
  DisasmInstruction,
  StringXref,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from '../elf';
import { PT_LOAD, ptLoadOffset } from '../elf';
import { disassembleArm64 } from './capstoneBridge';
import type { ResolvedDataValue } from '../strings/rodata';
import {
  ALL_GPR_MASK,
  findExplicitLen,
  isTerminator,
  semFromDetail,
  viewFromDetail,
  viewFromWord,
  wordFromBytesHex,
  type InsnView,
  type Sem,
} from './regtrack';
import { SymbolResolver } from './symbolResolver';

export interface BranchAnnotation {
  label: string;
  tag?: string;
}

export interface AnnotatorHooks {
  resolveData: (
    elf: ParsedElfFile,
    vaddr: number,
    maxLen: number,
    explicitLen?: number,
  ) => ResolvedDataValue | null;
  resolveBranch?: (target: number) => BranchAnnotation | null;
  resolveAddAddress?: (fullAddr: number) => string | null;
  resolveLdrAddress?: (fullAddr: number) => string | null;
  useExplicitLen?: boolean;
}

function parseHexImmediate(token: string): number | null {
  const cleaned = token.trim().replace(/^#/, '');
  if (/^0x[0-9a-f]+$/i.test(cleaned)) {
    const val = Number.parseInt(cleaned, 16);
    return Number.isFinite(val) ? val : null;
  }
  if (/^-?[0-9]+$/.test(cleaned)) {
    const val = Number.parseInt(cleaned, 10);
    return Number.isFinite(val) ? val : null;
  }
  return null;
}

function regNumber(token: string | undefined): number | null {
  const m = /^[xw](\d+)$/i.exec((token ?? '').trim());
  if (!m) return null;
  const n = Number.parseInt(m[1], 10);
  return n >= 0 && n < 31 ? n : null;
}

function semFromText(mn: string, ops: string): Sem {
  if (mn === 'bl' || mn === 'b' || mn.startsWith('b.')) {
    return { k: 'branch', mn, target: parseHexImmediate(ops) };
  }
  if (mn === 'cbz' || mn === 'cbnz' || mn === 'tbz' || mn === 'tbnz') {
    const parts = ops.split(',');
    const last = parts[parts.length - 1];
    return { k: 'cbranch', target: last ? parseHexImmediate(last) : null };
  }
  if (mn === 'adr') {
    const parts = ops.split(',');
    if (parts.length < 2) return { k: 'none' };
    return { k: 'adr', rd: regNumber(parts[0]), target: parseHexImmediate(parts[1]) };
  }
  if (mn === 'adrp') {
    const parts = ops.split(',');
    if (parts.length < 2) return { k: 'none' };
    const rd = parts[0].trim().toLowerCase().startsWith('w') ? null : regNumber(parts[0]);
    return { k: 'adrp', rd, page: parseHexImmediate(parts[1]) };
  }
  if (mn === 'add') {
    const parts = ops.split(',');
    if (parts.length < 3) return { k: 'none' };
    let imm = parseHexImmediate(parts[2]);
    if (parts.length >= 4) {
      const sh = /^\s*lsl\s+#?(\S+)\s*$/i.exec(parts[3]);
      const shAmt = sh ? parseHexImmediate(sh[1]) : null;
      imm = imm !== null && shAmt === 12 ? imm * 4096 : null;
    }
    const isW = (t: string): boolean => t.trim().toLowerCase().startsWith('w');
    return {
      k: 'add',
      rd: isW(parts[0]) ? null : regNumber(parts[0]),
      rn: isW(parts[1]) ? null : regNumber(parts[1]),
      imm,
    };
  }
  if (mn === 'ldr' || mn === 'ldrb' || mn === 'ldrh') {
    const bracketIdx = ops.indexOf('[');
    if (bracketIdx >= 0) {
      const inside = ops.slice(bracketIdx + 1).replace(/\]!?.*$/, '');
      const innerParts = inside.split(',');
      const baseTok = innerParts[0] ?? '';
      const offToken = innerParts[1];
      return {
        k: 'ldr',
        base: baseTok.trim().toLowerCase().startsWith('w') ? null : regNumber(baseTok),
        off: offToken === undefined ? 0 : parseHexImmediate(offToken),
      };
    }
    const parts = ops.split(',');
    if (parts.length >= 2) return { k: 'ldrlit', target: parseHexImmediate(parts[1]) };
  }
  return { k: 'none' };
}

interface TrackedReg {
  value: number;
  originPc: number;
}

export async function disassembleAndAnnotateBase(
  fileId: string,
  elf: ParsedElfFile,
  symbol: UnifiedSymbol,
  symbolByAddr: Map<number, UnifiedSymbol>,
  hooks: AnnotatorHooks,
  maxInstructions = 2000,
  knownCallers: CallGraphRef[] = [],
  knownCallees: CallGraphRef[] = [],
  resolverIn?: SymbolResolver,
): Promise<DisasmFunctionResult> {
  const resolver =
    resolverIn ?? new SymbolResolver(Array.from(symbolByAddr.values()), symbolByAddr);
  const warnings: string[] = [];
  const startAddr = symbol.address;
  const rangeSize = symbol.endAddress > symbol.address ? symbol.endAddress - symbol.address : 0;
  const declaredSize = Math.max(symbol.size > 0 ? symbol.size : 0, rangeSize) || 64;
  const endAddr = startAddr + declaredSize;
  const rawSize = Math.max(4, Math.min(declaredSize, maxInstructions * 4));

  const makeRejected = (reason: string): DisasmFunctionResult => ({
    fileId,
    symbolAddress: startAddr,
    symbolName: symbol.fullName,
    pkgName: symbol.pkgName,
    sourceFile: symbol.sourceFile,
    lineStart: symbol.lineStart,
    lineEnd: symbol.lineEnd,
    endAddress: endAddr,
    size: symbol.size,
    insnCount: 0,
    engine: 'fallback',
    instructions: [],
    stringsXref: [],
    callers: knownCallers,
    callees: knownCallees,
    warnings: [reason],
  });

  if (symbol.kind && symbol.kind !== 'FUNC') {
    return makeRejected(
      `Simbol ${symbol.fullName} berklasifikasi ${symbol.kind} (${symbol.kindReason || 'bukan fungsi valid'}); disassembly ditolak (tanpa fallback).`,
    );
  }

  const inExecSegment = elf.programHeaders.some(
    (ph) => ph.type === PT_LOAD && (ph.flags & 0x1) !== 0 && startAddr >= ph.vaddr && startAddr < ph.vaddr + ph.memsz,
  );
  if (!inExecSegment) {
    return makeRejected(
      `Alamat 0x${startAddr.toString(16)} berada di luar segmen executable (PT_LOAD PF_X); disassembly ditolak (tanpa fallback).`,
    );
  }

  if (startAddr % 4 !== 0) {
    return makeRejected(
      `Alamat 0x${startAddr.toString(16)} tidak 4-byte aligned untuk ${elf.header.eMachineName}; disassembly ditolak (tanpa fallback).`,
    );
  }

  const loc = ptLoadOffset(startAddr, elf.programHeaders);
  if (loc === null || loc.offset >= elf.bytes.length) {
    return makeRejected(
      `Alamat 0x${startAddr.toString(16)} tidak berada di segmen PT_LOAD mana pun (p_filesz).`,
    );
  }

  const fileOffset = loc.offset;
  const available = Math.min(rawSize, loc.remaining, elf.bytes.length - fileOffset);
  const codeSlice = elf.bytes.subarray(fileOffset, fileOffset + available);
  const { engine, instructions: rawInsns, warning } = await disassembleArm64(
    codeSlice,
    startAddr,
    maxInstructions,
  );

  if (warning) warnings.push(warning);

  const annotated: DisasmInstruction[] = [];
  const stringsXref: StringXref[] = [];
  const xrefIndexByAddr = new Map<number, number>();

  const insnCount = rawInsns.length;
  const views: Array<InsnView | null> = rawInsns.map((r) => {
    if (r.detail) return viewFromDetail(r.detail);
    const w = wordFromBytesHex(r.bytesHex);
    return w === null ? null : viewFromWord(w, r.address);
  });
  const baseAddr = insnCount > 0 ? rawInsns[0].address : startAddr;

  const targetFlags = new Uint8Array(insnCount + 1);
  for (let i = 0; i < insnCount; i++) {
    const br = views[i]?.branch;
    if (br && br.target !== undefined && br.kind !== 'call') {
      const rel = br.target - baseAddr;
      if (rel >= 0 && rel % 4 === 0 && rel / 4 < insnCount) targetFlags[rel / 4] = 1;
    }
  }
  const isTargetIdx = (k: number): boolean => k >= 0 && k < insnCount && targetFlags[k] === 1;
  const viewAt = (k: number): InsnView | null => (k >= 0 && k < insnCount ? views[k] : null);

  const regs: Array<TrackedReg | null> = new Array<TrackedReg | null>(31).fill(null);
  const clearAll = (): void => {
    for (let r = 0; r < 31; r++) regs[r] = null;
  };
  const clearMask = (mask: number): void => {
    if (mask === ALL_GPR_MASK) {
      clearAll();
      return;
    }
    let m = mask;
    while (m !== 0) {
      const bit = m & -m;
      regs[31 - Math.clz32(bit)] = null;
      m &= m - 1;
    }
  };
  const live = (n: number | null, pc: number): TrackedReg | null => {
    if (n === null || n < 0 || n > 30) return null;
    const t = regs[n];
    return t && pc - t.originPc <= 64 ? t : null;
  };

  const calleeMap = new Map<number, CallGraphRef>();
  for (const c of knownCallees) calleeMap.set(c.addr, c);

  const recordString = (
    targetAddr: number,
    fromAddr: number,
    explicitLen?: number,
  ): ResolvedDataValue | null => {
    const resolved = hooks.resolveData(elf, targetAddr, 120, explicitLen);
    if (!resolved) return null;
    if (resolved.nonString) return resolved;
    const entry: StringXref = {
      address: targetAddr,
      value: resolved.value,
      encoding: resolved.encoding,
      section: resolved.section,
      fromFunc: symbol.fullName,
      fromAddr,
      fromFile: symbol.sourceFile,
      truncated: resolved.truncated,
      raw: resolved.raw ? true : undefined,
    };
    const existing = xrefIndexByAddr.get(targetAddr);
    if (existing === undefined) {
      xrefIndexByAddr.set(targetAddr, stringsXref.length);
      stringsXref.push(entry);
    } else if (stringsXref[existing].raw && !resolved.raw) {
      stringsXref[existing] = entry;
    }
    return resolved;
  };

  const useExplicitLen = hooks.useExplicitLen !== false;

  for (let insnIdx = 0; insnIdx < insnCount; insnIdx++) {
    const insn = rawInsns[insnIdx];
    const mn = insn.mnemonic.toLowerCase();
    const view = views[insnIdx];
    const sem: Sem = insn.detail ? semFromDetail(insn.detail) : semFromText(mn, insn.opStr);
    let annotation = '';
    let targetAddr: number | undefined;
    let targetSymbol: string | undefined;
    let targetTag: string | undefined;
    let refStringAddr: number | undefined;
    let refString: string | undefined;
    let refEncoding: 'ascii' | 'utf8' | 'hex' | undefined;
    let newTracked: { reg: number; value: number; originPc: number } | null = null;

    if (view === null || isTargetIdx(insnIdx)) clearAll();

    const lenFor = (dest: number | null): number | undefined => {
      if (!useExplicitLen || dest === null) return undefined;
      return findExplicitLen(viewAt, isTargetIdx, insnCount, insnIdx, dest);
    };

    const applyString = (
      addr: number,
      res: ResolvedDataValue | null,
      kind: 'adr' | 'add' | 'ldr' | 'lit',
    ): void => {
      refStringAddr = addr;
      const hexAddr = `0x${addr.toString(16)}`;
      if (!res) {
        if (kind === 'add') annotation = hexAddr;
        return;
      }
      if (res.nonString) {
        if (kind === 'add') annotation = `${hexAddr} ${res.value}`;
        else if (kind === 'adr') annotation = `data @${hexAddr}: ${res.value}`;
        else if (kind === 'ldr') annotation = `mem @${hexAddr}: ${res.value}`;
        else annotation = `lit @${hexAddr}: ${res.value}`;
        return;
      }
      refString = res.value;
      refEncoding = res.encoding;
      annotation = kind === 'add' ? `${hexAddr} "${res.value}"` : `"${res.value}"`;
    };

    if (sem.k === 'branch') {
      const target = sem.target;
      const hooked = target !== null ? hooks.resolveBranch?.(target) ?? null : null;
      if (hooked && target !== null) {
        targetAddr = target;
        annotation = `→ ${hooked.label}`;
        targetSymbol = hooked.label;
        targetTag = hooked.tag;
      } else if (target !== null) {
        targetAddr = target;
        const internal = sem.mn !== 'bl' && target >= startAddr && target < endAddr;
        if (internal) {
          annotation = `→ 0x${target.toString(16)}`;
        } else {
          const hit = resolver.resolve(target);
          annotation = `→ ${resolver.nameFor(target)}`;
          if (hit) {
            targetSymbol = annotation.slice(2);
            if (
              (sem.mn === 'bl' || sem.mn === 'b') &&
              hit.symbol.address !== startAddr &&
              !calleeMap.has(hit.symbol.address)
            ) {
              calleeMap.set(hit.symbol.address, {
                addr: hit.symbol.address,
                name: hit.symbol.fullName,
                pkg: hit.symbol.pkgName,
                file: hit.symbol.sourceFile,
              });
            }
          }
        }
      }
    } else if (sem.k === 'cbranch') {
      const target = sem.target;
      if (target !== null) {
        targetAddr = target;
        if (target < startAddr || target >= endAddr) {
          const hit = resolver.resolve(target);
          annotation = `→ ${resolver.nameFor(target)}`;
          if (hit) targetSymbol = annotation.slice(2);
        }
      }
    } else if (sem.k === 'adr') {
      if (sem.target !== null) {
        applyString(sem.target, recordString(sem.target, insn.address, lenFor(sem.rd)), 'adr');
      }
    } else if (sem.k === 'add') {
      const prev = live(sem.rn, insn.address);
      if (prev && sem.imm !== null && sem.rd !== null) {
        const fullAddr = prev.value + sem.imm;
        const custom = hooks.resolveAddAddress?.(fullAddr) ?? null;
        if (custom) {
          annotation = custom;
        } else {
          applyString(fullAddr, recordString(fullAddr, insn.address, lenFor(sem.rd)), 'add');
        }
        newTracked = { reg: sem.rd, value: fullAddr, originPc: prev.originPc };
      }
    } else if (sem.k === 'ldr') {
      const prev = live(sem.base, insn.address);
      if (prev && sem.off !== null) {
        const fullAddr = prev.value + sem.off;
        const custom = hooks.resolveLdrAddress?.(fullAddr) ?? null;
        if (custom) {
          annotation = custom;
        } else {
          applyString(fullAddr, recordString(fullAddr, insn.address), 'ldr');
        }
      }
    } else if (sem.k === 'ldrlit') {
      if (sem.target !== null) {
        applyString(sem.target, recordString(sem.target, insn.address), 'lit');
      }
    }

    let adrpSet: { reg: number; page: number } | null = null;
    if (sem.k === 'adrp' && sem.rd !== null && sem.page !== null) {
      adrpSet = { reg: sem.rd, page: sem.page };
    }

    if (view === null) {
      clearAll();
    } else {
      clearMask(view.writeMask);
    }
    if (adrpSet) regs[adrpSet.reg] = { value: adrpSet.page, originPc: insn.address };
    if (newTracked) {
      regs[newTracked.reg] = { value: newTracked.value, originPc: newTracked.originPc };
    }

    if (view !== null && isTerminator(view.branch)) clearAll();

    annotated.push({
      address: insn.address,
      bytesHex: insn.bytesHex,
      mnemonic: insn.mnemonic,
      opStr: insn.opStr,
      annotation,
      targetAddr,
      targetSymbol,
      targetTag,
      refStringAddr,
      refString,
      refEncoding,
      engine: insn.engine,
    });
  }

  return {
    fileId,
    symbolAddress: startAddr,
    symbolName: symbol.fullName,
    pkgName: symbol.pkgName,
    sourceFile: symbol.sourceFile,
    lineStart: symbol.lineStart,
    lineEnd: symbol.lineEnd,
    endAddress: endAddr,
    size: available,
    insnCount: annotated.length,
    engine,
    instructions: annotated,
    stringsXref,
    callers: knownCallers,
    callees: Array.from(calleeMap.values()),
    warnings,
  };
}
