import type {
  CallGraphSummary,
  StringXrefGroupEntry,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from '../elf';
import { vaddrToOffset } from '../elf';
import type { ResolvedDataValue } from '../strings/rodata';
import { decodeDetailRange } from '../disasm/capstoneBridge';
import {
  ALL_GPR_MASK,
  findExplicitLen,
  isTerminator,
  semFromDetail,
  semFromWord,
  viewFromDetail,
  viewFromWord,
  type InsnView,
  type Sem,
} from '../disasm/regtrack';
import { SymbolResolver } from '../disasm/symbolResolver';

export interface XrefBaseHooks {
  resolveData: (elf: ParsedElfFile, vaddr: number, maxLen: number, explicitLen?: number) => ResolvedDataValue | null;
  groupNameForSymbol: (sym: UnifiedSymbol) => string;
  onBranchTarget?: (target: number) => void;
  useExplicitLen?: boolean;
  maxTotalInsns?: number;
  maxStringLen?: number;
}

export interface XrefBaseResult {
  callGraph: CallGraphSummary;
  stringXrefGroups: StringXrefGroupEntry[];
}

export function scanBinaryXrefBase(
  elf: ParsedElfFile,
  symbols: UnifiedSymbol[],
  symbolByAddr: Map<number, UnifiedSymbol>,
  hooks: XrefBaseHooks,
): XrefBaseResult {
  const { bytes, view, header, programHeaders, sections } = elf;
  const le = header.littleEndian;

  const callersMap = new Map<number, Set<number>>();
  const calleesMap = new Map<number, Set<number>>();
  const edgeNodes = new Set<number>();
  let edgeCount = 0;

  interface StrAcc {
    addr: number;
    value: string;
    section: string;
    pkgGroup: string;
    truncated: boolean;
    raw: boolean;
    funcSet: Set<string>;
    functions: Array<{ file: string; name: string; addr: number }>;
    instructions: Array<{ func: string; pc: number }>;
  }
  const strMap = new Map<number, StrAcc>();

  const maxTotalInsns = hooks.maxTotalInsns ?? 2_500_000;
  let scannedInsns = 0;

  const resolver = new SymbolResolver(symbols, symbolByAddr);
  const resolveBranchTarget = (target: number): UnifiedSymbol | null =>
    resolver.resolve(target)?.symbol ?? null;

  const recordEdge = (fromAddr: number, toAddr: number) => {
    if (fromAddr === toAddr) return;
    let outSet = calleesMap.get(fromAddr);
    if (!outSet) {
      outSet = new Set<number>();
      calleesMap.set(fromAddr, outSet);
    }
    if (!outSet.has(toAddr)) {
      outSet.add(toAddr);
      edgeCount++;
      edgeNodes.add(fromAddr);
      edgeNodes.add(toAddr);
    }
    let inSet = callersMap.get(toAddr);
    if (!inSet) {
      inSet = new Set<number>();
      callersMap.set(toAddr, inSet);
    }
    inSet.add(fromAddr);
  };

  const recordString = (
    targetAddr: number,
    sym: UnifiedSymbol,
    pc: number,
    explicitLen?: number,
  ) => {
    if (targetAddr <= 0) return;
    let acc = strMap.get(targetAddr);
    if (!acc || (acc.raw && explicitLen !== undefined)) {
      if (!acc && strMap.size >= 4000) return;
      const resolved = hooks.resolveData(elf, targetAddr, hooks.maxStringLen ?? 120, explicitLen);
      if (
        !resolved ||
        resolved.nonString ||
        resolved.encoding === 'hex' ||
        resolved.value.length < 3
      ) {
        return;
      }
      if (!acc) {
        acc = {
          addr: targetAddr,
          value: resolved.value,
          section: resolved.section,
          pkgGroup: hooks.groupNameForSymbol(sym),
          truncated: resolved.truncated,
          raw: Boolean(resolved.raw),
          funcSet: new Set(),
          functions: [],
          instructions: [],
        };
        strMap.set(targetAddr, acc);
      } else if (!resolved.raw) {
        acc.value = resolved.value;
        acc.section = resolved.section;
        acc.truncated = resolved.truncated;
        acc.raw = false;
      }
    }
    const funcKey = `${sym.address}`;
    if (!acc.funcSet.has(funcKey) && acc.functions.length < 40) {
      acc.funcSet.add(funcKey);
      acc.functions.push({
        file: sym.sourceFile || '',
        name: sym.fullName,
        addr: sym.address,
      });
    }
    if (acc.instructions.length < 80) {
      acc.instructions.push({ func: sym.fullName, pc });
    }
  };

  const regVal = new Float64Array(32);
  const regPc = new Float64Array(32);
  const targetFlags = new Uint8Array(2050);

  const clearAll = (): void => {
    regPc.fill(-1);
  };
  const clearMask = (mask: number): void => {
    if (mask === ALL_GPR_MASK) {
      regPc.fill(-1);
      return;
    }
    let m = mask;
    while (m !== 0) {
      const bit = m & -m;
      regPc[31 - Math.clz32(bit)] = -1;
      m &= m - 1;
    }
  };

  const useExplicitLen = hooks.useExplicitLen !== false;

  for (const sym of symbols) {
    if (scannedInsns >= maxTotalInsns) break;
    if (sym.size < 4 || sym.endAddress <= sym.address) continue;

    const fileOff = vaddrToOffset(sym.address, programHeaders, sections);
    if (fileOff === null || fileOff < 0 || fileOff + 4 > bytes.length) continue;

    const maxBytes = Math.min(sym.size, 8192, bytes.length - fileOff);
    const insnCount = Math.floor(maxBytes / 4);
    if (insnCount <= 0) continue;

    clearAll();

    const details = decodeDetailRange(bytes.subarray(fileOff, fileOff + insnCount * 4), sym.address);
    const wordAtRaw = (k: number): number => view.getUint32(fileOff + k * 4, le) >>> 0;

    const viewOf = (k: number): InsnView => {
      const d = details !== null ? details[k] : null;
      return d ? viewFromDetail(d) : viewFromWord(wordAtRaw(k), sym.address + k * 4);
    };
    const viewAt = (k: number): InsnView | null => (k >= 0 && k < insnCount ? views[k] : null);
    const isTargetIdx = (k: number): boolean => k >= 0 && k < insnCount && targetFlags[k] === 1;

    const views: InsnView[] = new Array<InsnView>(insnCount);
    targetFlags.fill(0, 0, insnCount);
    for (let i = 0; i < insnCount; i++) {
      const v = viewOf(i);
      views[i] = v;
      const br = v.branch;
      if (br && br.kind !== 'call' && br.target !== undefined) {
        const rel = br.target - sym.address;
        if (rel >= 0 && rel % 4 === 0 && rel / 4 < insnCount) targetFlags[rel / 4] = 1;
      }
    }

    for (let i = 0; i < insnCount; i++) {
      if (scannedInsns >= maxTotalInsns) break;
      scannedInsns++;

      const pc = sym.address + i * 4;
      const d = details !== null ? details[i] : null;
      const sem: Sem = d ? semFromDetail(d) : semFromWord(wordAtRaw(i), pc);
      const v = views[i];

      if (targetFlags[i] === 1) clearAll();

      let newReg = -1;
      let newVal = 0;
      let newPc = 0;

      if (sem.k === 'branch' && (sem.mn === 'bl' || sem.mn === 'b') && sem.target !== null) {
        if (hooks.onBranchTarget) hooks.onBranchTarget(sem.target);
        const targetSym = resolveBranchTarget(sem.target);
        if (targetSym) {
          recordEdge(sym.address, targetSym.address);
        }
      } else if (sem.k === 'adr') {
        if (sem.target !== null) {
          const len =
            useExplicitLen && sem.rd !== null
              ? findExplicitLen(viewAt, isTargetIdx, insnCount, i, sem.rd)
              : undefined;
          recordString(sem.target, sym, pc, len);
        }
      } else if (sem.k === 'add') {
        const rn = sem.rn;
        const rd = sem.rd;
        if (rn !== null && rd !== null && sem.imm !== null && regPc[rn] >= 0 && pc - regPc[rn] <= 64) {
          const full = regVal[rn] + sem.imm;
          const len = useExplicitLen
            ? findExplicitLen(viewAt, isTargetIdx, insnCount, i, rd)
            : undefined;
          recordString(full, sym, pc, len);
          newReg = rd;
          newVal = full;
          newPc = regPc[rn];
        }
      } else if (sem.k === 'ldrlit') {
        if (sem.target !== null) recordString(sem.target, sym, pc);
      } else if (sem.k === 'adrp') {
        if (sem.rd !== null && sem.page !== null) {
          newReg = sem.rd;
          newVal = sem.page;
          newPc = pc;
        }
      }

      clearMask(v.writeMask);
      if (newReg >= 0) {
        regVal[newReg] = newVal;
        regPc[newReg] = newPc;
      }

      if (isTerminator(v.branch)) clearAll();
    }
  }

  const callers: Record<number, number[]> = {};
  for (const [k, v] of callersMap.entries()) {
    callers[k] = Array.from(v);
  }
  const callees: Record<number, number[]> = {};
  for (const [k, v] of calleesMap.entries()) {
    callees[k] = Array.from(v);
  }

  const stringXrefGroups: StringXrefGroupEntry[] = Array.from(strMap.values())
    .sort((a, b) => b.functions.length - a.functions.length || a.pkgGroup.localeCompare(b.pkgGroup))
    .map((acc) => ({
      string: acc.value,
      addr: acc.addr,
      section: acc.section,
      pkgGroup: acc.pkgGroup,
      truncated: acc.truncated,
      raw: acc.raw ? true : undefined,
      functions: acc.functions,
      instructions: acc.instructions,
    }));

  return {
    callGraph: {
      nodeCount: edgeNodes.size,
      edgeCount,
      callers,
      callees,
    },
    stringXrefGroups,
  };
}
