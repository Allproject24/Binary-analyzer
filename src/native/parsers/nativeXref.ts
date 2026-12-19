import type { CallGraphSummary, StringXrefGroupEntry, UnifiedSymbol } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { scanBinaryXrefBase } from '../../core/xref/base';
import { resolveRawRodataAtVaddr } from '../../core/strings/rodata';

export interface NativeXrefIndexResult {
  callGraph: CallGraphSummary;
  stringXrefGroups: StringXrefGroupEntry[];
  pltCallCounts: Map<number, number>;
}

export function buildNativeXrefAndCallGraph(
  elf: ParsedElfFile,
  symbols: UnifiedSymbol[],
  symbolByAddr: Map<number, UnifiedSymbol>,
  pltAddrs?: ReadonlySet<number>,
): NativeXrefIndexResult {
  const pltCallCounts = new Map<number, number>();

  const res = scanBinaryXrefBase(elf, symbols, symbolByAddr, {
    resolveData: resolveRawRodataAtVaddr,
    groupNameForSymbol: (sym) => sym.pkgName || sym.source || 'native',
    useExplicitLen: false,
    onBranchTarget: (target) => {
      if (pltAddrs !== undefined && pltAddrs.has(target)) {
        pltCallCounts.set(target, (pltCallCounts.get(target) ?? 0) + 1);
      }
    },
  });

  return {
    callGraph: res.callGraph,
    stringXrefGroups: res.stringXrefGroups,
    pltCallCounts,
  };
}
