import type { CallGraphSummary, StringXrefGroupEntry, UnifiedSymbol } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { scanBinaryXrefBase } from '../../core/xref/base';
import { MAX_GO_STRING_LEN, resolveGoDataAtVaddr } from '../strings/goString';

function deriveGoPkgGroup(pkgName: string, mainPath: string): string {
  if (!pkgName || pkgName === 'unknown' || pkgName === 'global') return 'other';
  if (mainPath && pkgName.startsWith(mainPath)) {
    const rest = pkgName.slice(mainPath.length).replace(/^\/+/, '');
    if (!rest) return mainPath;
    const firstSeg = rest.split('/')[0];
    return `${mainPath}/${firstSeg}`;
  }
  const parts = pkgName.split('/');
  if (parts.length >= 3) {
    return parts.slice(0, 3).join('/');
  }
  return pkgName;
}

export function buildGoXrefAndCallGraph(
  elf: ParsedElfFile,
  symbols: UnifiedSymbol[],
  symbolByAddr: Map<number, UnifiedSymbol>,
  mainPath: string,
): {
  callGraph: CallGraphSummary;
  stringXrefGroups: StringXrefGroupEntry[];
} {
  return scanBinaryXrefBase(elf, symbols, symbolByAddr, {
    resolveData: resolveGoDataAtVaddr,
    groupNameForSymbol: (sym) => deriveGoPkgGroup(sym.pkgName, mainPath),
    useExplicitLen: true,
    maxStringLen: MAX_GO_STRING_LEN,
  });
}
