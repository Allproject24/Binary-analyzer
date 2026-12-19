import type { CallGraphRef, DisasmFunctionResult, UnifiedSymbol } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { disassembleAndAnnotateBase } from '../../core/disasm/annotatorBase';
import { SymbolResolver } from '../../core/disasm/symbolResolver';
import { resolveGoDataAtVaddr } from '../strings/goString';

/**
 * Go-specific ARM64 annotator:
 * - Resolves Go StringHeader {data, len} and explicitLen pairs.
 * - Resolves BL to Go functions as pkg.FuncName.
 * - For hybrid cgo binaries, labels PLT targets with `[native]`.
 */
export function disassembleAndAnnotateGoFunction(
  fileId: string,
  elf: ParsedElfFile,
  symbol: UnifiedSymbol,
  symbolByAddr: Map<number, UnifiedSymbol>,
  maxInstructions = 2000,
  knownCallers: CallGraphRef[] = [],
  knownCallees: CallGraphRef[] = [],
  resolverIn?: SymbolResolver,
): Promise<DisasmFunctionResult> {
  return disassembleAndAnnotateBase(
    fileId,
    elf,
    symbol,
    symbolByAddr,
    {
      resolveData: resolveGoDataAtVaddr,
      useExplicitLen: true,
      resolveBranch: (target) => {
        const hit = symbolByAddr.get(target);
        if (hit && hit.source === 'plt') {
          return { label: hit.fullName, tag: '[native]' };
        }
        return null;
      },
    },
    maxInstructions,
    knownCallers,
    knownCallees,
    resolverIn,
  );
}
