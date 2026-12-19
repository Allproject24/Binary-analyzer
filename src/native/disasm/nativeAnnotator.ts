import type { CallGraphRef, DisasmFunctionResult, UnifiedSymbol } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { disassembleAndAnnotateBase } from '../../core/disasm/annotatorBase';
import { SymbolResolver } from '../../core/disasm/symbolResolver';
import { resolveRawRodataAtVaddr } from '../../core/strings/rodata';
import type { ImportResolver } from '../parsers/dynamicInfo';
import { annotateNativeConstantsInline } from './nativeConstants';

/**
 * Native-specific ARM64 annotator:
 * - Resolves BL/B to PLT stubs as name@lib (e.g. malloc@libc).
 * - Resolves ADRP+ADD / ADRP+LDR to GOT slots as got(name@lib).
 * - Resolves raw C-string / .rodata references.
 */
export async function disassembleAndAnnotateNativeFunction(
  fileId: string,
  elf: ParsedElfFile,
  symbol: UnifiedSymbol,
  symbolByAddr: Map<number, UnifiedSymbol>,
  maxInstructions = 2000,
  knownCallers: CallGraphRef[] = [],
  knownCallees: CallGraphRef[] = [],
  resolverIn?: SymbolResolver,
  imports?: ImportResolver,
): Promise<DisasmFunctionResult> {
  const result = await disassembleAndAnnotateBase(
    fileId,
    elf,
    symbol,
    symbolByAddr,
    {
      resolveData: resolveRawRodataAtVaddr,
      useExplicitLen: false,
      resolveBranch: (target) => {
        const impRef = imports?.byPlt.get(target);
        if (impRef) return { label: impRef.label };
        return null;
      },
      resolveAddAddress: (fullAddr) => {
        const gotRef = imports?.byGot.get(fullAddr);
        if (gotRef) return `0x${fullAddr.toString(16)} &got(${gotRef.label})`;
        return null;
      },
      resolveLdrAddress: (fullAddr) => {
        const gotRef = imports?.byGot.get(fullAddr);
        if (gotRef) return `got(${gotRef.label})`;
        return null;
      },
    },
    maxInstructions,
    knownCallers,
    knownCallees,
    resolverIn,
  );
  annotateNativeConstantsInline(result.instructions);
  return result;
}
