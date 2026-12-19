import type { CallGraphRef, DisasmFunctionResult, UnifiedSymbol } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { disassembleAndAnnotateBase } from '../../core/disasm/annotatorBase';
import { SymbolResolver } from '../../core/disasm/symbolResolver';
import { resolveGoDataAtVaddr } from '../strings/goString';
import { extractGoConstants64 } from './goConstants';

/**
 * Go-specific ARM64 annotator:
 * - Resolves Go StringHeader {data, len} and explicitLen pairs.
 * - Resolves BL to Go functions as pkg.FuncName.
 * - For hybrid cgo binaries, labels PLT targets with `[native]`.
 */
export async function disassembleAndAnnotateGoFunction(
  fileId: string,
  elf: ParsedElfFile,
  symbol: UnifiedSymbol,
  symbolByAddr: Map<number, UnifiedSymbol>,
  maxInstructions = 2000,
  knownCallers: CallGraphRef[] = [],
  knownCallees: CallGraphRef[] = [],
  resolverIn?: SymbolResolver,
): Promise<DisasmFunctionResult> {
  const res = await disassembleAndAnnotateBase(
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
  const consts = extractGoConstants64(res.instructions);
  if (consts.length > 0) {
    const byPc = new Map<number, (typeof consts)[number]>();
    for (const c of consts) byPc.set(c.pc, c);
    for (const insn of res.instructions) {
      const hit = byPc.get(insn.address);
      if (hit && !insn.annotation) {
        insn.annotation = `= ${hit.hex} (${hit.value})`;
      }
    }
  }
  return res;
}
