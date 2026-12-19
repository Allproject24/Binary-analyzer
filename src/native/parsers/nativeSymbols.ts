import type { UnifiedSymbol } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { SHT_DYNSYM, SHT_SYMTAB } from '../../core/elf';
import {
  mergeSymbolsBase,
  parseEhFrameUnwind,
  parseElfSymTable,
  parsePltStubs,
  scanBlTargets,
  type RawSymbol,
} from '../../core/elf/symbolBase';
import type { ExportEntry, NativeSymbolSource } from '../types';

const NATIVE_SOURCE_PRIORITY: Record<NativeSymbolSource, number> = {
  symtab: 5,
  dynsym: 4,
  plt: 3,
  unwind: 2,
  'bl-target': 1,
};

export function mergeNativeSymbols(elf: ParsedElfFile, dynamicExports: ExportEntry[] = []): {
  symbols: UnifiedSymbol[];
  sourceCounts: Record<NativeSymbolSource, number>;
  symbolByAddr: Map<number, UnifiedSymbol>;
} {
  const raw: RawSymbol[] = [];

  for (const sym of parseElfSymTable(elf, SHT_SYMTAB, 'symtab', undefined, { includeAllTypes: true })) raw.push(sym);
  for (const sym of parseElfSymTable(elf, SHT_DYNSYM, 'dynsym', undefined, { includeAllTypes: true })) raw.push(sym);
  // Fallback PT_DYNAMIC: bila section header .dynsym tidak ada (stripped/minimal), pakai ekspor dari DT_SYMTAB.
  const seenDyn = new Set<number>(raw.filter((r) => r.source === 'dynsym').map((r) => r.address));
  for (const exp of dynamicExports) {
    if (exp.address > 0 && !seenDyn.has(exp.address)) {
      seenDyn.add(exp.address);
      const elfTypeMap: Record<string, number> = {
        NOTYPE: 0,
        OBJECT: 1,
        FUNC: 2,
        SECTION: 3,
        FILE: 4,
        COMMON: 5,
        TLS: 6,
        IFUNC: 10,
      };
      const mappedType = elfTypeMap[exp.type.toUpperCase()];
      raw.push({
        address: exp.address,
        endAddress: exp.size > 0 ? exp.address + exp.size : exp.address,
        fullName: exp.name,
        pkgName: 'dynsym',
        funcName: exp.name,
        source: 'dynsym',
        elfType: mappedType,
        elfTypeName: mappedType !== undefined ? `STT_${exp.type.toUpperCase()}` : exp.type,
        elfBind: exp.binding,
        elfVisibility: exp.visibility,
      });
    }
  }
  for (const sym of parsePltStubs(elf)) raw.push(sym);
  for (const sym of parseEhFrameUnwind(elf)) raw.push(sym);

  const existing = new Set<number>(raw.map((r) => r.address));
  for (const sym of scanBlTargets(elf, existing)) raw.push(sym);

  const merged = mergeSymbolsBase(elf, raw, NATIVE_SOURCE_PRIORITY);

  const sourceCounts: Record<NativeSymbolSource, number> = {
    dynsym: merged.sourceCounts.dynsym,
    symtab: merged.sourceCounts.symtab,
    plt: merged.sourceCounts.plt,
    unwind: merged.sourceCounts.unwind,
    'bl-target': merged.sourceCounts['bl-target'],
  };

  return {
    symbols: merged.symbols,
    sourceCounts,
    symbolByAddr: merged.symbolByAddr,
  };
}
