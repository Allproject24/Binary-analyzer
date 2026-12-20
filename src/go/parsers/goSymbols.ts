import type { SymbolSource, UnifiedSymbol } from '../../core/types/elf';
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
import type { GoPackageFileInfo, GoPackageGroup } from '../types';
import type { GopclntabSymbolEntry } from './gopclntab';
import { splitGoSymbolName } from './gopclntab';

const GO_SOURCE_PRIORITY: Record<SymbolSource, number> = {
  gopclntab: 6,
  dynsym: 4,
  symtab: 4,
  plt: 3,
  unwind: 2,
  'bl-target': 1,
};

/**
 * Deduplicate Go symbols when the same fullName appears at different addresses
 * from gopclntab and dynsym/symtab (e.g. PIE trampoline vs actual Go entry).
 * gopclntab always wins; extra sources are merged into `sources`.
 */
function dedupeGoByName(
  symbols: UnifiedSymbol[],
): {
  deduped: UnifiedSymbol[];
  symbolByAddr: Map<number, UnifiedSymbol>;
  sourceCounts: Record<SymbolSource, number>;
  dedupedDuplicates: number;
} {
  const gopclntabByName = new Map<string, UnifiedSymbol>();
  for (const sym of symbols) {
    if (sym.source === 'gopclntab' && sym.fullName) {
      if (!gopclntabByName.has(sym.fullName)) {
        gopclntabByName.set(sym.fullName, sym);
      }
    }
  }

  let dedupedDuplicates = 0;
  const deduped: UnifiedSymbol[] = [];
  const symbolByAddr = new Map<number, UnifiedSymbol>();
  const sourceCounts: Record<SymbolSource, number> = {
    gopclntab: 0,
    dynsym: 0,
    symtab: 0,
    plt: 0,
    unwind: 0,
    'bl-target': 0,
  };

  for (const sym of symbols) {
    if (
      (sym.source === 'dynsym' || sym.source === 'symtab') &&
      sym.fullName &&
      gopclntabByName.has(sym.fullName)
    ) {
      const winner = gopclntabByName.get(sym.fullName)!;
      if (winner.address !== sym.address) {
        if (!winner.sources.includes(sym.source)) {
          winner.sources = [...winner.sources, sym.source];
        }
        dedupedDuplicates++;
        continue;
      }
    }
    deduped.push(sym);
    symbolByAddr.set(sym.address, sym);
    sourceCounts[sym.source] = (sourceCounts[sym.source] ?? 0) + 1;
  }

  return { deduped, symbolByAddr, sourceCounts, dedupedDuplicates };
}

export function mergeAndGroupGoSymbols(
  elf: ParsedElfFile,
  gopclntabEntries: GopclntabSymbolEntry[],
): {
  symbols: UnifiedSymbol[];
  packages: GoPackageGroup[];
  sourceCounts: Record<SymbolSource, number>;
  symbolByAddr: Map<number, UnifiedSymbol>;
  isHybrid: boolean;
  dedupedDuplicates: number;
} {
  const raw: RawSymbol[] = [];

  for (const entry of gopclntabEntries) {
    raw.push({
      address: entry.entryAddr,
      endAddress: entry.endAddr,
      fullName: entry.fullName,
      pkgName: entry.pkgName,
      funcName: entry.funcName,
      source: 'gopclntab',
      sourceFile: entry.sourceFile,
      lineStart: entry.lineStart,
      lineEnd: entry.lineEnd,
    });
  }

  const dynsymSplit = (name: string, source: SymbolSource) => {
    const split = splitGoSymbolName(name);
    return {
      pkgName: split.pkgName === 'global' && source === 'dynsym' ? 'dynsym' : split.pkgName,
      funcName: split.funcName,
    };
  };

  const dynsyms = parseElfSymTable(elf, SHT_DYNSYM, 'dynsym', dynsymSplit);
  const symtabs = parseElfSymTable(elf, SHT_SYMTAB, 'dynsym', dynsymSplit);
  for (const sym of dynsyms) raw.push(sym);
  for (const sym of symtabs) raw.push(sym);
  for (const sym of parsePltStubs(elf)) raw.push(sym);
  for (const sym of parseEhFrameUnwind(elf)) raw.push(sym);

  const existing = new Set<number>(raw.map((r) => r.address));
  for (const sym of scanBlTargets(elf, existing)) raw.push(sym);

  const merged = mergeSymbolsBase(elf, raw, GO_SOURCE_PRIORITY);
  const { deduped, symbolByAddr, sourceCounts, dedupedDuplicates } = dedupeGoByName(
    merged.symbols,
  );

  const pkgMap = new Map<string, { group: GoPackageGroup; fileCounts: Map<string, number> }>();
  for (const sym of deduped) {
    let entry = pkgMap.get(sym.pkgName);
    if (!entry) {
      entry = {
        group: {
          name: sym.pkgName,
          startAddress: sym.address,
          endAddress: sym.endAddress,
          totalSize: 0,
          funcCount: 0,
          insnCount: 0,
          files: [],
          symbols: [],
        },
        fileCounts: new Map(),
      };
      pkgMap.set(sym.pkgName, entry);
    }
    const g = entry.group;
    if (sym.address < g.startAddress) g.startAddress = sym.address;
    if (sym.endAddress > g.endAddress) g.endAddress = sym.endAddress;
    g.totalSize += sym.size;
    g.funcCount += 1;
    g.insnCount += sym.insnCount;
    g.symbols.push(sym);
    if (sym.sourceFile) {
      entry.fileCounts.set(
        sym.sourceFile,
        (entry.fileCounts.get(sym.sourceFile) ?? 0) + 1,
      );
    }
  }

  const packages = Array.from(pkgMap.values())
    .map(({ group, fileCounts }) => {
      const files: GoPackageFileInfo[] = Array.from(fileCounts.entries())
        .map(([path, functions]) => ({ path, functions }))
        .sort((a, b) => b.functions - a.functions || a.path.localeCompare(b.path));
      group.files = files;
      return group;
    })
    .sort((a, b) => b.funcCount - a.funcCount || a.name.localeCompare(b.name));

  const isHybrid =
    sourceCounts.gopclntab > 0 &&
    (sourceCounts.dynsym > 0 || sourceCounts.plt > 0);

  return {
    symbols: deduped,
    packages,
    sourceCounts,
    symbolByAddr,
    isHybrid,
    dedupedDuplicates,
  };
}
