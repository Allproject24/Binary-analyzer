import type { UnifiedSymbol } from '../types/elf';

/** Nama cadangan untuk target tanpa simbol: sub_<8 digit hex lowercase>. */
export function formatSubName(addr: number): string {
  return `sub_${addr.toString(16).padStart(8, '0')}`;
}

export interface ResolvedTarget {
  symbol: UnifiedSymbol;
  /** target - symbol.address (0 bila tepat di entry). */
  offset: number;
}

function rangeEnd(s: UnifiedSymbol): number {
  return Math.max(s.endAddress, s.address + s.size);
}

/**
 * Resolver tunggal untuk target BL/B (disasm, caller, callee, call graph):
 * entry <= target < entry + size, lewat binary search pada entry yang terurut.
 */
export class SymbolResolver {
  private readonly sorted: UnifiedSymbol[];
  private readonly exact: Map<number, UnifiedSymbol> | undefined;

  constructor(symbols: UnifiedSymbol[], exact?: Map<number, UnifiedSymbol>) {
    this.sorted = symbols.filter((s) => s.address > 0).sort((a, b) => a.address - b.address);
    this.exact = exact;
  }

  resolve(addr: number): ResolvedTarget | null {
    const ex = this.exact?.get(addr);
    if (ex) return { symbol: ex, offset: 0 };

    let lo = 0;
    let hi = this.sorted.length - 1;
    let idx = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (this.sorted[mid].address <= addr) {
        idx = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (idx < 0) return null;

    // Periksa beberapa entry sebelumnya untuk rentang yang saling tumpang-tindih.
    for (let k = idx; k >= 0 && k >= idx - 4; k--) {
      const s = this.sorted[k];
      if (addr >= s.address && addr < rangeEnd(s)) {
        return { symbol: s, offset: addr - s.address };
      }
    }
    return null;
  }

  /** Nama untuk anotasi: fullName, fullName+0xoff, atau sub_<hex8>. Tidak pernah hex mentah. */
  nameFor(addr: number): string {
    const r = this.resolve(addr);
    if (!r) return formatSubName(addr);
    return r.offset === 0 ? r.symbol.fullName : `${r.symbol.fullName}+0x${r.offset.toString(16)}`;
  }
}
