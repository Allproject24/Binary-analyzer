import type {
  PackageGroup,
  SymbolSource,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from './elfParser';
import {
  readCString,
  safeToNumber,
  SHF_EXECINSTR,
  SHT_DYNSYM,
  SHT_SYMTAB,
} from './elfParser';
import type { GopclntabSymbolEntry } from './gopclntab';
import { splitGoSymbolName } from './gopclntab';

// Priority: gopclntab > dynsym > plt > unwind > bl-target
const SOURCE_PRIORITY: Record<SymbolSource, number> = {
  gopclntab: 5,
  dynsym: 4,
  plt: 3,
  unwind: 2,
  'bl-target': 1,
};

interface RawSymbol {
  address: number;
  endAddress: number;
  fullName: string;
  pkgName: string;
  funcName: string;
  source: SymbolSource;
}

function parseElfSymTable(
  elf: ParsedElfFile,
  secType: number,
  source: SymbolSource,
): RawSymbol[] {
  const out: RawSymbol[] = [];
  const le = elf.header.littleEndian;
  const { bytes, view, sections } = elf;

  for (const sec of sections) {
    if (sec.type !== secType || sec.size < 24 || sec.entsize < 24) continue;
    const strSec = sections[sec.link];
    if (!strSec || strSec.offset >= bytes.length) continue;

    const count = Math.floor(sec.size / sec.entsize);
    const maxCount = Math.min(count, 200_000);

    for (let i = 0; i < maxCount; i++) {
      const off = sec.offset + i * sec.entsize;
      if (off + 24 > bytes.length) break;

      const stName = view.getUint32(off, le);
      const stInfo = bytes[off + 4];
      const stType = stInfo & 0x0f;
      const stValue = safeToNumber(view.getBigUint64(off + 8, le));
      const stSize = safeToNumber(view.getBigUint64(off + 16, le));

      // Keep STT_FUNC (2) or non-zero address symbols
      if (stValue === 0) continue;
      if (stType !== 2 && stType !== 0 && stType !== 10 /* STT_GNU_IFUNC */) {
        continue;
      }

      const name = readCString(bytes, strSec.offset + stName, 512);
      if (!name) continue;

      const { pkgName, funcName } = splitGoSymbolName(name);
      out.push({
        address: stValue,
        endAddress: stSize > 0 ? stValue + stSize : stValue,
        fullName: name,
        pkgName: pkgName === 'global' && source === 'dynsym' ? 'dynsym' : pkgName,
        funcName,
        source,
      });
    }
  }

  return out;
}

function parsePltStubs(elf: ParsedElfFile): RawSymbol[] {
  const out: RawSymbol[] = [];
  const pltNames = ['.plt', '.plt.got', '.plt.sec'];

  for (const pltName of pltNames) {
    const sec = elf.sectionByName.get(pltName);
    if (!sec || sec.size < 16 || sec.addr === 0) continue;

    // On AArch64, .plt header is usually 32 bytes and each stub is 16 bytes
    const startOff = pltName === '.plt' ? 32 : 0;
    const maxStubs = Math.min(Math.floor((sec.size - startOff) / 16), 8000);
    for (let i = 0; i < maxStubs; i++) {
      const addr = sec.addr + startOff + i * 16;
      const name = `plt_${addr.toString(16)}`;
      out.push({
        address: addr,
        endAddress: addr + 16,
        fullName: name,
        pkgName: 'plt',
        funcName: name,
        source: 'plt',
      });
    }
  }

  return out;
}

function parseEhFrameUnwind(elf: ParsedElfFile): RawSymbol[] {
  const out: RawSymbol[] = [];
  const sec = elf.sectionByName.get('.eh_frame');
  if (!sec || sec.size < 16 || sec.offset + 16 > elf.bytes.length) return out;

  const { bytes, view } = elf;
  const le = elf.header.littleEndian;
  const end = Math.min(bytes.length, sec.offset + sec.size);
  let pos = sec.offset;
  let guard = 0;
  const maxEntries = 100_000;

  while (pos + 8 <= end && guard < maxEntries) {
    guard++;
    const length = view.getUint32(pos, le);
    if (length === 0) break;
    if (length === 0xffffffff) {
      // Extended 64-bit length; skip safely
      break;
    }
    const recordStart = pos + 4;
    const nextPos = recordStart + length;
    if (nextPos > end) break;

    if (recordStart + 12 <= nextPos) {
      const cieId = view.getUint32(recordStart, le);
      if (cieId !== 0) {
        // FDE: initial_location is typically DW_EH_PE_pcrel | DW_EH_PE_sdata4 (4-byte signed PC-rel)
        const locFieldOffset = recordStart + 4;
        const locFieldVaddr = sec.addr + (locFieldOffset - sec.offset);
        const relStart = view.getInt32(locFieldOffset, le);
        const pcBegin = locFieldVaddr + relStart;
        const pcRange = view.getUint32(locFieldOffset + 4, le);

        if (pcBegin > 0 && pcRange > 0 && pcRange < 0x1000000) {
          out.push({
            address: pcBegin,
            endAddress: pcBegin + pcRange,
            fullName: `sub_${pcBegin.toString(16)}`,
            pkgName: 'unwind',
            funcName: `sub_${pcBegin.toString(16)}`,
            source: 'unwind',
          });
        }
      }
    }

    pos = nextPos;
  }

  return out;
}

function scanBlTargets(
  elf: ParsedElfFile,
  existingAddrs: Set<number>,
): RawSymbol[] {
  const out: RawSymbol[] = [];
  const { bytes, view, sections } = elf;
  const le = elf.header.littleEndian;
  const textSec = elf.sectionByName.get('.text');

  if (!textSec || textSec.size < 4 || textSec.offset + 4 > bytes.length) {
    return out;
  }

  const textStart = textSec.addr;
  const textEnd = textSec.addr + textSec.size;
  const execRanges: Array<{ start: number; end: number }> = [];
  for (const s of sections) {
    if ((s.flags & SHF_EXECINSTR) !== 0 && s.addr > 0 && s.size > 0) {
      execRanges.push({ start: s.addr, end: s.addr + s.size });
    }
  }

  const inExec = (addr: number): boolean => {
    for (const r of execRanges) {
      if (addr >= r.start && addr < r.end) return true;
    }
    return false;
  };

  // Sample up to 4 MB of .text to keep Phase 1 ultra-fast on 50MB binaries
  const maxBytes = Math.min(textSec.size, 4 * 1024 * 1024);
  const discovered = new Set<number>();

  for (let off = 0; off + 4 <= maxBytes; off += 4) {
    const fileOff = textSec.offset + off;
    if (fileOff + 4 > bytes.length) break;

    const insn = view.getUint32(fileOff, le);
    // BL imm26: opcode 100101 (0x94000000 - 0x97ffffff)
    if ((insn & 0xfc000000) === 0x94000000) {
      let imm26 = insn & 0x03ffffff;
      if (imm26 & 0x02000000) imm26 -= 0x04000000;
      const pc = textStart + off;
      const target = pc + imm26 * 4;
      if (
        target >= textStart &&
        target < textEnd &&
        !existingAddrs.has(target) &&
        !discovered.has(target) &&
        inExec(target)
      ) {
        discovered.add(target);
        if (discovered.size >= 5000) break;
      }
    }
  }

  for (const target of discovered) {
    const name = `sub_${target.toString(16)}`;
    out.push({
      address: target,
      endAddress: target,
      fullName: name,
      pkgName: 'bl-target',
      funcName: name,
      source: 'bl-target',
    });
  }

  return out;
}

export function mergeAndGroupSymbols(
  elf: ParsedElfFile,
  gopclntabEntries: GopclntabSymbolEntry[],
): {
  symbols: UnifiedSymbol[];
  packages: PackageGroup[];
  sourceCounts: Record<SymbolSource, number>;
  symbolByAddr: Map<number, UnifiedSymbol>;
} {
  const byAddr = new Map<
    number,
    {
      best: RawSymbol;
      sources: Set<SymbolSource>;
    }
  >();

  const ingest = (raw: RawSymbol) => {
    if (raw.address <= 0) return;
    const prev = byAddr.get(raw.address);
    if (!prev) {
      byAddr.set(raw.address, {
        best: raw,
        sources: new Set([raw.source]),
      });
      return;
    }
    prev.sources.add(raw.source);
    if (SOURCE_PRIORITY[raw.source] > SOURCE_PRIORITY[prev.best.source]) {
      prev.best = raw;
    } else if (
      SOURCE_PRIORITY[raw.source] === SOURCE_PRIORITY[prev.best.source] &&
      raw.endAddress > prev.best.endAddress
    ) {
      prev.best = { ...prev.best, endAddress: raw.endAddress };
    }
  };

  // 1. .gopclntab (highest priority)
  for (const entry of gopclntabEntries) {
    ingest({
      address: entry.entryAddr,
      endAddress: entry.endAddr,
      fullName: entry.fullName,
      pkgName: entry.pkgName,
      funcName: entry.funcName,
      source: 'gopclntab',
    });
  }

  // 2. .dynsym & .symtab (labeled as dynsym per requested taxonomy)
  for (const sym of parseElfSymTable(elf, SHT_DYNSYM, 'dynsym')) ingest(sym);
  for (const sym of parseElfSymTable(elf, SHT_SYMTAB, 'dynsym')) ingest(sym);

  // 3. PLT/GOT stubs
  for (const sym of parsePltStubs(elf)) ingest(sym);

  // 4. .eh_frame unwind FDEs
  for (const sym of parseEhFrameUnwind(elf)) ingest(sym);

  // 5. BL call targets
  const existing = new Set<number>(byAddr.keys());
  for (const sym of scanBlTargets(elf, existing)) ingest(sym);

  const sortedRaw = Array.from(byAddr.values()).sort(
    (a, b) => a.best.address - b.best.address,
  );

  const sourceCounts: Record<SymbolSource, number> = {
    gopclntab: 0,
    dynsym: 0,
    plt: 0,
    unwind: 0,
    'bl-target': 0,
  };

  const symbols: UnifiedSymbol[] = [];
  const symbolByAddr = new Map<number, UnifiedSymbol>();

  const textSec = elf.sectionByName.get('.text');
  const textEnd = textSec ? textSec.addr + textSec.size : 0;

  for (let i = 0; i < sortedRaw.length; i++) {
    const item = sortedRaw[i];
    const next = sortedRaw[i + 1];
    const addr = item.best.address;
    let endAddr = item.best.endAddress;

    if (endAddr <= addr) {
      if (next && next.best.address > addr && next.best.address - addr <= 0x100000) {
        endAddr = next.best.address;
      } else if (textEnd > addr && textEnd - addr <= 0x4000) {
        endAddr = textEnd;
      } else {
        endAddr = addr + 4;
      }
    }

    const size = Math.max(0, endAddr - addr);
    const insnCount = Math.floor(size / 4);
    const source = item.best.source;
    sourceCounts[source]++;

    const unified: UnifiedSymbol = {
      address: addr,
      endAddress: endAddr,
      size,
      insnCount,
      fullName: item.best.fullName,
      pkgName: item.best.pkgName || 'unknown',
      funcName: item.best.funcName || item.best.fullName,
      source,
      sources: Array.from(item.sources),
    };

    symbols.push(unified);
    symbolByAddr.set(addr, unified);
  }

  // Group by package
  const pkgMap = new Map<string, PackageGroup>();
  for (const sym of symbols) {
    let group = pkgMap.get(sym.pkgName);
    if (!group) {
      group = {
        name: sym.pkgName,
        startAddress: sym.address,
        endAddress: sym.endAddress,
        totalSize: 0,
        funcCount: 0,
        insnCount: 0,
        symbols: [],
      };
      pkgMap.set(sym.pkgName, group);
    }
    if (sym.address < group.startAddress) group.startAddress = sym.address;
    if (sym.endAddress > group.endAddress) group.endAddress = sym.endAddress;
    group.totalSize += sym.size;
    group.funcCount += 1;
    group.insnCount += sym.insnCount;
    group.symbols.push(sym);
  }

  const packages = Array.from(pkgMap.values()).sort(
    (a, b) => b.funcCount - a.funcCount || a.name.localeCompare(b.name),
  );

  return { symbols, packages, sourceCounts, symbolByAddr };
}
