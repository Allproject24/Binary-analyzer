import type {
  PackageFileInfo,
  PackageGroup,
  SymbolSource,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from './elfParser';
import {
  PT_LOAD,
  readCString,
  safeToNumber,
  SHF_EXECINSTR,
  SHT_DYNSYM,
  SHT_SYMTAB,
} from './elfParser';
import type { GopclntabSymbolEntry } from './gopclntab';
import { splitGoSymbolName } from './gopclntab';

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
  sourceFile?: string;
  lineStart?: number;
  lineEnd?: number;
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

      if (stValue === 0) continue;
      if (stType !== 2 && stType !== 0 && stType !== 10) continue;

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

  while (pos + 8 <= end && guard < 100_000) {
    guard++;
    const length = view.getUint32(pos, le);
    if (length === 0 || length === 0xffffffff) break;
    const recordStart = pos + 4;
    const nextPos = recordStart + length;
    if (nextPos > end) break;

    if (recordStart + 12 <= nextPos) {
      const cieId = view.getUint32(recordStart, le);
      if (cieId !== 0) {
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

/**
 * Fix Bug 4: Scan ALL executable regions (PT_LOAD with PF_X=1, or SHF_EXECINSTR
 * sections) up to 32 MB total so ET_DYN Go libraries like libaio.so (40+ MB)
 * discover BL targets across the entire binary, not just the first 4 MB of .text.
 */
function scanBlTargets(
  elf: ParsedElfFile,
  existingAddrs: Set<number>,
): RawSymbol[] {
  const out: RawSymbol[] = [];
  const { bytes, view, sections, programHeaders } = elf;
  const le = elf.header.littleEndian;

  interface ExecRegion {
    startVa: number;
    endVa: number;
    fileOff: number;
    size: number;
  }

  const regions: ExecRegion[] = [];
  for (const s of sections) {
    if ((s.flags & SHF_EXECINSTR) !== 0 && s.addr > 0 && s.size >= 4) {
      regions.push({
        startVa: s.addr,
        endVa: s.addr + s.size,
        fileOff: s.offset,
        size: s.size,
      });
    }
  }

  if (regions.length === 0) {
    for (const ph of programHeaders) {
      if (ph.type === PT_LOAD && (ph.flags & 0x1) !== 0 && ph.filesz >= 4) {
        regions.push({
          startVa: ph.vaddr,
          endVa: ph.vaddr + ph.filesz,
          fileOff: ph.offset,
          size: ph.filesz,
        });
      }
    }
  }

  if (regions.length === 0) return out;

  const inExec = (addr: number): boolean => {
    for (const r of regions) {
      if (addr >= r.startVa && addr < r.endVa) return true;
    }
    return false;
  };

  const maxTotalBytes = 32 * 1024 * 1024;
  const maxDiscovered = 15_000;
  let scannedBytes = 0;
  const discovered = new Set<number>();

  for (const r of regions) {
    if (scannedBytes >= maxTotalBytes || discovered.size >= maxDiscovered) break;
    const regionLimit = Math.min(
      r.size,
      maxTotalBytes - scannedBytes,
      Math.max(0, bytes.length - r.fileOff),
    );
    const aligned = regionLimit - (regionLimit % 4);
    for (let off = 0; off < aligned; off += 4) {
      const insn = view.getUint32(r.fileOff + off, le);
      // BL imm26
      if ((insn & 0xfc000000) === 0x94000000) {
        let imm26 = insn & 0x03ffffff;
        if (imm26 & 0x02000000) imm26 -= 0x04000000;
        const pc = r.startVa + off;
        const target = pc + imm26 * 4;
        if (
          target > 0 &&
          !existingAddrs.has(target) &&
          !discovered.has(target) &&
          inExec(target)
        ) {
          discovered.add(target);
          if (discovered.size >= maxDiscovered) break;
        }
      }
    }
    scannedBytes += aligned;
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
      prev.best = {
        ...raw,
        sourceFile: raw.sourceFile || prev.best.sourceFile,
        lineStart: raw.lineStart || prev.best.lineStart,
        lineEnd: raw.lineEnd || prev.best.lineEnd,
      };
    } else if (
      SOURCE_PRIORITY[raw.source] === SOURCE_PRIORITY[prev.best.source] &&
      raw.endAddress > prev.best.endAddress
    ) {
      prev.best = { ...prev.best, endAddress: raw.endAddress };
    }
  };

  for (const entry of gopclntabEntries) {
    ingest({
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

  for (const sym of parseElfSymTable(elf, SHT_DYNSYM, 'dynsym')) ingest(sym);
  for (const sym of parseElfSymTable(elf, SHT_SYMTAB, 'dynsym')) ingest(sym);
  for (const sym of parsePltStubs(elf)) ingest(sym);
  for (const sym of parseEhFrameUnwind(elf)) ingest(sym);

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
      sourceFile: item.best.sourceFile ?? '',
      lineStart: item.best.lineStart ?? 0,
      lineEnd: item.best.lineEnd ?? 0,
    };

    symbols.push(unified);
    symbolByAddr.set(addr, unified);
  }

  const pkgMap = new Map<string, { group: PackageGroup; fileCounts: Map<string, number> }>();
  for (const sym of symbols) {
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
      const files: PackageFileInfo[] = Array.from(fileCounts.entries())
        .map(([path, functions]) => ({ path, functions }))
        .sort((a, b) => b.functions - a.functions || a.path.localeCompare(b.path));
      group.files = files;
      return group;
    })
    .sort((a, b) => b.funcCount - a.funcCount || a.name.localeCompare(b.name));

  return { symbols, packages, sourceCounts, symbolByAddr };
}
