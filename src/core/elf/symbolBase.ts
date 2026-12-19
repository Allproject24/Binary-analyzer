import type { SymbolSource, UnifiedSymbol } from '../types/elf';
import type { ParsedElfFile } from './index';
import { PT_LOAD, SHF_EXECINSTR, readCString, safeToNumber } from './header';

export interface RawSymbol {
  address: number;
  endAddress: number;
  fullName: string;
  pkgName: string;
  funcName: string;
  source: SymbolSource;
  sourceFile?: string;
  lineStart?: number;
  lineEnd?: number;
  elfType?: number;
  elfTypeName?: string;
  elfBind?: string;
  elfVisibility?: string;
  shndx?: number;
}

const ST_TYPE_NAMES: Record<number, string> = {
  0: 'STT_NOTYPE',
  1: 'STT_OBJECT',
  2: 'STT_FUNC',
  3: 'STT_SECTION',
  4: 'STT_FILE',
  5: 'STT_COMMON',
  6: 'STT_TLS',
  10: 'STT_GNU_IFUNC',
};

const ST_BIND_NAMES: Record<number, string> = {
  0: 'LOCAL',
  1: 'GLOBAL',
  2: 'WEAK',
};

const ST_VIS_NAMES: Record<number, string> = {
  0: 'DEFAULT',
  1: 'INTERNAL',
  2: 'HIDDEN',
  3: 'PROTECTED',
};

export function elfSymTypeName(t: number): string {
  return ST_TYPE_NAMES[t] ?? `STT_${t}`;
}

export function elfSymBindName(b: number): string {
  return ST_BIND_NAMES[b] ?? `STB_${b}`;
}

export function elfSymVisName(v: number): string {
  return ST_VIS_NAMES[v] ?? `STV_${v}`;
}

export interface NameSplitter {
  (fullName: string, source: SymbolSource): { pkgName: string; funcName: string };
}

export function parseElfSymTable(
  elf: ParsedElfFile,
  secType: number,
  source: SymbolSource,
  splitName?: NameSplitter,
  opts?: { includeAllTypes?: boolean },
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
      const stBind = stInfo >> 4;
      const stOther = bytes[off + 5] & 0x03;
      const stShndx = view.getUint16(off + 6, le);
      const stValue = safeToNumber(view.getBigUint64(off + 8, le));
      const stSize = safeToNumber(view.getBigUint64(off + 16, le));

      if (stValue === 0) continue;
      if (!opts?.includeAllTypes && stType !== 2 && stType !== 0 && stType !== 10) continue;

      const name = readCString(bytes, strSec.offset + stName, 512);
      if (!name) continue;

      const split = splitName
        ? splitName(name, source)
        : { pkgName: source, funcName: name };

      out.push({
        address: stValue,
        endAddress: stSize > 0 ? stValue + stSize : stValue,
        fullName: name,
        pkgName: split.pkgName,
        funcName: split.funcName,
        source,
        elfType: stType,
        elfTypeName: elfSymTypeName(stType),
        elfBind: elfSymBindName(stBind),
        elfVisibility: elfSymVisName(stOther),
        shndx: stShndx,
      });
    }
  }

  return out;
}

export function parsePltStubs(elf: ParsedElfFile): RawSymbol[] {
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

export function parseEhFrameUnwind(elf: ParsedElfFile): RawSymbol[] {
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

export function scanBlTargets(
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

export function mergeSymbolsBase(
  elf: ParsedElfFile,
  rawSymbols: RawSymbol[],
  priority: Partial<Record<SymbolSource, number>>,
): {
  symbols: UnifiedSymbol[];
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

  for (const raw of rawSymbols) {
    if (raw.address <= 0) continue;
    const prev = byAddr.get(raw.address);
    if (!prev) {
      byAddr.set(raw.address, {
        best: raw,
        sources: new Set([raw.source]),
      });
      continue;
    }
    prev.sources.add(raw.source);
    if ((priority[raw.source] ?? 0) > (priority[prev.best.source] ?? 0)) {
      prev.best = {
        ...raw,
        sourceFile: raw.sourceFile || prev.best.sourceFile,
        lineStart: raw.lineStart || prev.best.lineStart,
        lineEnd: raw.lineEnd || prev.best.lineEnd,
        elfType: raw.elfType ?? prev.best.elfType,
        elfTypeName: raw.elfTypeName ?? prev.best.elfTypeName,
        elfBind: raw.elfBind ?? prev.best.elfBind,
        elfVisibility: raw.elfVisibility ?? prev.best.elfVisibility,
        shndx: raw.shndx ?? prev.best.shndx,
      };
    } else if (
      (priority[raw.source] ?? 0) === (priority[prev.best.source] ?? 0) &&
      raw.endAddress > prev.best.endAddress
    ) {
      prev.best = { ...prev.best, endAddress: raw.endAddress };
    }
  }

  const sortedRaw = Array.from(byAddr.values()).sort(
    (a, b) => a.best.address - b.best.address,
  );

  const sourceCounts: Record<SymbolSource, number> = {
    gopclntab: 0,
    dynsym: 0,
    symtab: 0,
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
      elfType: item.best.elfType,
      elfTypeName: item.best.elfTypeName,
      elfBind: item.best.elfBind,
      elfVisibility: item.best.elfVisibility,
      shndx: item.best.shndx,
    };

    symbols.push(unified);
    symbolByAddr.set(addr, unified);
  }

  return { symbols, sourceCounts, symbolByAddr };
}
