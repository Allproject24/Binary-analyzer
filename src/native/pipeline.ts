import type {
  CallGraphRef,
  DisasmFunctionResult,
  IndexedStringHit,
  StringXref,
  StringXrefGroupEntry,
  UnifiedSymbol,
} from '../core/types/elf';
import { parseElfBuffer, type ParsedElfFile } from '../core/elf';
import { ensureDisasmEngine } from '../core/disasm/capstoneBridge';
import { SymbolResolver } from '../core/disasm/symbolResolver';
import { extractRawStringsIndex } from '../core/strings/rodata';
import type { NativeAnalysisSummary } from './types';
import {
  applyCallSites,
  detectPltStubs,
  parseDynamicInfo,
  type ImportResolver,
} from './parsers/dynamicInfo';
import { mergeNativeSymbols } from './parsers/nativeSymbols';
import {
  classifyAndAnnotateNativeSymbols,
  guardDisasmAddress,
} from './parsers/symbolClassifier';
import { extractRawStrings } from './parsers/rawStrings';
import { buildNativeXrefAndCallGraph } from './parsers/nativeXref';
import { disassembleAndAnnotateNativeFunction } from './disasm/nativeAnnotator';

interface NativeWorkerFileContext {
  fileId: string;
  fileName: string;
  elf: ParsedElfFile;
  summary: NativeAnalysisSummary;
  symbolByAddr: Map<number, UnifiedSymbol>;
  resolver: SymbolResolver;
  xrefByAddr: Map<number, StringXrefGroupEntry>;
  imports: ImportResolver;
}

const nativeFiles = new Map<string, NativeWorkerFileContext>();

function toCallRefs(addrs: number[] | undefined, resolver: SymbolResolver): CallGraphRef[] {
  if (!addrs || addrs.length === 0) return [];
  const refs: CallGraphRef[] = [];
  const seen = new Set<number>();
  for (const addr of addrs) {
    const hit = resolver.resolve(addr);
    if (hit) {
      if (seen.has(hit.symbol.address)) continue;
      seen.add(hit.symbol.address);
      refs.push({
        addr: hit.symbol.address,
        name: hit.symbol.fullName,
        pkg: hit.symbol.pkgName,
        file: hit.symbol.sourceFile,
      });
    }
  }
  return refs;
}

export async function analyzeNativeFile(
  fileId: string,
  fileName: string,
  buffer: ArrayBuffer,
  onProgress: (stage: string, percent: number) => void,
): Promise<NativeAnalysisSummary> {
  const t0 = performance.now();
  onProgress('Membaca header ELF64 & SHA-256…', 15);
  const elf = await parseElfBuffer(buffer);

  onProgress('Mem-parse DT_*, relokasi APS2/RELR & dynsym…', 40);
  const dynParse = parseDynamicInfo(elf);

  onProgress('Menggabungkan simbol dynsym/symtab/PLT…', 65);
  const merged = mergeNativeSymbols(elf, dynParse.info.exports);

  onProgress('Mendeteksi stub PLT & memindai xref native…', 85);
  await ensureDisasmEngine();

  const importResolver = detectPltStubs(elf, dynParse);
  for (const ref of importResolver.byPlt.values()) {
    const sym = merged.symbolByAddr.get(ref.pltAddr);
    if (sym && (sym.source === 'plt' || sym.source === 'bl-target' || sym.source === 'unwind')) {
      sym.fullName = ref.label;
      sym.funcName = ref.label;
    }
  }

  onProgress('Mengklasifikasikan simbol FUNC/DATA/IMPOR/META…', 88);
  const classified = classifyAndAnnotateNativeSymbols(
    elf,
    merged.symbols,
    dynParse.info.imports.length,
  );
  const validFuncSymbols = merged.symbols.filter((s) => s.kind === 'FUNC');
  const validFuncByAddr = new Map<number, UnifiedSymbol>();
  for (const s of validFuncSymbols) validFuncByAddr.set(s.address, s);

  onProgress('Mengekstrak raw string (GNU strings -n 4)…', 92);
  const rawStrRes = extractRawStrings(elf);

  const xrefIdx = buildNativeXrefAndCallGraph(
    elf,
    validFuncSymbols,
    validFuncByAddr,
    new Set(importResolver.byPlt.keys()),
  );
  applyCallSites(dynParse.info, importResolver, xrefIdx.pltCallCounts);

  const xrefByAddr = new Map<number, StringXrefGroupEntry>();
  for (const entry of xrefIdx.stringXrefGroups) {
    xrefByAddr.set(entry.addr, entry);
  }

  const warnings = [...elf.warnings, ...dynParse.info.warnings];
  if (classified.counts.dataSkippedDisasm > 0) {
    warnings.push(
      `${classified.counts.dataSkippedDisasm} simbol DATA dilewati dari disassembly/callgraph.`,
    );
  }
  if (classified.counts.invalidFunc > 0) {
    const sample = classified.invalidFuncs
      .slice(0, 5)
      .map((s) => `${s.fullName}@0x${s.address.toString(16)} (${s.kindReason})`)
      .join(', ');
    warnings.push(
      `${classified.counts.invalidFunc} simbol INVALID_FUNC (di luar PF_X atau non-4-byte-aligned) ditolak disasm: ${sample}${classified.counts.invalidFunc > 5 ? ', ...' : ''}.`,
    );
  }
  if (classified.counts.fallbackRejected > 0) {
    warnings.push(
      `${classified.counts.fallbackRejected} kandidat fallback decode ditolak karena bukan FUNC valid di segmen PF_X aligned.`,
    );
  }
  if (classified.counts.sttFuncCount === 0) {
    warnings.push(
      'Tidak ada simbol STT_FUNC terdeteksi; kode internal mungkin hanya dapat dijangkau lewat callgraph/PLT/unwind/bl-target.',
    );
  }
  const elapsedMs = Math.round(performance.now() - t0);

  const summary: NativeAnalysisSummary = {
    mode: 'native',
    fileId,
    fileName,
    fileSize: elf.header.fileSize,
    header: elf.header,
    sections: elf.sections,
    programHeaders: elf.programHeaders,
    dynamic: dynParse.info,
    symbols: merged.symbols,
    sourceCounts: merged.sourceCounts,
    callGraph: xrefIdx.callGraph,
    stringXrefGroups: xrefIdx.stringXrefGroups,
    elapsedMs,
    warnings,
    disasmEngine: 'pending',
    stringsCount: rawStrRes.entries.length,
    rawStrings: rawStrRes.entries,
    rawStringsTotalFound: rawStrRes.totalFound,
    classificationCounts: classified.counts,
  };

  nativeFiles.set(fileId, {
    fileId,
    fileName,
    elf,
    summary,
    symbolByAddr: merged.symbolByAddr,
    resolver: new SymbolResolver(validFuncSymbols, validFuncByAddr),
    xrefByAddr,
    imports: importResolver,
  });

  onProgress('Analisis Native selesai', 100);
  return summary;
}

export async function disasmNativeFunction(
  fileId: string,
  symbolAddress: number,
  maxInstructions = 2000,
): Promise<DisasmFunctionResult> {
  const ctx = nativeFiles.get(fileId);
  if (!ctx) throw new Error('Konteks berkas native tidak ditemukan di worker.');

  const sym =
    ctx.symbolByAddr.get(symbolAddress) ?? ctx.resolver.resolve(symbolAddress)?.symbol;
  if (!sym) {
    throw new Error(`Simbol native pada alamat 0x${symbolAddress.toString(16)} tidak ditemukan.`);
  }

  const guard = guardDisasmAddress(ctx.elf, sym.address, sym);
  if (!guard.ok) {
    if (ctx.summary.classificationCounts) {
      ctx.summary.classificationCounts.fallbackRejected++;
    }
    return {
      fileId,
      symbolAddress: sym.address,
      symbolName: sym.fullName,
      pkgName: sym.pkgName,
      sourceFile: sym.sourceFile,
      lineStart: sym.lineStart,
      lineEnd: sym.lineEnd,
      endAddress: sym.endAddress,
      size: sym.size,
      insnCount: 0,
      engine: 'fallback',
      instructions: [],
      stringsXref: [],
      callers: [],
      callees: [],
      warnings: [guard.reason],
    };
  }

  const callers = toCallRefs(ctx.summary.callGraph.callers[sym.address], ctx.resolver);
  const callees = toCallRefs(ctx.summary.callGraph.callees[sym.address], ctx.resolver);

  return disassembleAndAnnotateNativeFunction(
    fileId,
    ctx.elf,
    sym,
    ctx.symbolByAddr,
    maxInstructions,
    callers,
    callees,
    ctx.resolver,
    ctx.imports,
  );
}

export async function disasmNativeBatch(
  fileId: string,
  addresses: number[],
  maxInstructionsPerFunc = 220,
  maxTotalInstructions = 18000,
  onProgress: (stage: string, percent: number) => void,
): Promise<{ results: DisasmFunctionResult[]; allStringsXref: StringXref[] }> {
  const ctx = nativeFiles.get(fileId);
  if (!ctx) throw new Error('Konteks berkas native tidak ditemukan di worker.');

  const results: DisasmFunctionResult[] = [];
  const allStringsXref: StringXref[] = [];
  let totalInsns = 0;

  const total = addresses.length;
  for (let i = 0; i < total; i++) {
    if (totalInsns >= maxTotalInstructions) break;
    const addr = addresses[i];
    const sym = ctx.symbolByAddr.get(addr);
    if (!sym) continue;
    const guard = guardDisasmAddress(ctx.elf, sym.address, sym);
    if (!guard.ok) continue;

    const remaining = Math.max(16, maxTotalInstructions - totalInsns);
    const callers = toCallRefs(ctx.summary.callGraph.callers[sym.address], ctx.resolver);
    const callees = toCallRefs(ctx.summary.callGraph.callees[sym.address], ctx.resolver);

    const res = await disassembleAndAnnotateNativeFunction(
      fileId,
      ctx.elf,
      sym,
      ctx.symbolByAddr,
      Math.min(maxInstructionsPerFunc, remaining),
      callers,
      callees,
      ctx.resolver,
      ctx.imports,
    );
    results.push(res);
    totalInsns += res.insnCount;
    for (const sx of res.stringsXref) {
      allStringsXref.push(sx);
    }

    if (i % 10 === 0 || i === total - 1) {
      onProgress(
        `Disassembly native ${i + 1}/${total}…`,
        Math.round(((i + 1) / Math.max(1, total)) * 90),
      );
    }
  }

  return { results, allStringsXref };
}

export function indexNativeStrings(
  fileId: string,
  query = '',
  limit = 400,
): IndexedStringHit[] {
  const ctx = nativeFiles.get(fileId);
  if (!ctx) throw new Error('Konteks berkas native tidak ditemukan di worker.');

  const q = query.trim().toLowerCase();
  const hits: IndexedStringHit[] = [];
  const seenAddrs = new Set<number>();

  for (const entry of ctx.summary.stringXrefGroups) {
    if (
      !q ||
      entry.string.toLowerCase().includes(q) ||
      entry.pkgGroup.toLowerCase().includes(q)
    ) {
      hits.push({
        address: entry.addr,
        value: entry.string,
        section: entry.section,
        encoding: 'utf8',
        pkgGroup: entry.pkgGroup,
        xref: entry,
      });
      seenAddrs.add(entry.addr);
      if (hits.length >= limit) break;
    }
  }

  if (hits.length < limit) {
    const rawHits = extractRawStringsIndex(
      ctx.elf,
      ['.rodata', '.data', '.data.rel.ro'],
      q,
      limit - hits.length,
    );
    for (const rh of rawHits) {
      if (seenAddrs.has(rh.address)) continue;
      const xref = ctx.xrefByAddr.get(rh.address);
      hits.push({
        ...rh,
        pkgGroup: xref?.pkgGroup,
        xref,
      });
      if (hits.length >= limit) break;
    }
  }

  return hits;
}

export function unloadNativeFile(fileId: string): void {
  nativeFiles.delete(fileId);
}
