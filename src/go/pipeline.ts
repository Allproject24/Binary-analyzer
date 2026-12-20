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
import type { GoAnalysisSummary } from './types';
import { parseGoBuildInfo } from './parsers/buildinfo';
import { parseGopclntab } from './parsers/gopclntab';
import { mergeAndGroupGoSymbols } from './parsers/goSymbols';
import { buildGoXrefAndCallGraph } from './parsers/goXref';
import { parseGoRuntimeTypes } from './parsers/goTypes';
import { buildGoFuncSignatures } from './parsers/goSignatures';
import { detectGoCgoJni } from './parsers/goCgoJni';
import { extractGoStaticData } from './parsers/goStaticData';
import { extractGoItabAndNonStructTypes } from './parsers/goItab';
import { disassembleAndAnnotateGoFunction } from './disasm/goAnnotator';
import { extractGoStringsIndex } from './strings/goString';

interface GoWorkerFileContext {
  fileId: string;
  fileName: string;
  elf: ParsedElfFile;
  summary: GoAnalysisSummary;
  symbolByAddr: Map<number, UnifiedSymbol>;
  resolver: SymbolResolver;
  xrefByAddr: Map<number, StringXrefGroupEntry>;
}

const goFiles = new Map<string, GoWorkerFileContext>();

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

function withSourceMeta(res: DisasmFunctionResult, sym: UnifiedSymbol): DisasmFunctionResult {
  res.sourceFile = typeof sym.sourceFile === 'string' ? sym.sourceFile : '';
  res.lineStart = sym.lineStart > 0 ? sym.lineStart : 0;
  res.lineEnd = sym.lineEnd > 0 ? sym.lineEnd : 0;
  return res;
}

export async function analyzeGoFile(
  fileId: string,
  fileName: string,
  buffer: ArrayBuffer,
  onProgress: (stage: string, percent: number) => void,
): Promise<GoAnalysisSummary> {
  const t0 = performance.now();
  onProgress('Membaca header ELF64 & SHA-256…', 15);
  const elf = await parseElfBuffer(buffer);

  onProgress('Membaca metadata .go.buildinfo…', 32);
  const buildInfo = parseGoBuildInfo(elf);

  onProgress('Mem-parse .gopclntab & file:line…', 52);
  const pclntab = parseGopclntab(elf);

  onProgress('Menggabungkan simbol & paket Go…', 72);
  const merged = mergeAndGroupGoSymbols(elf, pclntab.entries);

  onProgress('Membangun call graph & string xref Go…', 88);
  await ensureDisasmEngine();

  onProgress('Mem-parse runtime types & signatures Go…', 82);
  const goTypes = parseGoRuntimeTypes(elf, merged.symbols, { goVersion: buildInfo.goVersion });
  const sigResult = buildGoFuncSignatures(merged.symbols, goTypes.structs, elf, pclntab.meta, goTypes);
  const goSignatures = sigResult.signatures;
  const cgoJni = detectGoCgoJni(elf);
  const staticData = extractGoStaticData(elf, merged.symbols, buildInfo.mainPath, buildInfo.modules);
  const itabExtras = extractGoItabAndNonStructTypes(elf, goTypes, merged.symbols);

  const xrefIdx = buildGoXrefAndCallGraph(
    elf,
    merged.symbols,
    merged.symbolByAddr,
    buildInfo.mainPath,
  );

  const xrefByAddr = new Map<number, StringXrefGroupEntry>();
  for (const entry of xrefIdx.stringXrefGroups) {
    xrefByAddr.set(entry.addr, entry);
  }

  const optionalNotes: string[] = [
    ...(itabExtras.warning ? [`[Opsional] ${itabExtras.warning}`] : []),
  ];
  const warnings = [
    ...elf.warnings,
    ...pclntab.warnings,
    ...(goTypes.warning ? [goTypes.warning] : []),
    ...(goTypes.error ? [goTypes.error] : []),
    ...(sigResult.warning ? [sigResult.warning] : []),
    ...(staticData.warning ? [staticData.warning] : []),
  ];
  const elapsedMs = Math.round(performance.now() - t0);

  const summary: GoAnalysisSummary = {
    mode: 'go',
    fileId,
    fileName,
    fileSize: elf.header.fileSize,
    header: elf.header,
    sections: elf.sections,
    programHeaders: elf.programHeaders,
    buildInfo,
    gopclntab: pclntab.meta,
    symbols: merged.symbols,
    packages: merged.packages,
    sourceCounts: merged.sourceCounts,
    isHybrid: merged.isHybrid,
    dedupedDuplicates: merged.dedupedDuplicates,
    goTypesCount: goTypes.structs.length,
    goTypes,
    goSignatures,
    signaturesCauseBreakdown: sigResult.causeBreakdown,
    cgoJni,
    staticData,
    itabExtras,
    optionalNotes,
    callGraph: xrefIdx.callGraph,
    stringXrefGroups: xrefIdx.stringXrefGroups,
    elapsedMs,
    warnings,
    disasmEngine: 'pending',
    stringsCount: xrefIdx.stringXrefGroups.length,
  };

  goFiles.set(fileId, {
    fileId,
    fileName,
    elf,
    summary,
    symbolByAddr: merged.symbolByAddr,
    resolver: new SymbolResolver(merged.symbols, merged.symbolByAddr),
    xrefByAddr,
  });

  onProgress('Analisis Go selesai', 100);
  return summary;
}

export async function disasmGoFunction(
  fileId: string,
  symbolAddress: number,
  maxInstructions = 2000,
): Promise<DisasmFunctionResult> {
  const ctx = goFiles.get(fileId);
  if (!ctx) throw new Error('Konteks berkas Go tidak ditemukan di worker.');

  const sym =
    ctx.symbolByAddr.get(symbolAddress) ?? ctx.resolver.resolve(symbolAddress)?.symbol;
  if (!sym) {
    throw new Error(`Simbol Go pada alamat 0x${symbolAddress.toString(16)} tidak ditemukan.`);
  }

  const callers = toCallRefs(ctx.summary.callGraph.callers[sym.address], ctx.resolver);
  const callees = toCallRefs(ctx.summary.callGraph.callees[sym.address], ctx.resolver);

  return withSourceMeta(
    await disassembleAndAnnotateGoFunction(
      fileId,
      ctx.elf,
      sym,
      ctx.symbolByAddr,
      maxInstructions,
      callers,
      callees,
      ctx.resolver,
    ),
    sym,
  );
}

export async function disasmGoBatch(
  fileId: string,
  addresses: number[],
  maxInstructionsPerFunc = 220,
  maxTotalInstructions = 18000,
  onProgress: (stage: string, percent: number) => void,
): Promise<{ results: DisasmFunctionResult[]; allStringsXref: StringXref[] }> {
  const ctx = goFiles.get(fileId);
  if (!ctx) throw new Error('Konteks berkas Go tidak ditemukan di worker.');

  const results: DisasmFunctionResult[] = [];
  const allStringsXref: StringXref[] = [];
  let totalInsns = 0;

  const total = addresses.length;
  for (let i = 0; i < total; i++) {
    if (totalInsns >= maxTotalInstructions) break;
    const addr = addresses[i];
    const sym = ctx.symbolByAddr.get(addr);
    if (!sym) continue;

    const remaining = Math.max(16, maxTotalInstructions - totalInsns);
    const callers = toCallRefs(ctx.summary.callGraph.callers[sym.address], ctx.resolver);
    const callees = toCallRefs(ctx.summary.callGraph.callees[sym.address], ctx.resolver);

    const res = await disassembleAndAnnotateGoFunction(
      fileId,
      ctx.elf,
      sym,
      ctx.symbolByAddr,
      Math.min(maxInstructionsPerFunc, remaining),
      callers,
      callees,
      ctx.resolver,
    );
    results.push(withSourceMeta(res, sym));
    totalInsns += res.insnCount;
    for (const sx of res.stringsXref) {
      allStringsXref.push(sx);
    }

    if (i % 10 === 0 || i === total - 1) {
      onProgress(
        `Disassembly Go ${i + 1}/${total}…`,
        Math.round(((i + 1) / Math.max(1, total)) * 90),
      );
    }
  }

  return { results, allStringsXref };
}

export function indexGoStrings(
  fileId: string,
  query = '',
  limit = 400,
): IndexedStringHit[] {
  const ctx = goFiles.get(fileId);
  if (!ctx) throw new Error('Konteks berkas Go tidak ditemukan di worker.');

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
    const rawHits = extractGoStringsIndex(ctx.elf, q, limit - hits.length);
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

export function unloadGoFile(fileId: string): void {
  goFiles.delete(fileId);
}
