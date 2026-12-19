/// <reference lib="webworker" />

import type {
  AnalysisSummary,
  CallGraphRef,
  DisasmFunctionResult,
  StringXref,
  StringXrefGroupEntry,
  UnifiedSymbol,
} from '../types/elf';
import type { IndexedStringHit, WorkerRequest, WorkerResponse } from '../types/worker';
import { parseElfBuffer, type ParsedElfFile } from '../parsers/elfParser';
import { parseGoBuildInfo } from '../parsers/goBuildInfo';
import { parseGopclntab } from '../parsers/gopclntab';
import { mergeAndGroupSymbols } from '../parsers/symbols';
import { buildBinaryXrefAndCallGraph } from '../parsers/xrefIndex';
import {
  applyCallSites,
  detectPltStubs,
  parseDynamicInfo,
  type ImportResolver,
} from '../parsers/dynamicInfo';
import { ensureDisasmEngine } from '../disasm/capstoneBridge';
import { disassembleAndAnnotateFunction } from '../disasm/annotator';
import { extractStringsIndex } from '../disasm/strings';
import { SymbolResolver } from '../disasm/symbolResolver';

interface WorkerFileContext {
  fileId: string;
  fileName: string;
  elf: ParsedElfFile;
  summary: AnalysisSummary;
  symbolByAddr: Map<number, UnifiedSymbol>;
  resolver: SymbolResolver;
  xrefByAddr: Map<number, StringXrefGroupEntry>;
  imports: ImportResolver;
}

const files = new Map<string, WorkerFileContext>();

function post(msg: WorkerResponse): void {
  self.postMessage(msg);
}

function toCallRefs(addrs: number[] | undefined, resolver: SymbolResolver): CallGraphRef[] {
  if (!addrs || addrs.length === 0) return [];
  const refs: CallGraphRef[] = [];
  const seen = new Set<number>();
  for (const addr of addrs) {
    // Resolver yang sama dengan anotasi disasm (range lookup, fallback sub_<hex>).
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

/** Detail payload must carry the same source fields as the symbol list entry. */
function withSourceMeta(res: DisasmFunctionResult, sym: UnifiedSymbol): DisasmFunctionResult {
  res.sourceFile = typeof sym.sourceFile === 'string' ? sym.sourceFile : '';
  res.lineStart = sym.lineStart > 0 ? sym.lineStart : 0;
  res.lineEnd = sym.lineEnd > 0 ? sym.lineEnd : 0;
  return res;
}

self.addEventListener('message', async (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;
  if (!req || !req.type) return;

  try {
    if (req.type === 'ANALYZE_FILE') {
      const t0 = performance.now();
      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Membaca header ELF64 & SHA-256…',
        percent: 15,
      });

      const elf = await parseElfBuffer(req.buffer);

      // Tahap 2A: DT_*/relokasi/dynsym (O(n) ringan, tanpa decode instruksi).
      const dynParse = parseDynamicInfo(elf);
      if (!elf.header.soname && dynParse.info.soname) elf.header.soname = dynParse.info.soname;
      if (elf.header.dtNeeded.length === 0 && dynParse.info.needed.length > 0) {
        elf.header.dtNeeded = dynParse.info.needed;
      }

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Membaca metadata .go.buildinfo…',
        percent: 32,
      });
      const buildInfo = parseGoBuildInfo(elf);

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Mem-parse .gopclntab & file:line…',
        percent: 52,
      });
      const pclntab = parseGopclntab(elf);

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Menggabungkan simbol & metadata paket…',
        percent: 72,
      });
      const merged = mergeAndGroupSymbols(elf, pclntab.entries);

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Membangun indeks call graph & string xref…',
        percent: 88,
      });
      // Capstone detail API harus siap (async) sebelum pemindaian xref yang sinkron.
      await ensureDisasmEngine();

      // Stub PLT: decode Capstone hanya di sekitar .plt (bukan seluruh .text).
      const importResolver = detectPltStubs(elf, dynParse);
      for (const ref of importResolver.byPlt.values()) {
        const sym = merged.symbolByAddr.get(ref.pltAddr);
        if (sym && (sym.source === 'plt' || sym.source === 'bl-target' || sym.source === 'unwind')) {
          sym.fullName = ref.label;
          sym.funcName = ref.label;
        }
      }

      const xrefIdx = buildBinaryXrefAndCallGraph(
        elf,
        merged.symbols,
        merged.symbolByAddr,
        buildInfo.mainPath,
        new Set(importResolver.byPlt.keys()),
      );
      applyCallSites(dynParse.info, importResolver, xrefIdx.pltCallCounts);

      const xrefByAddr = new Map<number, StringXrefGroupEntry>();
      for (const entry of xrefIdx.stringXrefGroups) {
        xrefByAddr.set(entry.addr, entry);
      }

      const warnings = [...elf.warnings, ...pclntab.warnings, ...dynParse.info.warnings];
      const elapsedMs = Math.round(performance.now() - t0);

      const summary: AnalysisSummary = {
        fileId: req.fileId,
        fileName: req.fileName,
        fileSize: elf.header.fileSize,
        header: elf.header,
        sections: elf.sections,
        programHeaders: elf.programHeaders,
        buildInfo,
        gopclntab: pclntab.meta,
        symbols: merged.symbols,
        packages: merged.packages,
        sourceCounts: merged.sourceCounts,
        callGraph: xrefIdx.callGraph,
        stringXrefGroups: xrefIdx.stringXrefGroups,
        elapsedMs,
        warnings,
        disasmEngine: 'pending',
        stringsCount: xrefIdx.stringXrefGroups.length,
        dynamic: dynParse.info,
      };

      files.set(req.fileId, {
        fileId: req.fileId,
        fileName: req.fileName,
        elf,
        summary,
        symbolByAddr: merged.symbolByAddr,
        resolver: new SymbolResolver(merged.symbols, merged.symbolByAddr),
        xrefByAddr,
        imports: importResolver,
      });

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Analisis Fase 1 selesai',
        percent: 100,
      });
      post({
        type: 'ANALYZE_DONE',
        requestId: req.requestId,
        fileId: req.fileId,
        summary,
      });
      return;
    }

    if (req.type === 'DISASM_FUNCTION') {
      const ctx = files.get(req.fileId);
      if (!ctx) throw new Error('Konteks berkas tidak ditemukan di worker.');

      const sym = ctx.symbolByAddr.get(req.symbolAddress) ?? ctx.resolver.resolve(req.symbolAddress)?.symbol;
      if (!sym) {
        throw new Error(
          `Simbol pada alamat 0x${req.symbolAddress.toString(16)} tidak ditemukan.`,
        );
      }

      const callers = toCallRefs(ctx.summary.callGraph.callers[sym.address], ctx.resolver);
      const callees = toCallRefs(ctx.summary.callGraph.callees[sym.address], ctx.resolver);

      const result = withSourceMeta(
        await disassembleAndAnnotateFunction(
          req.fileId,
          ctx.elf,
          sym,
          ctx.symbolByAddr,
          req.maxInstructions ?? 2000,
          callers,
          callees,
          ctx.resolver,
          ctx.imports,
        ),
        sym,
      );

      post({
        type: 'DISASM_DONE',
        requestId: req.requestId,
        fileId: req.fileId,
        result,
      });
      return;
    }

    if (req.type === 'DISASM_BATCH') {
      const ctx = files.get(req.fileId);
      if (!ctx) throw new Error('Konteks berkas tidak ditemukan di worker.');

      const results: DisasmFunctionResult[] = [];
      const allStringsXref: StringXref[] = [];
      const maxPerFunc = req.maxInstructionsPerFunc ?? 220;
      const maxTotal = req.maxTotalInstructions ?? 18000;
      let totalInsns = 0;

      const total = req.addresses.length;
      for (let i = 0; i < total; i++) {
        if (totalInsns >= maxTotal) break;
        const addr = req.addresses[i];
        const sym = ctx.symbolByAddr.get(addr);
        if (!sym) continue;

        const remaining = Math.max(16, maxTotal - totalInsns);
        const callers = toCallRefs(ctx.summary.callGraph.callers[sym.address], ctx.resolver);
        const callees = toCallRefs(ctx.summary.callGraph.callees[sym.address], ctx.resolver);

        const res = await disassembleAndAnnotateFunction(
          req.fileId,
          ctx.elf,
          sym,
          ctx.symbolByAddr,
          Math.min(maxPerFunc, remaining),
          callers,
          callees,
          ctx.resolver,
          ctx.imports,
        );
        results.push(withSourceMeta(res, sym));
        totalInsns += res.insnCount;
        for (const sx of res.stringsXref) {
          allStringsXref.push(sx);
        }

        if (i % 10 === 0 || i === total - 1) {
          post({
            type: 'PROGRESS',
            requestId: req.requestId,
            fileId: req.fileId,
            stage: `Disassembly fungsi ${i + 1}/${total}…`,
            percent: Math.round(((i + 1) / Math.max(1, total)) * 90),
          });
        }
      }

      post({
        type: 'DISASM_BATCH_DONE',
        requestId: req.requestId,
        fileId: req.fileId,
        results,
        allStringsXref,
      });
      return;
    }

    if (req.type === 'INDEX_STRINGS') {
      const ctx = files.get(req.fileId);
      if (!ctx) throw new Error('Konteks berkas tidak ditemukan di worker.');

      const q = (req.query ?? '').trim().toLowerCase();
      const limit = req.limit ?? 400;

      // Combine indexed XREF strings (with referencing functions) first, then raw scan hits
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
        const rawHits = extractStringsIndex(ctx.elf, q, limit - hits.length);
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

      post({
        type: 'STRINGS_INDEX_DONE',
        requestId: req.requestId,
        fileId: req.fileId,
        hits,
      });
      return;
    }

    if (req.type === 'UNLOAD_FILE') {
      files.delete(req.fileId);
      return;
    }
  } catch (err) {
    post({
      type: 'ERROR',
      requestId: req.requestId,
      fileId: req.fileId,
      error: err instanceof Error ? err.message : String(err),
    });
  }
});
