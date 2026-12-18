/// <reference lib="webworker" />

import type { AnalysisSummary, DisasmFunctionResult, StringXref, UnifiedSymbol } from '../types/elf';
import type { WorkerRequest, WorkerResponse } from '../types/worker';
import { parseElfBuffer, type ParsedElfFile } from '../parsers/elfParser';
import { parseGoBuildInfo } from '../parsers/goBuildInfo';
import { parseGopclntab } from '../parsers/gopclntab';
import { mergeAndGroupSymbols } from '../parsers/symbols';
import { disassembleAndAnnotateFunction } from '../disasm/annotator';
import { extractStringsIndex } from '../disasm/strings';

interface WorkerFileContext {
  fileId: string;
  fileName: string;
  elf: ParsedElfFile;
  summary: AnalysisSummary;
  symbolByAddr: Map<number, UnifiedSymbol>;
}

const files = new Map<string, WorkerFileContext>();

function post(msg: WorkerResponse): void {
  self.postMessage(msg);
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

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Membaca metadata .go.buildinfo…',
        percent: 38,
      });
      const buildInfo = parseGoBuildInfo(elf);

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Mem-parse tabel .gopclntab (Go 1.18–1.26)…',
        percent: 62,
      });
      const pclntab = parseGopclntab(elf);

      post({
        type: 'PROGRESS',
        requestId: req.requestId,
        fileId: req.fileId,
        stage: 'Menggabungkan simbol & mengelompokkan paket…',
        percent: 86,
      });
      const merged = mergeAndGroupSymbols(elf, pclntab.entries);

      const warnings = [...elf.warnings, ...pclntab.warnings];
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
        elapsedMs,
        warnings,
        disasmEngine: 'pending',
        stringsCount: 0,
      };

      files.set(req.fileId, {
        fileId: req.fileId,
        fileName: req.fileName,
        elf,
        summary,
        symbolByAddr: merged.symbolByAddr,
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

      const sym = ctx.symbolByAddr.get(req.symbolAddress);
      if (!sym) {
        throw new Error(
          `Simbol pada alamat 0x${req.symbolAddress.toString(16)} tidak ditemukan.`,
        );
      }

      const result = await disassembleAndAnnotateFunction(
        req.fileId,
        ctx.elf,
        sym,
        ctx.symbolByAddr,
        req.maxInstructions ?? 2000,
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
        const res = await disassembleAndAnnotateFunction(
          req.fileId,
          ctx.elf,
          sym,
          ctx.symbolByAddr,
          Math.min(maxPerFunc, remaining),
        );
        results.push(res);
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

      const hits = extractStringsIndex(
        ctx.elf,
        req.query ?? '',
        req.limit ?? 400,
      );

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
