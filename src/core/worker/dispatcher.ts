/// <reference lib="webworker" />

import type { AnalysisMode, BaseAnalysisSummary, DisasmFunctionResult, IndexedStringHit, StringXref } from '../types/elf';
import type { WorkerRequest, WorkerResponse } from '../types/worker';
import {
  analyzeGoFile,
  disasmGoBatch,
  disasmGoFunction,
  indexGoStrings,
  unloadGoFile,
} from '../../go/pipeline';
import {
  analyzeNativeFile,
  disasmNativeBatch,
  disasmNativeFunction,
  indexNativeStrings,
  unloadNativeFile,
} from '../../native/pipeline';

type ProgressFn = (stage: string, percent: number) => void;

interface PipelineAdapter {
  analyze: (fileId: string, fileName: string, buffer: ArrayBuffer, onProgress: ProgressFn) => Promise<BaseAnalysisSummary>;
  disasmFunction: (fileId: string, symbolAddress: number, maxInstructions?: number) => Promise<DisasmFunctionResult>;
  disasmBatch: (
    fileId: string,
    addresses: number[],
    maxInstructionsPerFunc: number | undefined,
    maxTotalInstructions: number | undefined,
    onProgress: ProgressFn,
  ) => Promise<{ results: DisasmFunctionResult[]; allStringsXref: StringXref[] }>;
  indexStrings: (fileId: string, query?: string, limit?: number) => IndexedStringHit[];
  unload: (fileId: string) => void;
}

const PIPELINES: Record<AnalysisMode, PipelineAdapter> = {
  go: {
    analyze: analyzeGoFile,
    disasmFunction: disasmGoFunction,
    disasmBatch: disasmGoBatch,
    indexStrings: indexGoStrings,
    unload: unloadGoFile,
  },
  native: {
    analyze: analyzeNativeFile,
    disasmFunction: disasmNativeFunction,
    disasmBatch: disasmNativeBatch,
    indexStrings: indexNativeStrings,
    unload: unloadNativeFile,
  },
};

function post(msg: WorkerResponse): void {
  self.postMessage(msg);
}

self.addEventListener('message', async (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;
  if (!req || !req.type) return;

  const pipeline = PIPELINES[req.mode];
  if (!pipeline) {
    post({
      type: 'ERROR',
      requestId: req.requestId,
      fileId: req.fileId,
      error: `Mode pipeline tidak dikenal: ${String(req.mode)}`,
    });
    return;
  }

  const onProgress: ProgressFn = (stage, percent) => {
    post({
      type: 'PROGRESS',
      requestId: req.requestId,
      fileId: req.fileId,
      stage,
      percent,
    });
  };

  try {
    if (req.type === 'ANALYZE_FILE') {
      const summary = await pipeline.analyze(req.fileId, req.fileName, req.buffer, onProgress);
      post({
        type: 'ANALYZE_DONE',
        mode: req.mode,
        requestId: req.requestId,
        fileId: req.fileId,
        summary,
      });
      return;
    }

    if (req.type === 'DISASM_FUNCTION') {
      const result = await pipeline.disasmFunction(
        req.fileId,
        req.symbolAddress,
        req.maxInstructions,
      );
      post({
        type: 'DISASM_DONE',
        mode: req.mode,
        requestId: req.requestId,
        fileId: req.fileId,
        result,
      });
      return;
    }

    if (req.type === 'DISASM_BATCH') {
      const { results, allStringsXref } = await pipeline.disasmBatch(
        req.fileId,
        req.addresses,
        req.maxInstructionsPerFunc,
        req.maxTotalInstructions,
        onProgress,
      );
      post({
        type: 'DISASM_BATCH_DONE',
        mode: req.mode,
        requestId: req.requestId,
        fileId: req.fileId,
        results,
        allStringsXref,
      });
      return;
    }

    if (req.type === 'INDEX_STRINGS') {
      const hits = pipeline.indexStrings(req.fileId, req.query, req.limit);
      post({
        type: 'STRINGS_INDEX_DONE',
        mode: req.mode,
        requestId: req.requestId,
        fileId: req.fileId,
        hits,
      });
      return;
    }

    if (req.type === 'UNLOAD_FILE') {
      pipeline.unload(req.fileId);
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
