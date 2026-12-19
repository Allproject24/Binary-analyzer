import type {
  AnalysisMode,
  BaseAnalysisSummary,
  DisasmFunctionResult,
  IndexedStringHit,
  StringXref,
} from './elf';

export type WorkerRequest =
  | {
      type: 'ANALYZE_FILE';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      fileName: string;
      buffer: ArrayBuffer;
    }
  | {
      type: 'DISASM_FUNCTION';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      symbolAddress: number;
      maxInstructions?: number;
    }
  | {
      type: 'DISASM_BATCH';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      addresses: number[];
      maxInstructionsPerFunc?: number;
      maxTotalInstructions?: number;
    }
  | {
      type: 'INDEX_STRINGS';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      query?: string;
      limit?: number;
    }
  | {
      type: 'UNLOAD_FILE';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
    };

export type WorkerResponse<TSummary extends BaseAnalysisSummary = BaseAnalysisSummary> =
  | {
      type: 'PROGRESS';
      requestId: string;
      fileId: string;
      stage: string;
      percent: number;
    }
  | {
      type: 'ANALYZE_DONE';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      summary: TSummary;
    }
  | {
      type: 'DISASM_DONE';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      result: DisasmFunctionResult;
    }
  | {
      type: 'DISASM_BATCH_DONE';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      results: DisasmFunctionResult[];
      allStringsXref: StringXref[];
    }
  | {
      type: 'STRINGS_INDEX_DONE';
      mode: AnalysisMode;
      requestId: string;
      fileId: string;
      hits: IndexedStringHit[];
    }
  | {
      type: 'ERROR';
      requestId: string;
      fileId: string;
      error: string;
    };

export interface ExportProgressCallback {
  (stage: string, percent: number): void;
}
