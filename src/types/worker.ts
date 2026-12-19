import type {
  AnalysisSummary,
  DisasmFunctionResult,
  StringXref,
  StringXrefGroupEntry,
  UnifiedSymbol,
} from './elf';

export type WorkerRequest =
  | {
      type: 'ANALYZE_FILE';
      requestId: string;
      fileId: string;
      fileName: string;
      buffer: ArrayBuffer;
    }
  | {
      type: 'DISASM_FUNCTION';
      requestId: string;
      fileId: string;
      symbolAddress: number;
      maxInstructions?: number;
    }
  | {
      type: 'DISASM_BATCH';
      requestId: string;
      fileId: string;
      addresses: number[];
      maxInstructionsPerFunc?: number;
      maxTotalInstructions?: number;
    }
  | {
      type: 'INDEX_STRINGS';
      requestId: string;
      fileId: string;
      query?: string;
      limit?: number;
    }
  | {
      type: 'UNLOAD_FILE';
      requestId: string;
      fileId: string;
    };

export interface IndexedStringHit {
  address: number;
  value: string;
  section: string;
  encoding: 'ascii' | 'utf8';
  pkgGroup?: string;
  xref?: StringXrefGroupEntry;
}

export type WorkerResponse =
  | {
      type: 'PROGRESS';
      requestId: string;
      fileId: string;
      stage: string;
      percent: number;
    }
  | {
      type: 'ANALYZE_DONE';
      requestId: string;
      fileId: string;
      summary: AnalysisSummary;
    }
  | {
      type: 'DISASM_DONE';
      requestId: string;
      fileId: string;
      result: DisasmFunctionResult;
    }
  | {
      type: 'DISASM_BATCH_DONE';
      requestId: string;
      fileId: string;
      results: DisasmFunctionResult[];
      allStringsXref: StringXref[];
    }
  | {
      type: 'STRINGS_INDEX_DONE';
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

export interface SearchFilterState {
  query: string;
  pkg: string;
  source: string;
  crossFile: boolean;
}

export type SymbolSortField = 'address' | 'size' | 'name' | 'pkg';

export type WorkspaceTab =
  | 'overview'
  | 'packages'
  | 'disasm'
  | 'strings'
  | 'symbolize';

export interface ActiveFileState {
  fileId: string;
  fileName: string;
  summary: AnalysisSummary;
  selectedPkg: string | null;
  selectedSymbol: UnifiedSymbol | null;
  lastDisasm: DisasmFunctionResult | null;
  disasmCache: Map<number, DisasmFunctionResult>;
  stringHits: IndexedStringHit[];
  filter: SearchFilterState;
  /** Number of dependency modules currently shown in the overview (default 60). */
  depsShown?: number;
}
