import type { RawStringEntry } from './parsers/rawStrings';
import type { SymbolClassificationCounts } from './parsers/symbolClassifier';
import type {
  BaseAnalysisSummary,
  DisasmFunctionResult,
  IndexedStringHit,
  SearchFilterState,
  UnifiedSymbol,
} from '../core/types/elf';

/** Relokasi dalam bentuk struct-of-arrays (hemat memori untuk jutaan entri APS2). */
export interface RelocationTable {
  count: number;
  offset: Float64Array;
  type: Uint16Array;
  symbolIndex: Uint32Array;
  addend: Float64Array;
  /** Alamat target ter-resolve (RELATIVE = addend; lainnya = nilai simbol + addend; 0 bila impor/tak terdefinisi). */
  targetVaddr: Float64Array;
  /** Indeks ke RELOC_SECTION_NAMES. */
  section: Uint8Array;
}

export interface ImportEntry {
  name: string;
  version: string;
  library: string;
  libSource: 'verneed' | 'heuristic' | 'none';
  label: string;
  symbolIndex: number;
  gotAddr: number;
  pltAddr: number;
  callSites: number;
  binding: string;
  type: string;
}

export interface ExportEntry {
  name: string;
  address: number;
  size: number;
  binding: string;
  visibility: string;
  type: string;
  version: string;
}

export interface AndroidIdent {
  apiLevel: number;
  ndkVersion: string;
  ndkBuild: string;
}

export interface NativeDynamicInfo {
  found: boolean;
  source: 'dynamic-segment' | 'section-headers' | 'none';
  soname: string | null;
  needed: string[];
  neededTagCount: number;
  dynstrResolved: boolean;
  buildId: string;
  android: AndroidIdent | null;
  abi: string;
  relocCount: number;
  relocBySection: Record<string, number>;
  usedApackedRelocs: boolean;
  relocations: RelocationTable;
  symNames: string[];
  imports: ImportEntry[];
  exports: ExportEntry[];
  pltStubCount: number;
  warnings: string[];
}

export type NativeSymbolSource = 'dynsym' | 'symtab' | 'plt' | 'unwind' | 'bl-target';

export interface NativeAnalysisSummary extends BaseAnalysisSummary {
  mode: 'native';
  dynamic: NativeDynamicInfo;
  sourceCounts: Record<NativeSymbolSource, number>;
  rawStrings: RawStringEntry[];
  rawStringsTotalFound: number;
  classificationCounts?: SymbolClassificationCounts;
}

export interface NativeActiveFileState {
  fileId: string;
  fileName: string;
  summary: NativeAnalysisSummary;
  selectedSymbol: UnifiedSymbol | null;
  lastDisasm: DisasmFunctionResult | null;
  disasmCache: Map<number, DisasmFunctionResult>;
  stringHits: IndexedStringHit[];
  filter: SearchFilterState;
}

export type FindInFileMode = 'text' | 'hex' | 'regex';

export type NativeTab =
  | 'overview'
  | 'impexp'
  | 'symbols'
  | 'strings'
  | 'log'
  | 'export';
