import type {
  BaseAnalysisSummary,
  DisasmFunctionResult,
  IndexedStringHit,
  SearchFilterState,
  SymbolSource,
  UnifiedSymbol,
} from '../core/types/elf';

export interface GoModuleDep {
  kind: 'path' | 'mod' | 'dep' | 'replace' | 'build';
  path: string;
  version: string;
  sum: string;
  replacePath?: string;
  replaceVersion?: string;
}

export interface GoBuildInfo {
  found: boolean;
  sectionName: string | null;
  goVersion: string;
  mainPath: string;
  mainVersion: string;
  buildMode: string;
  tags: string;
  cgoEnabled: string;
  goos: string;
  goarch: string;
  goarm64: string;
  compiler: string;
  vcs: string;
  vcsRevision: string;
  settings: Record<string, string>;
  modules: GoModuleDep[];
  rawModInfo: string;
}

export interface GopclntabMeta {
  found: boolean;
  source: 'section' | 'magic-scan' | 'none';
  offset: number;
  size: number;
  magic: string;
  goFormat: 'go1.18-1.19' | 'go1.20+' | 'unknown';
  minLC: number;
  ptrSize: number;
  nfunc: number;
  nfiles: number;
  textStart: number;
  funcnameOffset: number;
  cuOffset: number;
  filetabOffset: number;
  pctabOffset: number;
  pclnOffset: number;
  functionsWithSourceInfo: number;
}

export interface GoPackageFileInfo {
  path: string;
  functions: number;
}

export interface GoPackageGroup {
  name: string;
  startAddress: number;
  endAddress: number;
  totalSize: number;
  funcCount: number;
  insnCount: number;
  files: GoPackageFileInfo[];
  symbols: UnifiedSymbol[];
}

export interface GoAnalysisSummary extends BaseAnalysisSummary {
  mode: 'go';
  buildInfo: GoBuildInfo;
  gopclntab: GopclntabMeta;
  packages: GoPackageGroup[];
  sourceCounts: Record<SymbolSource, number>;
  isHybrid: boolean;
  goTypesCount: number;
}

export interface GoActiveFileState {
  fileId: string;
  fileName: string;
  summary: GoAnalysisSummary;
  selectedPkg: string | null;
  selectedSymbol: UnifiedSymbol | null;
  lastDisasm: DisasmFunctionResult | null;
  disasmCache: Map<number, DisasmFunctionResult>;
  stringHits: IndexedStringHit[];
  filter: SearchFilterState;
  depsShown?: number;
}

export type GoTab =
  | 'overview'
  | 'packages'
  | 'symbols'
  | 'types'
  | 'strings'
  | 'log'
  | 'export';
