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


export interface GoStructField {
  name: string;
  typName: string;
  typOffset: number;
  offset: number;
  tag: string;
  jsonTag: string;
  isStructRef: boolean;
}

export interface GoStructType {
  name: string;
  fullName: string;
  pkgPath: string;
  size: number;
  typeOffset: number;
  hasJsonTag: boolean;
  fields: GoStructField[];
}

export interface GoModuledataCandidateDiag {
  va: number;
  slotsScanned: number;
  typesPairs: number;
  syntheticPairs: number;
  sliceExamined: number;
  sliceSizeOk: number;
  sliceTypeOk: number;
  accepted: boolean;
  rejections: string[];
}

export interface GoTypeEnumStats {
  typelinksPtr: number;
  typelinksLen: number;
  typelinksCap: number;
  typelinkProcessed: number;
  typelinkValid: number;
  typelinkStructKind: number;
  typelinkFailures: Record<string, number>;
  traversalVisited: number;
  traversalValid: number;
  traversalStructKinds: number;
  traversalStructs: number;
  traversalTruncated: boolean;
  traversalFailures: Record<string, number>;
  linearScanned: number;
  linearCandidates: number;
  linearStructKinds: number;
  linearStructs: number;
}

export interface GoTypesDiagnostics {
  pcHeaderFound: boolean;
  pcHeaderVaddr: number;
  pcHeaderMagic: string;
  pcHeaderFormat: string;
  pcHeaderCandidates: number;
  pieRelocCount: number;
  relocSource: string;
  goVersion: string;
  goVersionSource: string;
  moduledataCandidates: number;
  moduledataDetails: GoModuledataCandidateDiag[];
  moduledataVaddr: number;
  moduledataLayout: string;
  typesVaddr: number;
  etypesVaddr: number;
  typelinksVaddr: number;
  typelinkEntries: number;
  typesVisited: number;
  structsRecovered: number;
  fieldsRejected: number;
  recoveryMethod: string;
  lastRejection: string;
  typeStats?: GoTypeEnumStats;
  steps: string[];
}

export interface GoTypesParseResult {
  found: boolean;
  structs: GoStructType[];
  typelinkCount: number;
  warning?: string;
  error?: string;
  diagnostics?: GoTypesDiagnostics;
}

export interface GoFuncSignatureParam {
  name: string;
  typ: string;
}

export interface GoFuncSignature {
  func: string;
  pkg: string;
  addr: number;
  argsSize: number;
  params: GoFuncSignatureParam[];
  returns: Array<{ typ: string }>;
  relatedTypes: string[];
}

export interface GoConstantEntry {
  value: string;
  hex: string;
  pc: number;
  reg: string;
}

export interface GoAnalysisSummary extends BaseAnalysisSummary {
  mode: 'go';
  buildInfo: GoBuildInfo;
  gopclntab: GopclntabMeta;
  packages: GoPackageGroup[];
  sourceCounts: Record<SymbolSource, number>;
  isHybrid: boolean;
  goTypesCount: number;
  goTypes: GoTypesParseResult;
  goSignatures: GoFuncSignature[];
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
