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
  argsSize: number | null;
  params: GoFuncSignatureParam[] | null;
  returns: Array<{ typ: string }> | null;
  relatedTypes: string[];
  source?: string;
  reason?: string;
}

export interface GoConstantEntry {
  value: string;
  hex: string;
  pc: number;
  reg: string;
  kind?: 'movz_movk' | 'imm' | 'cmp_imm' | 'adrp_add' | 'literal_pool';
  insn?: string;
}

export interface GoCgoJniExport {
  name: string;
  addr: number;
  size: number;
  kind: 'jni' | 'cgo' | 'export';
}

export interface GoCgoJniInfo {
  hasJniOnLoad: boolean;
  hasJniOnUnload: boolean;
  hasJavaExports: boolean;
  hasCgoExports: boolean;
  jniSymbols: GoCgoJniExport[];
  cgoExports: GoCgoJniExport[];
  note: string;
}

export interface GoDataSectionInfo {
  name: string;
  vaddr: number;
  size: number;
  offset: number;
  flags: number;
}

export interface GoSliceDerefInfo {
  ptr: number;
  len: number;
  cap: number;
  dereferencedSize: number;
  dereferencedHex: string;
  asciiPreview?: string;
  depth?: number;
  truncated: boolean;
  note: string;
}

export interface GoSliceDiagSample {
  addr: number;
  word0: string;
  word1: string;
  word2: string;
  reason: string;
}

export interface GoSliceDiagnostics {
  symbolsInspected: number;
  alignedCandidates: number;
  patternMatched: number;
  rejections: Record<string, number>;
  samples: GoSliceDiagSample[];
}

export interface GoGlobalDataWindow {
  name: string;
  vaddr: number;
  size: number;
  section: string;
  windowSize: number;
  truncated: boolean;
  hexPreview: string;
  asciiPreview: string;
  referencedBy?: string[];
  slice?: GoSliceDerefInfo;
  dereferencedHex?: string;
  dereferencedPtr?: number;
  dereferencedNote?: string;
  word0?: string;
  word1?: string;
  word2?: string;
}

export interface GoStaticDataSummary {
  sections: GoDataSectionInfo[];
  symbols: GoGlobalDataWindow[];
  symbolWindows: GoGlobalDataWindow[];
  sliceDerefsCount: number;
  largeArraysCount: number;
  pointerDerefsCount: number;
  validationFailures: Record<string, number>;
  sliceDiagnostics?: GoSliceDiagnostics;
  note?: string;
  warning?: string;
}

export interface GoDisasmTierStats {
  tier1aEligible: number;
  tier1aDisassembled: number;
  tier1aTruncated: number;
  tier1aInsns: number;
  tier1bEligible: number;
  tier1bDisassembled: number;
  tier1bTruncated: number;
  tier1bInsns: number;
  tier1Eligible: number;
  tier1Disassembled: number;
  tier1Truncated: number;
  tier1Insns: number;
  tier2Eligible: number;
  tier2Disassembled: number;
  tier2Truncated: number;
  tier2Insns: number;
  tier3Eligible: number;
  tier3Disassembled: number;
  tier3Truncated: number;
  tier3Insns: number;
  totalBudgetInsns: number;
  tierHitLimit: string | null;
}

export interface GoItabEntry {
  addr: number;
  interfaceName: string;
  concreteType: string;
  hash: string;
  methodCount: number;
  source?: 'runtime.itabTable' | 'moduledata.itablinks' | 'structural-scan';
}

export interface GoNonStructType {
  name: string;
  fullName: string;
  pkgPath: string;
  kind: string;
  size: number;
  typeOffset: number;
  detail: string;
}

export interface GoItabSourceStats {
  itabTableFound: number;
  itabTableReason: string;
  itablinksFound: number;
  itablinksReason: string;
  structuralScanFound: number;
  structuralScanReason: string;
}

export interface GoItabAndExtrasResult {
  itabs: GoItabEntry[];
  nonStructTypes: GoNonStructType[];
  itabAvailable: boolean;
  truncated: boolean;
  limit: number;
  totalFound: number;
  sourceStats?: GoItabSourceStats;
  warning?: string;
}

export interface GoAnalysisSummary extends BaseAnalysisSummary {
  mode: 'go';
  buildInfo: GoBuildInfo;
  gopclntab: GopclntabMeta;
  packages: GoPackageGroup[];
  sourceCounts: Record<SymbolSource, number>;
  isHybrid: boolean;
  dedupedDuplicates: number;
  goTypesCount: number;
  goTypes: GoTypesParseResult;
  goSignatures: GoFuncSignature[];
  signaturesCauseBreakdown: Record<string, number>;
  cgoJni: GoCgoJniInfo;
  staticData: GoStaticDataSummary;
  itabExtras: GoItabAndExtrasResult;
  optionalNotes: string[];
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
