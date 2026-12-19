export type SymbolSource =
  | 'gopclntab'
  | 'dynsym'
  | 'plt'
  | 'unwind'
  | 'bl-target';

export interface ElfHeaderInfo {
  isValid: boolean;
  is64Bit: boolean;
  littleEndian: boolean;
  eiClass: string;
  eiData: string;
  eiOsAbi: number;
  eType: number;
  eTypeName: string;
  eMachine: number;
  eMachineName: string;
  eVersion: number;
  eEntry: number;
  ePhoff: number;
  eShoff: number;
  eFlags: number;
  eEhsize: number;
  ePhentsize: number;
  ePhnum: number;
  eShentsize: number;
  eShnum: number;
  eShstrndx: number;
  fileSize: number;
  sha256: string;
  dtNeeded: string[];
  soname: string | null;
}

export interface ElfSection {
  index: number;
  name: string;
  type: number;
  flags: number;
  addr: number;
  offset: number;
  size: number;
  link: number;
  info: number;
  addralign: number;
  entsize: number;
}

export interface ElfProgramHeader {
  index: number;
  type: number;
  flags: number;
  offset: number;
  vaddr: number;
  paddr: number;
  filesz: number;
  memsz: number;
  align: number;
}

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

export interface UnifiedSymbol {
  address: number;
  endAddress: number;
  size: number;
  insnCount: number;
  fullName: string;
  pkgName: string;
  funcName: string;
  source: SymbolSource;
  sources: SymbolSource[];
  sourceFile: string;
  lineStart: number;
  lineEnd: number;
}

export interface PackageFileInfo {
  path: string;
  functions: number;
}

export interface PackageGroup {
  name: string;
  startAddress: number;
  endAddress: number;
  totalSize: number;
  funcCount: number;
  insnCount: number;
  files: PackageFileInfo[];
  symbols: UnifiedSymbol[];
}

export interface StringXref {
  address: number;
  value: string;
  encoding: 'ascii' | 'utf8' | 'hex';
  section: string;
  fromFunc: string;
  fromAddr: number;
  fromFile?: string;
  truncated?: boolean;
  raw?: boolean;
}

export interface StringXrefGroupEntry {
  string: string;
  addr: number;
  section: string;
  pkgGroup: string;
  truncated?: boolean;
  raw?: boolean;
  functions: Array<{ file: string; name: string; addr: number }>;
  instructions: Array<{ func: string; pc: number }>;
}

export interface CallGraphRef {
  addr: number;
  name: string;
  pkg: string;
  file: string;
}

export interface CallGraphSummary {
  nodeCount: number;
  edgeCount: number;
  callers: Record<number, number[]>;
  callees: Record<number, number[]>;
}

export interface DisasmInstruction {
  address: number;
  bytesHex: string;
  mnemonic: string;
  opStr: string;
  annotation: string;
  targetAddr?: number;
  targetSymbol?: string;
  refStringAddr?: number;
  refString?: string;
  refEncoding?: 'ascii' | 'utf8' | 'hex';
  engine: 'capstone' | 'fallback';
}

export interface DisasmFunctionResult {
  fileId: string;
  symbolAddress: number;
  symbolName: string;
  pkgName: string;
  sourceFile: string;
  lineStart: number;
  lineEnd: number;
  endAddress: number;
  size: number;
  insnCount: number;
  engine: 'capstone' | 'fallback';
  instructions: DisasmInstruction[];
  stringsXref: StringXref[];
  callers: CallGraphRef[];
  callees: CallGraphRef[];
  warnings: string[];
}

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
  /** name@lib (atau name bila library tidak diketahui). */
  label: string;
  symbolIndex: number;
  gotAddr: number;
  pltAddr: number;
  /** Jumlah bl/b ke stub PLT pada rentang yang dipindai fase 1 (batas scan xref berlaku). */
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

export interface ElfDynamicInfo {
  found: boolean;
  source: 'dynamic-segment' | 'section-headers' | 'none';
  soname: string | null;
  needed: string[];
  buildId: string;
  android: AndroidIdent | null;
  abi: string;
  relocCount: number;
  relocBySection: Record<string, number>;
  usedApackedRelocs: boolean;
  relocations: RelocationTable;
  /** Nama dynsym per indeks (untuk relocations.csv). */
  symNames: string[];
  imports: ImportEntry[];
  exports: ExportEntry[];
  pltStubCount: number;
  warnings: string[];
}

export interface AnalysisSummary {
  fileId: string;
  fileName: string;
  fileSize: number;
  header: ElfHeaderInfo;
  sections: ElfSection[];
  programHeaders: ElfProgramHeader[];
  buildInfo: GoBuildInfo;
  gopclntab: GopclntabMeta;
  symbols: UnifiedSymbol[];
  packages: PackageGroup[];
  sourceCounts: Record<SymbolSource, number>;
  callGraph: CallGraphSummary;
  stringXrefGroups: StringXrefGroupEntry[];
  elapsedMs: number;
  warnings: string[];
  disasmEngine: 'capstone' | 'fallback' | 'pending';
  stringsCount: number;
  dynamic: ElfDynamicInfo;
}

export interface ParsedElfContext {
  fileId: string;
  fileName: string;
  bytes: Uint8Array;
  summary: AnalysisSummary;
  symbolByAddr: Map<number, UnifiedSymbol>;
  sectionByName: Map<string, ElfSection>;
}

export interface CrossFileSearchResult {
  fileId: string;
  fileName: string;
  symbol: UnifiedSymbol;
  matchType: 'name' | 'pkg' | 'address' | 'string';
  matchSnippet?: string;
}
