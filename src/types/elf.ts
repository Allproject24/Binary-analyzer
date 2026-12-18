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
