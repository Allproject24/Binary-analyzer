export type AnalysisMode = 'go' | 'native';

export type SymbolSource =
  | 'gopclntab'
  | 'dynsym'
  | 'symtab'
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

export type SymbolKind = 'FUNC' | 'DATA' | 'IMPOR' | 'META' | 'INVALID_FUNC';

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
  /** Optional ELF metadata & classification populated by Native mode. */
  elfType?: number;
  elfTypeName?: string;
  elfBind?: string;
  elfVisibility?: string;
  shndx?: number;
  kind?: SymbolKind;
  kindReason?: string;
  sectionName?: string;
  sectionFlags?: string;
  fileOffset?: number;
  demangledHint?: string;
  preview?: string;
  previewIsAscii?: boolean;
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

export interface IndexedStringHit {
  address: number;
  value: string;
  section: string;
  encoding: 'ascii' | 'utf8';
  pkgGroup?: string;
  xref?: StringXrefGroupEntry;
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
  targetTag?: string;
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

export interface CrossFileSearchResult {
  fileId: string;
  fileName: string;
  symbol: UnifiedSymbol;
  matchType: 'name' | 'pkg' | 'address' | 'string';
  matchSnippet?: string;
}

export interface SearchFilterState {
  query: string;
  pkg: string;
  source: string;
  kind?: string;
  crossFile: boolean;
}

export type SymbolSortField = 'address' | 'size' | 'name' | 'pkg';

export interface SymbolizeHit {
  address: number;
  symbol: UnifiedSymbol | null;
  offset: number;
}

export interface BaseAnalysisSummary {
  fileId: string;
  fileName: string;
  fileSize: number;
  header: ElfHeaderInfo;
  sections: ElfSection[];
  programHeaders: ElfProgramHeader[];
  symbols: UnifiedSymbol[];
  callGraph: CallGraphSummary;
  stringXrefGroups: StringXrefGroupEntry[];
  elapsedMs: number;
  warnings: string[];
  disasmEngine: 'capstone' | 'fallback' | 'pending';
  stringsCount: number;
}
