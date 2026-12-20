import type { DisasmFunctionResult, StringXrefGroupEntry, UnifiedSymbol } from '../../core/types/elf';
import { extractNativeConstants, makeLiteralReader } from '../disasm/nativeConstants';
import { formatHex } from '../../core/ui/format';
import { relocTypeName } from '../parsers/dynamicInfo';
import {
  detectAlgorithmKeywords,
  detectHeaderVersionStrings,
  type RawStringEntry,
} from '../parsers/rawStrings';
import type { NativeAnalysisSummary } from '../types';

const BYTES_FROM_ADDR_LEN = 64;
const BYTES_AFTER_LEN = 32;
const BYTES_BEFORE_LEN = 16;
const MAX_FUNCTIONS = 2000;
const MAX_OTHER_STRINGS = 500;

const IMPORT_CATEGORY_RULES: ReadonlyArray<{
  key: 'crypto' | 'json' | 'file_io' | 'memory';
  regex: RegExp;
}> = [
  {
    key: 'crypto',
    regex: /^(EVP_|argon2|chacha|aes|sodium_|mbedtls_|crypto_|SHA|MD5|HMAC|RAND_)/i,
  },
  {
    key: 'json',
    regex: /(json|cJSON)/i,
  },
  {
    key: 'file_io',
    regex: /^(fopen|open|read|write|mmap|fread|fwrite|fclose)$/i,
  },
  {
    key: 'memory',
    regex: /^(malloc|free|calloc|realloc|mmap|munmap)$/i,
  },
];

export function classifyImportCategory(name: string): 'crypto' | 'json' | 'file_io' | 'memory' | 'other' {
  for (const rule of IMPORT_CATEGORY_RULES) {
    if (rule.regex.test(name)) return rule.key;
  }
  return 'other';
}

function bytesSliceToHex(bytes: Uint8Array, start: number, end: number): string {
  const s = Math.max(0, start);
  const e = Math.min(bytes.length, end);
  if (e <= s) return '';
  const parts: string[] = [];
  for (let i = s; i < e; i++) {
    parts.push(bytes[i].toString(16).padStart(2, '0').toUpperCase());
  }
  return parts.join(' ');
}

function extractByteWindows(
  rawBytes: Uint8Array | null,
  offset: number,
  length: number,
  warnings: string[],
  label: string,
): { bytesFromAddrHex: string; bytesAfterHex: string; bytesBeforeHex: string } {
  if (!rawBytes || rawBytes.length === 0 || offset < 0 || offset >= rawBytes.length) {
    return { bytesFromAddrHex: '', bytesAfterHex: '', bytesBeforeHex: '' };
  }

  const fromEnd = offset + BYTES_FROM_ADDR_LEN;
  if (fromEnd > rawBytes.length) {
    warnings.push(`bytesFromAddrHex di-clamp pada batas file untuk ${label} (offset ${formatHex(offset)}).`);
  }
  const afterStart = offset + Math.max(0, length) + 1;
  const afterEnd = afterStart + BYTES_AFTER_LEN;
  if (afterStart < rawBytes.length && afterEnd > rawBytes.length) {
    warnings.push(`bytesAfterHex di-clamp pada batas file untuk ${label} (offset ${formatHex(offset)}).`);
  }
  const beforeStart = offset - BYTES_BEFORE_LEN;
  if (beforeStart < 0) {
    warnings.push(`bytesBeforeHex di-clamp pada awal file untuk ${label} (offset ${formatHex(offset)}).`);
  }

  return {
    bytesFromAddrHex: bytesSliceToHex(rawBytes, offset, fromEnd),
    bytesAfterHex: afterStart < rawBytes.length ? bytesSliceToHex(rawBytes, afterStart, afterEnd) : '',
    bytesBeforeHex: bytesSliceToHex(rawBytes, Math.max(0, beforeStart), offset),
  };
}

export interface MappedStringItem {
  addr: string;
  offset: string;
  length: number;
  text: string;
  bytesFromAddrHex: string;
  bytesAfterHex: string;
  bytesBeforeHex: string;
  neighbors: {
    before: Array<{ addr: string; offset: string; text: string }>;
    after: Array<{ addr: string; offset: string; text: string }>;
  };
  xrefFunction: string;
}

export interface MappedAnalysisJson {
  file: {
    name: string | null;
    size: number;
    sha256: string | null;
    soname: string | null;
    buildId: string | null;
    ndk: { version: string; build: string; apiLevel: number } | null;
    abi: string | null;
    eMachine: string | null;
    type: string | null;
  };
  algorithms: {
    detected: Array<{
      name: string;
      category: string;
      stringAddr: string;
      stringText: string;
    }>;
    byCategory: {
      cipher: string[];
      kdf: string[];
      hash: string[];
      asym: string[];
    };
  };
  headers: Array<{ text: string; addr: string }>;
  imports: {
    byCategory: {
      crypto: Array<{
        name: string;
        library: string;
        gotAddr: string;
        pltAddr: string;
        callSites: number[];
      }>;
      json: Array<{
        name: string;
        library: string;
        gotAddr: string;
        pltAddr: string;
        callSites: number[];
      }>;
      file_io: Array<{
        name: string;
        library: string;
        gotAddr: string;
        pltAddr: string;
        callSites: number[];
      }>;
      memory: Array<{
        name: string;
        library: string;
        gotAddr: string;
        pltAddr: string;
        callSites: number[];
      }>;
      other: Array<{
        name: string;
        library: string;
        gotAddr: string;
        pltAddr: string;
        callSites: number[];
      }>;
    };
  };
  exports: Array<{
    name: string;
    addr: string;
    size: number;
    binding: string;
    visibility: string;
    type: string;
  }>;
  strings: {
    crypto: MappedStringItem[];
    header: MappedStringItem[];
    other: MappedStringItem[];
  };
  functions: Array<{
    addr: string;
    name: string;
    size: number;
    insnCount: number;
    refStrings: Array<{ addr: string; text: string }>;
    callees: string[];
    callers: string[];
    constants?: Array<{
      value: string;
      hex: string;
      pc: string;
      reg: string;
      kind?: string;
      note?: string;
      occurrences?: number;
      func: string;
    }>;
  }>;
  relocations: {
    total: number;
    byType: Record<string, number>;
  };
  dataSymbols?: Array<{
    name: string;
    demangledHint: string | null;
    elfType: string;
    section: string;
    addr: string;
    offset: string | null;
    size: number;
    preview: string;
  }>;
  classificationCounts?: {
    func: number;
    data: number;
    impor: number;
    meta: number;
    invalidFunc: number;
    sttFuncCount: number;
    dataSkippedDisasm: number;
    fallbackRejected: number;
  };
  warnings: string[];
}

export const CRYPTO_STRING_RE =
  /AES|ChaCha|Salsa|Blowfish|Twofish|RC4|HKDF|PBKDF2|argon2|scrypt|bcrypt|SHA[-_]?(?:1|256|384|512|3)|keccak|blake[23]|HMAC|poly1305|MD5|ed25519|x25519|curve25519|RSA|ECDSA|ECDH|secp256|javax\/crypto|java\/security|SecretKeySpec|GCMParameterSpec|IvParameterSpec|MessageDigest|SecureRandom|updateAAD|\bCipher\b/i;

export function buildMappedAnalysis(
  summary: NativeAnalysisSummary,
  rawBytes: Uint8Array | null,
  disasmByAddr?: Map<number, DisasmFunctionResult>,
): MappedAnalysisJson {
  const warnings: string[] = [...summary.warnings];
  const d = summary.dynamic;

  if (!rawBytes) {
    warnings.push('Buffer byte mentah tidak tersedia saat ekspor; kolom bytesFromAddrHex/bytesAfterHex/bytesBeforeHex dikosongkan.');
  }
  if (!d.soname) warnings.push('SONAME tidak tersedia pada berkas.');
  if (!d.buildId) warnings.push('Build-ID (NT_GNU_BUILD_ID) tidak tersedia.');
  if (!d.android) warnings.push('Metadata Android NDK/API tidak tersedia.');

  // Algorithms
  const rawAlgos = detectAlgorithmKeywords(summary.rawStrings);
  const byAddrRaw = new Map<number, RawStringEntry>();
  const rawIndexByOffset = new Map<number, number>();
  for (let i = 0; i < summary.rawStrings.length; i++) {
    const s = summary.rawStrings[i];
    rawIndexByOffset.set(s.offset, i);
    if (s.addr > 0 && !byAddrRaw.has(s.addr)) byAddrRaw.set(s.addr, s);
  }

  const byCategory = {
    cipher: [] as string[],
    kdf: [] as string[],
    hash: [] as string[],
    asym: [] as string[],
  };
  const detectedAlgos = rawAlgos.map((a) => {
    const key = a.category.toLowerCase() as keyof typeof byCategory;
    if (byCategory[key] && !byCategory[key].includes(a.name)) {
      byCategory[key].push(a.name);
    }
    const sample = byAddrRaw.get(a.sampleAddr) ?? summary.rawStrings[rawIndexByOffset.get(a.sampleOffset) ?? -1];
    return {
      name: a.name,
      category: a.category,
      stringAddr: a.sampleAddr > 0 ? formatHex(a.sampleAddr) : formatHex(a.sampleOffset),
      stringText: sample ? sample.text.slice(0, 120) : '',
    };
  });

  // Headers / versions
  const headerHits = detectHeaderVersionStrings(summary.rawStrings, 100);
  const headerOffsetSet = new Set(headerHits.map((h) => h.offset));
  const headers = headerHits.map((h) => ({
    text: h.text,
    addr: h.addr > 0 ? formatHex(h.addr) : formatHex(h.offset),
  }));

  // Imports by category
  const importsByCat: MappedAnalysisJson['imports']['byCategory'] = {
    crypto: [],
    json: [],
    file_io: [],
    memory: [],
    other: [],
  };
  for (const imp of d.imports) {
    const cat = classifyImportCategory(imp.name);
    importsByCat[cat].push({
      name: imp.name,
      library: imp.library || '',
      gotAddr: imp.gotAddr ? formatHex(imp.gotAddr) : '',
      pltAddr: imp.pltAddr ? formatHex(imp.pltAddr) : '',
      callSites: imp.callSites > 0 ? [imp.callSites] : [],
    });
  }

  // Exports
  const exportsList = d.exports.map((e) => ({
    name: e.name,
    addr: e.address > 0 ? formatHex(e.address) : '',
    size: e.size,
    binding: e.binding,
    visibility: e.visibility,
    type: e.type,
  }));

  // Xref maps
  const xrefByAddr = new Map<number, StringXrefGroupEntry>();
  const refStringsByFuncAddr = new Map<number, Array<{ addr: string; text: string }>>();
  for (const entry of summary.stringXrefGroups) {
    xrefByAddr.set(entry.addr, entry);
    for (const fn of entry.functions) {
      let arr = refStringsByFuncAddr.get(fn.addr);
      if (!arr) {
        arr = [];
        refStringsByFuncAddr.set(fn.addr, arr);
      }
      arr.push({ addr: formatHex(entry.addr), text: entry.string.slice(0, 120) });
    }
  }

  // Build neighbor helper
  const makeNeighbors = (idx: number) => {
    const before: MappedStringItem['neighbors']['before'] = [];
    const after: MappedStringItem['neighbors']['after'] = [];
    if (idx < 0) return { before, after };
    for (let i = Math.max(0, idx - 3); i < idx; i++) {
      const s = summary.rawStrings[i];
      before.push({
        addr: s.addr > 0 ? formatHex(s.addr) : '',
        offset: formatHex(s.offset),
        text: s.text.slice(0, 120),
      });
    }
    for (let i = idx + 1; i <= Math.min(summary.rawStrings.length - 1, idx + 3); i++) {
      const s = summary.rawStrings[i];
      after.push({
        addr: s.addr > 0 ? formatHex(s.addr) : '',
        offset: formatHex(s.offset),
        text: s.text.slice(0, 120),
      });
    }
    return { before, after };
  };

  let clampCount = 0;
  const clampWarnings: string[] = [];
  const toMappedString = (s: RawStringEntry, idx: number, includeBytes: boolean): MappedStringItem => {
    const xref = s.addr > 0 ? xrefByAddr.get(s.addr) : undefined;
    const xrefFn = xref && xref.functions.length > 0 ? xref.functions.map((f) => f.name).join(', ') : '';
    let win = { bytesFromAddrHex: '', bytesAfterHex: '', bytesBeforeHex: '' };
    if (includeBytes || xrefFn) {
      const prevLen = clampWarnings.length;
      win = extractByteWindows(rawBytes, s.offset, s.length, clampWarnings, s.text.slice(0, 24));
      if (clampWarnings.length > prevLen) clampCount++;
    }
    return {
      addr: s.addr > 0 ? formatHex(s.addr) : '',
      offset: formatHex(s.offset),
      length: s.length,
      text: s.text,
      bytesFromAddrHex: win.bytesFromAddrHex,
      bytesAfterHex: win.bytesAfterHex,
      bytesBeforeHex: win.bytesBeforeHex,
      neighbors: makeNeighbors(idx),
      xrefFunction: xrefFn,
    };
  };

  const cryptoStrings: MappedStringItem[] = [];
  const headerStrings: MappedStringItem[] = [];
  const otherCandidates: Array<{ s: RawStringEntry; idx: number; hasXref: boolean }> = [];

  for (let i = 0; i < summary.rawStrings.length; i++) {
    const s = summary.rawStrings[i];
    const hasXref = s.addr > 0 && xrefByAddr.has(s.addr);
    if (CRYPTO_STRING_RE.test(s.text)) {
      cryptoStrings.push(toMappedString(s, i, true));
    } else if (headerOffsetSet.has(s.offset)) {
      headerStrings.push(toMappedString(s, i, true));
    } else {
      otherCandidates.push({ s, idx: i, hasXref });
    }
  }

  otherCandidates.sort((a, b) => Number(b.hasXref) - Number(a.hasXref) || b.s.length - a.s.length);
  const otherStrings = otherCandidates
    .slice(0, MAX_OTHER_STRINGS)
    .map((item) => toMappedString(item.s, item.idx, item.hasXref));

  if (otherCandidates.length > MAX_OTHER_STRINGS) {
    warnings.push(
      `strings.other dibatasi ke ${MAX_OTHER_STRINGS} sampel dari ${otherCandidates.length} string; daftar lengkap tersedia di 99_raw_strings.json.`,
    );
  }
  if (clampCount > 0) {
    warnings.push(`${clampCount} pembacaan byte di sekitar string di-clamp pada batas file.`);
  }

  // Functions (capped at 2,000 priority functions)
  const validFuncSymbols = summary.symbols.filter((s) => !s.kind || s.kind === 'FUNC');
  const symByAddr = new Map<number, UnifiedSymbol>();
  for (const s of validFuncSymbols) symByAddr.set(s.address, s);

  const rankedFuncs = validFuncSymbols
    .map((sym) => {
      const refStrings = refStringsByFuncAddr.get(sym.address) ?? [];
      const calleeAddrs = summary.callGraph.callees[sym.address] ?? [];
      const callerAddrs = summary.callGraph.callers[sym.address] ?? [];
      const score = refStrings.length * 3 + calleeAddrs.length + callerAddrs.length;
      return { sym, refStrings, calleeAddrs, callerAddrs, score };
    })
    .sort((a, b) => b.score - a.score || b.sym.size - a.sym.size);

  if (rankedFuncs.length > MAX_FUNCTIONS) {
    warnings.push(
      `functions[] di-cap ke ${MAX_FUNCTIONS} fungsi prioritas dari ${rankedFuncs.length} total fungsi.`,
    );
  }

  const literalReader = makeLiteralReader(rawBytes, summary.programHeaders);
  const functions = rankedFuncs.slice(0, MAX_FUNCTIONS).map((item) => ({
    addr: formatHex(item.sym.address),
    name: item.sym.fullName,
    size: item.sym.size,
    insnCount: disasmByAddr?.get(item.sym.address)?.insnCount ?? item.sym.insnCount,
    refStrings: item.refStrings,
    callees: item.calleeAddrs.map((a) => symByAddr.get(a)?.fullName ?? formatHex(a)),
    callers: item.callerAddrs.map((a) => symByAddr.get(a)?.fullName ?? formatHex(a)),
    constants: (() => {
      const dis = disasmByAddr?.get(item.sym.address);
      if (!dis || dis.instructions.length === 0) return [];
      return extractNativeConstants(dis.instructions, { readWord: literalReader, maxItems: 60 }).map((c) => ({
        value: c.value,
        hex: c.hex,
        pc: formatHex(c.pc),
        reg: c.reg,
        kind: c.kind,
        note: c.note,
        occurrences: c.occurrences,
        func: item.sym.fullName,
      }));
    })(),
  }));

  // Relocations summary by type
  const byType: Record<string, number> = {};
  const relTable = d.relocations;
  for (let i = 0; i < relTable.count; i++) {
    const tName = relocTypeName(relTable.type[i]);
    byType[tName] = (byType[tName] ?? 0) + 1;
  }

  return {
    file: {
      name: summary.fileName || null,
      size: summary.fileSize,
      sha256: summary.header.sha256 || null,
      soname: d.soname ?? null,
      buildId: d.buildId || null,
      ndk: d.android
        ? {
            version: d.android.ndkVersion,
            build: d.android.ndkBuild,
            apiLevel: d.android.apiLevel,
          }
        : null,
      abi: d.abi || null,
      eMachine: summary.header.eMachineName || null,
      type: summary.header.eTypeName || null,
    },
    algorithms: {
      detected: detectedAlgos,
      byCategory,
    },
    headers,
    imports: { byCategory: importsByCat },
    exports: exportsList,
    strings: {
      crypto: cryptoStrings,
      header: headerStrings,
      other: otherStrings,
    },
    functions,
    relocations: {
      total: d.relocCount,
      byType,
    },
    dataSymbols: summary.symbols
      .filter((s) => s.kind === 'DATA')
      .map((s) => ({
        name: s.fullName,
        demangledHint: s.demangledHint ?? null,
        elfType: s.elfTypeName ?? 'STT_NOTYPE',
        section: s.sectionName ?? '-',
        addr: formatHex(s.address),
        offset: s.fileOffset !== undefined && s.fileOffset >= 0 ? formatHex(s.fileOffset) : null,
        size: s.size,
        preview: s.preview ?? '',
      })),
    classificationCounts: summary.classificationCounts,
    warnings,
  };
}

export function buildReportMarkdown(analysis: MappedAnalysisJson): string {
  const f = analysis.file;
  const ndkText = f.ndk ? `${f.ndk.version || 'NDK ?'} (API ${f.ndk.apiLevel})` : '-';

  const lines: string[] = [
    `# File Identity`,
    '',
    `- **Nama**: ${f.name ?? '-'}`,
    `- **Ukuran**: ${f.size} byte`,
    `- **SHA-256**: \`${f.sha256 ?? '-'}\``,
    `- **SONAME**: ${f.soname ?? '-'}`,
    `- **Build-ID**: \`${f.buildId ?? '-'}\``,
    `- **NDK / ABI**: ${ndkText} / ${f.abi ?? '-'}`,
    `- **e_machine**: ${f.eMachine ?? '-'}`,
    `- **Type**: ${f.type ?? '-'}`,
    '',
    `# Detected Algorithms`,
    '',
  ];

  const catLabels: Array<[keyof typeof analysis.algorithms.byCategory, string]> = [
    ['cipher', 'Cipher'],
    ['kdf', 'KDF'],
    ['hash', 'Hash/MAC'],
    ['asym', 'Asym'],
  ];
  if (analysis.algorithms.detected.length === 0) {
    lines.push('_Tidak ada keyword algoritma yang terdeteksi dari raw strings._', '');
  } else {
    for (const [key, label] of catLabels) {
      const items = analysis.algorithms.detected.filter((a) => a.category.toLowerCase() === key);
      if (items.length === 0) continue;
      lines.push(`## ${label}`, '');
      for (const a of items) {
        lines.push(`- **${a.name}** @ \`${a.stringAddr}\` — \`${a.stringText.replace(/`/g, "'")}\``);
      }
      lines.push('');
    }
  }

  lines.push(`# Detected Headers / Versions`, '');
  if (analysis.headers.length === 0) {
    lines.push('_Tidak ada pola header/versi terdeteksi._', '');
  } else {
    for (const h of analysis.headers.slice(0, 50)) {
      lines.push(`- \`${h.addr}\` — \`${h.text.replace(/`/g, "'")}\``);
    }
    lines.push('');
  }

  lines.push(`# Imports by Category`, '');
  const impCats: Array<keyof typeof analysis.imports.byCategory> = [
    'crypto',
    'json',
    'file_io',
    'memory',
    'other',
  ];
  for (const cat of impCats) {
    const list = analysis.imports.byCategory[cat];
    if (list.length === 0) continue;
    lines.push(`## ${cat} (${list.length})`, '');
    lines.push('| Nama | Library | Call Sites |', '| --- | --- | --- |');
    for (const imp of list.slice(0, 100)) {
      const cs = imp.callSites.length > 0 ? String(imp.callSites[0]) : '0';
      lines.push(`| \`${imp.name}\` | \`${imp.library || '-'}\` | ${cs} |`);
    }
    lines.push('');
  }

  lines.push(`# Key Strings (referenced by functions)`, '');
  const keyStrings = [
    ...analysis.strings.crypto,
    ...analysis.strings.header,
    ...analysis.strings.other.filter((s) => s.xrefFunction),
  ].slice(0, 120);
  if (keyStrings.length === 0) {
    lines.push('_Tidak ada key string yang di-xref fungsi._', '');
  } else {
    for (const s of keyStrings) {
      lines.push(`## \`${s.addr || s.offset}\` — \`${s.text.slice(0, 100).replace(/`/g, "'")}\``, '');
      lines.push(`- **Offset**: \`${s.offset}\``);
      lines.push(`- **Fungsi**: ${s.xrefFunction || '(tidak direferensi instruksi)'}`);
      if (s.bytesFromAddrHex) lines.push(`- **Bytes from addr (64B)**: \`${s.bytesFromAddrHex}\``);
      if (s.bytesAfterHex) lines.push(`- **Bytes after (32B)**: \`${s.bytesAfterHex}\``);
      if (s.bytesBeforeHex) lines.push(`- **Bytes before (16B)**: \`${s.bytesBeforeHex}\``);
      if (s.neighbors.before.length > 0 || s.neighbors.after.length > 0) {
        const nb = [...s.neighbors.before, ...s.neighbors.after]
          .map((n) => `\`${n.addr || n.offset}\`: ${n.text.slice(0, 48).replace(/`/g, "'")}`)
          .join(' | ');
        lines.push(`- **Tetangga**: ${nb}`);
      }
      lines.push('');
    }
  }

  lines.push(`# Function Map`, '');
  if (analysis.functions.length === 0) {
    lines.push('_Tidak ada fungsi yang terindeks._', '');
  } else {
    lines.push('| Addr | Fungsi | Size | Insn | Ref Strings |', '| --- | --- | --- | --- | --- |');
    for (const fn of analysis.functions.slice(0, 100)) {
      lines.push(
        `| \`${fn.addr}\` | \`${fn.name}\` | ${fn.size} | ${fn.insnCount} | ${fn.refStrings.length} |`,
      );
    }
    lines.push('');
  }

  lines.push(`# Relocations Summary`, '');
  lines.push(`- **Total**: ${analysis.relocations.total}`);
  for (const [tName, count] of Object.entries(analysis.relocations.byType)) {
    lines.push(`- **${tName}**: ${count}`);
  }
  lines.push('');

  lines.push(`# Warnings / Notes`, '');
  if (analysis.warnings.length === 0) {
    lines.push('_Tidak ada peringatan._', '');
  } else {
    for (const w of analysis.warnings) {
      lines.push(`- ${w}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
