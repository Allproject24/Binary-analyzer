import type { DisasmFunctionResult } from '../../core/types/elf';
import { formatHex } from '../../core/ui/format';
import {
  extractNativeConstants,
  extractOffsetAccesses,
  makeLiteralReader,
  type OffsetContext,
} from '../disasm/nativeConstants';
import { CRYPTO_STRING_RE, classifyImportCategory, type MappedAnalysisJson, type MappedStringItem } from './mappedReport';
import type { NativeAnalysisSummary } from '../types';

const MAX_SPLIT_LINES = 500;

export type ConfidenceLevel = 'high' | 'medium' | 'low';
export type FamilyKind = 'format' | 'general' | 'crypto_core';
export type JniKind = 'class' | 'spec' | 'method' | 'algorithm' | 'kdf';
export type CryptoRole = 'kdf' | 'enc' | 'mac' | 'aad' | 'hash';

export interface FlowStringEntry {
  addr: string;
  offset: string;
  length: number;
  text: string;
  xrefFunction: string;
  bytesBeforeHex: string;
  bytesFromAddrHex: string;
  bytesAfterHex: string;
  neighbors: {
    before: Array<{ addr: string; offset: string; text: string }>;
    after: Array<{ addr: string; offset: string; text: string }>;
  };
  /** Asal string: penanda format (prefix), string kripto helper, atau penanda JCE/JNI. */
  origin?: 'format' | 'crypto' | 'jce';
}

export interface FlowFunctionEntry {
  addr: string;
  name: string;
  size: number;
  disassembled: boolean;
  insnCount: number;
  /** Perkiraan jumlah instruksi dari ukuran simbol (size / 4); null bila ukuran tidak diketahui. */
  expectedInsnCount: number | null;
  /** Persentase instruksi terbaca terhadap perkiraan (0–100); null bila tidak dapat dihitung. */
  coveragePercent: number | null;
  callers: string[];
  callees: string[];
  refStrings: Array<{ addr: string; text: string }>;
  role: 'format' | 'helper' | 'jni-entry';
  /** Penjelasan hubungan fungsi dengan famili (mis. caller bersama Java_..._encrypt). */
  linkEvidence: string;
}

export interface FlowImportCallEntry {
  name: string;
  category: string;
  library: string;
  gotAddr: string | null;
  pltAddr: string | null;
  callSitePc: string | null;
  callerFunc: string;
}

export interface FlowCryptoJniCall {
  func: string;
  funcAddr: string;
  pc: string | null;
  string: string;
  stringAddr: string;
  marker: string;
  kind: JniKind;
  /** Kelas Java (mis. javax.crypto.Cipher) atau kandidat kelas untuk string metode. */
  javaClass: string | null;
  javaMethod: string | null;
  detail: string;
  /** true bila string hanya berdekatan (tetangga raw string) dan tidak punya xref fungsi langsung. */
  viaAdjacency?: boolean;
}

export interface FlowConstantEntry {
  func: string;
  value: string;
  hex: string;
  pc: string;
  reg: string;
  kind: string;
  note: string;
  occurrences: number;
}

export interface FlowOffsetAccessEntry {
  func: string;
  pc: string;
  mnemonic: string;
  opStr: string;
  offsetHex: string;
  offsetDec: number;
  baseAddr: string | null;
  baseReg: string;
  context: OffsetContext;
  note: string;
}

export interface FlowInferredRole {
  item: string;
  role: string;
  confidence: ConfidenceLevel;
  reason: string;
  alternatives?: Array<{ role: string; confidence: ConfidenceLevel; reason: string }>;
}

export interface FlowHelperLink {
  helper: string;
  helperAddr: string;
  roles: string[];
  linkType: 'direct_call' | 'called_by_helper' | 'shared_jni_caller' | 'shared_caller' | 'single_family_fallback';
  via: string;
  confidence: ConfidenceLevel;
  evidence: string;
}

export interface FlowCryptoRoleEvidence {
  role: CryptoRole;
  functions: string[];
  strings: string[];
  imports: string[];
  jni: string[];
  confidence: ConfidenceLevel;
  note: string;
}

export interface FlowFamily {
  prefix: string;
  kind: FamilyKind;
  strings: FlowStringEntry[];
  functions: FlowFunctionEntry[];
  imports: FlowImportCallEntry[];
  cryptoJniCalls: FlowCryptoJniCall[];
  helpers: FlowHelperLink[];
  cryptoRoles: FlowCryptoRoleEvidence[];
  constants: FlowConstantEntry[];
  offsetAccesses: FlowOffsetAccessEntry[];
  inferredRoles: FlowInferredRole[];
  warnings: string[];
}

export interface CryptoFlowJson {
  version: '1.1';
  generatedAt: string;
  fileName: string;
  note: string;
  families: FlowFamily[];
  /** Seluruh penanda kripto via JNI/JCE (dedup per fungsi+string), terlepas dari famili. */
  cryptoJniCalls: FlowCryptoJniCall[];
  summary: {
    familyCount: number;
    relevantFunctions: number;
    disassembledRelevant: number;
    cryptoImportCalls: number;
    cryptoJniCalls: number;
    helperFunctions: number;
    constantsCount: number;
    offsetAccessCount: number;
    offsetAccessByContext: Record<OffsetContext, number>;
    truncatedFunctions: number;
  };
  warnings: string[];
}

export interface FormatSpecStep {
  step: number;
  phase: string;
  description: string;
  evidenceFunctions: string[];
  evidenceImports: string[];
  evidenceConstants: string[];
  evidenceStrings: string[];
  evidenceJni: string[];
  confidence: ConfidenceLevel;
}

export interface FormatSpecFieldDraft {
  nameHypothesis: string;
  typeEstimate: string;
  sizeEstimate: string;
  offset: string | null;
  confidence: ConfidenceLevel;
  notes: string;
}

export interface FormatSpecParameter {
  name: string;
  valueEstimate: string;
  source: string;
  confidence: ConfidenceLevel;
}

export interface FormatSpecContextString {
  text: string;
  role: string;
  confidence: ConfidenceLevel;
  alternatives: Array<{ role: string; confidence: ConfidenceLevel }>;
}

export interface FormatSpecFamily {
  prefix: string;
  kind: FamilyKind;
  status: string;
  versionHints: string[];
  contextStrings: FormatSpecContextString[];
  helperFunctions: string[];
  steps: FormatSpecStep[];
  draftFields: FormatSpecFieldDraft[];
  parameters: FormatSpecParameter[];
  warnings: string[];
}

export interface FormatSpecJson {
  version: '1.1';
  generatedAt: string;
  fileName: string;
  status: string;
  families: FormatSpecFamily[];
  warnings: string[];
}

function escCell(s: string): string {
  return s.replace(/\|/g, '\\|').replace(/`/g, "'").replace(/[\r\n]+/g, ' ');
}

function hexToNum(hex: string): number {
  const n = Number.parseInt(hex, 16);
  return Number.isFinite(n) ? n : NaN;
}

// ---------------------------------------------------------------------------
// Prefix & peran string
// ---------------------------------------------------------------------------

function extractPrefixCandidate(text: string): string | null {
  const trimmed = text.trim();
  if (!trimmed) return null;
  // Pola prefix header/magic singkat seperti "1FT1", "CFG1", "EHI2", "V1_"
  const m = /^([A-Z0-9]{3,6})(?:[-_:/.\s]|$)/.exec(trimmed);
  if (m && /[A-Z]/.test(m[1])) return m[1];
  const m2 = /^([A-Za-z][A-Za-z0-9]{2,5}[0-9])/.exec(trimmed);
  if (m2) return m2[1].toUpperCase();
  return null;
}

/** Prefix yang tampak sebagai penanda format (bukan nama algoritma/primitif kripto). */
function isFormatPrefix(prefix: string): boolean {
  return !CRYPTO_STRING_RE.test(prefix) && /\d/.test(prefix);
}

/**
 * String berprefix format yang memuat HKDF/password/AES-256-GCM: pola khas string info/konteks derivasi kunci
 * (domain separation), bukan penanda header biner.
 */
export function isKdfContextString(text: string): boolean {
  const t = text.trim();
  const p = extractPrefixCandidate(t);
  if (!p || !isFormatPrefix(p)) return false;
  if (t.length <= p.length + 2) return false;
  return /HKDF|password|AES-?256-?GCM/i.test(t);
}

function toFlowString(s: MappedStringItem, origin: FlowStringEntry['origin']): FlowStringEntry {
  return {
    addr: s.addr,
    offset: s.offset,
    length: s.length,
    text: s.text,
    xrefFunction: s.xrefFunction,
    bytesBeforeHex: s.bytesBeforeHex,
    bytesFromAddrHex: s.bytesFromAddrHex,
    bytesAfterHex: s.bytesAfterHex,
    neighbors: s.neighbors,
    origin,
  };
}

interface TextRole {
  role: string;
  confidence: ConfidenceLevel;
  reason: string;
  alternatives?: Array<{ role: string; confidence: ConfidenceLevel; reason: string }>;
}

function inferRoleFromText(text: string): TextRole | null {
  if (isKdfContextString(text)) {
    return {
      role: 'KDF info / context string (hipotesis)',
      confidence: 'medium',
      reason:
        'string berprefix format memuat HKDF/password/AES-256-GCM dan tidak ada bukti magic biner; pola khas info derivasi kunci (domain separation)',
      alternatives: [
        {
          role: 'versi / header (hipotesis)',
          confidence: 'low',
          reason: 'prefix berpola penanda versi/format; belum terbukti sebagai byte magic pada data',
        },
      ],
    };
  }
  const low = text.toLowerCase();
  if (/(salt)/.test(low)) return { role: 'salt (hipotesis)', confidence: 'high', reason: 'kata kunci "salt" muncul pada string sumber' };
  if (/(nonce|\biv\b|counter)/.test(low)) return { role: 'nonce / IV (hipotesis)', confidence: 'high', reason: 'kata kunci nonce/iv/counter muncul pada string' };
  if (/(aad|associated)/.test(low)) return { role: 'AAD (hipotesis)', confidence: 'high', reason: 'kata kunci aad/associated muncul pada string' };
  if (/(tag|mac|hmac|poly1305|verify|digest|checksum)/.test(low)) return { role: 'tag / integritas (hipotesis)', confidence: 'medium', reason: 'kata kunci integritas/MAC terdeteksi' };
  if (/(key|kdf|argon2|pbkdf2|hkdf|secret|master)/.test(low)) return { role: 'key material / derivasi (hipotesis)', confidence: 'medium', reason: 'kata kunci kunci/KDF terdeteksi' };
  if (/(ver|version|v\d+|magic|header|fmt)/.test(low)) return { role: 'versi / header (hipotesis)', confidence: 'medium', reason: 'pola string header/versi terdeteksi' };
  if (/(len|length|size|header_len|payload)/.test(low)) return { role: 'panjang field (hipotesis)', confidence: 'low', reason: 'indikasi nama ukuran/panjang field' };
  if (/(meta|config|cfg|info|comment|author)/.test(low)) return { role: 'metadata (hipotesis)', confidence: 'low', reason: 'indikasi metadata/konfigurasi' };
  return null;
}

function inferRoleFromOffset(offsetDec: number): { role: string; confidence: ConfidenceLevel; reason: string } | null {
  if (offsetDec === 0x04 || offsetDec === 0x08) {
    return { role: 'header / versi / panjang field (hipotesis)', confidence: 'low', reason: `akses data offset +0x${offsetDec.toString(16)} lazim untuk field header` };
  }
  if (offsetDec === 0x10 || offsetDec === 0x18 || offsetDec === 0x20) {
    return { role: 'metadata / salt / nonce / field terstruktur (hipotesis)', confidence: 'low', reason: `akses data offset +0x${offsetDec.toString(16)} dari basis data; perlu verifikasi dinamis/manual` };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Deteksi penanda kripto via JNI / JCE
// ---------------------------------------------------------------------------

interface JceHit {
  marker: string;
  kind: JniKind;
  javaClass: string | null;
  javaMethod: string | null;
  detail: string;
  /** Penanda kuat: nama kelas/spec JCE atau string algoritma murni. */
  strong: boolean;
}

const JCE_METHOD_NAMES = new Set(['getInstance', 'init', 'doFinal', 'updateAAD']);
const JCE_BARE_CLASSES = new Set([
  'Cipher', 'Mac', 'MessageDigest', 'SecureRandom', 'SecretKeySpec', 'GCMParameterSpec', 'IvParameterSpec',
  'SecretKeyFactory', 'KeyGenerator',
]);
const METHOD_CLASS_CANDIDATES: Record<string, string[]> = {
  getInstance: ['Cipher', 'Mac', 'MessageDigest', 'SecureRandom', 'SecretKeyFactory', 'KeyGenerator'],
  init: ['Cipher', 'Mac', 'KeyGenerator'],
  doFinal: ['Cipher', 'Mac'],
  updateAAD: ['Cipher'],
};

function simpleName(dotted: string): string {
  const idx = dotted.lastIndexOf('.');
  return idx >= 0 ? dotted.slice(idx + 1) : dotted;
}

export function detectJceMarkers(rawText: string): JceHit[] {
  const text = rawText.trim();
  if (!text) return [];
  const hits: JceHit[] = [];
  const seen = new Set<string>();
  const add = (h: JceHit): void => {
    const k = `${h.kind}:${h.marker}`;
    if (seen.has(k)) return;
    seen.add(k);
    hits.push(h);
  };
  const isSignature = text.startsWith('(') || /;\s*$/.test(text);

  // Kelas JCE/JNI (javax/crypto/..., java/security/...)
  const classRe = /(javax\/crypto|java\/security)\/([A-Za-z0-9_$]+(?:\/[A-Za-z0-9_$]+)*)/g;
  let m: RegExpExecArray | null;
  let hadClass = false;
  while ((m = classRe.exec(text)) !== null) {
    hadClass = true;
    const dotted = `${m[1]}/${m[2]}`.replace(/\//g, '.');
    const isSpec = /Spec$/.test(m[2]);
    add({
      marker: dotted,
      kind: isSpec ? 'spec' : 'class',
      javaClass: dotted,
      javaMethod: null,
      detail: isSignature ? 'kelas Java pada signature JNI' : 'nama kelas Java (JNI FindClass / JCE)',
      strong: true,
    });
  }
  if (!hadClass && /(javax\/crypto\/|java\/security\/)/.test(text)) {
    const pkg = /javax\/crypto\//.test(text) ? 'javax.crypto' : 'java.security';
    add({ marker: pkg, kind: 'class', javaClass: `${pkg}.*`, javaMethod: null, detail: 'referensi paket Java', strong: true });
  }
  if (JCE_BARE_CLASSES.has(text)) {
    add({ marker: text, kind: /Spec$/.test(text) ? 'spec' : 'class', javaClass: text, javaMethod: null, detail: 'nama kelas Java (tanpa paket)', strong: true });
  }
  if (JCE_METHOD_NAMES.has(text)) {
    add({ marker: text, kind: 'method', javaClass: null, javaMethod: text, detail: 'nama metode Java (JNI GetMethodID/CallXMethod)', strong: false });
  }

  // Algoritma: kuat hanya bila seluruh string adalah nama algoritma
  const algoPatterns: RegExp[] = [
    /AES\/(?:GCM|CBC|CTR|ECB|CCM)\/[A-Za-z0-9]+/g,
    /Hmac(?:SHA(?:1|224|256|384|512)|MD5)/g,
    /\bSHA-(?:1|224|256|384|512)\b/g,
    /\bSHA3-\d+\b/g,
    /\bAES-?(?:128|192|256)-?GCM\b/gi,
  ];
  for (const re of algoPatterns) {
    let am: RegExpExecArray | null;
    while ((am = re.exec(text)) !== null) {
      const pure = text === am[0];
      add({
        marker: am[0],
        kind: 'algorithm',
        javaClass: null,
        javaMethod: null,
        detail: pure ? 'nama algoritma/transformasi JCE' : 'penyebutan algoritma di dalam string konteks',
        strong: pure,
      });
    }
  }
  if (text === 'AES') {
    add({ marker: 'AES', kind: 'algorithm', javaClass: null, javaMethod: null, detail: 'nama algoritma kunci (SecretKeySpec)', strong: true });
  }

  // KDF (tidak pernah dianggap penanda kuat JNI)
  const kdfRe = /HKDF|PBKDF2(?:WithHmacSHA\d+)?/gi;
  let km: RegExpExecArray | null;
  while ((km = kdfRe.exec(text)) !== null) {
    add({
      marker: km[0],
      kind: 'kdf',
      javaClass: null,
      javaMethod: null,
      detail: text === km[0] ? 'nama algoritma KDF' : 'penyebutan KDF di dalam string (info/konteks derivasi kunci)',
      strong: false,
    });
  }
  return hits;
}

function classListForMethod(method: string, classes: string[]): string | null {
  const wanted = METHOD_CLASS_CANDIDATES[method] ?? [];
  const found = classes.filter((c) => wanted.includes(simpleName(c)));
  return found.length > 0 ? found.join(' | ') : null;
}

// ---------------------------------------------------------------------------
// Pengelompokan prefix (famili format) dan helper kripto
// ---------------------------------------------------------------------------

function detectGroupedPrefixes(
  headerStrings: MappedStringItem[],
  cryptoStrings: MappedStringItem[],
): { groups: Map<string, MappedStringItem[]>; helperStrings: MappedStringItem[] } {
  const groups = new Map<string, MappedStringItem[]>();
  const push = (key: string, s: MappedStringItem): void => {
    let list = groups.get(key);
    if (!list) {
      list = [];
      groups.set(key, list);
    }
    if (!list.includes(s)) list.push(s);
  };

  for (const s of headerStrings) {
    const p = extractPrefixCandidate(s.text);
    push(p ?? 'GENERAL', s);
  }

  // String kripto berprefix format ikut famili format yang sama (atau membentuk famili baru bila prefix berpola format).
  const helperStrings: MappedStringItem[] = [];
  for (const s of cryptoStrings) {
    const p = extractPrefixCandidate(s.text);
    if (p && (groups.has(p) || isFormatPrefix(p))) push(p, s);
    else helperStrings.push(s);
  }
  return { groups, helperStrings };
}

export function summarizeFlowOverview(summary: NativeAnalysisSummary): {
  familyCount: number;
  relevantFuncCount: number;
} {
  const prefixSet = new Set<string>();
  const cryptoAddrs = new Set<number>();
  for (const s of summary.rawStrings) {
    if (CRYPTO_STRING_RE.test(s.text) && s.addr > 0) cryptoAddrs.add(s.addr);
    if (/^(?:[A-Z0-9]{3,6})(?:[-_:/.\s]|$)/.test(s.text.trim()) && s.text.length <= 48) {
      const p = extractPrefixCandidate(s.text);
      if (p) prefixSet.add(p);
    }
  }
  const cryptoImportAddrs = new Set<number>();
  for (const imp of summary.dynamic.imports) {
    if (classifyImportCategory(imp.name) === 'crypto') {
      if (imp.pltAddr > 0) cryptoImportAddrs.add(imp.pltAddr);
      if (imp.gotAddr > 0) cryptoImportAddrs.add(imp.gotAddr);
    }
  }
  const relevant = new Set<number>();
  for (const entry of summary.stringXrefGroups) {
    if (cryptoAddrs.has(entry.addr)) {
      for (const fn of entry.functions) relevant.add(fn.addr);
    }
  }
  for (const [fromStr, targets] of Object.entries(summary.callGraph.callees)) {
    const fromAddr = Number(fromStr);
    if (targets.some((t) => cryptoImportAddrs.has(t))) relevant.add(fromAddr);
  }
  const validCount = summary.symbols.filter((s) => !s.kind || s.kind === 'FUNC').length;
  const relevantFuncCount = relevant.size > 0 ? relevant.size : Math.min(200, validCount);
  const familyCount = Math.max(1, Math.min(prefixSet.size, 24));
  return { familyCount, relevantFuncCount };
}

/**
 * Peringatan fungsi yang terpotong (instruksi terbaca < perkiraan dari ukuran simbol).
 * Format: nama fungsi, ukuran byte, instruksi terbaca vs perkiraan, persentase.
 */
export function buildTruncationWarnings(
  summary: NativeAnalysisSummary,
  disasms: DisasmFunctionResult[],
  maxListed = 40,
): string[] {
  const symByAddr = new Map<number, { size: number; name: string }>();
  for (const s of summary.symbols) {
    if (!s.kind || s.kind === 'FUNC') symByAddr.set(s.address, { size: s.size, name: s.fullName });
  }
  const rows: Array<{ name: string; size: number; read: number; expected: number; pct: number; missing: number }> = [];
  for (const d of disasms) {
    const sym = symByAddr.get(d.symbolAddress);
    if (!sym || sym.size <= 0) continue;
    const expected = Math.floor(sym.size / 4);
    if (expected <= 0 || d.insnCount >= expected) continue;
    const pct = (d.insnCount / expected) * 100;
    if (pct >= 99.5) continue;
    rows.push({ name: sym.name, size: sym.size, read: d.insnCount, expected, pct, missing: expected - d.insnCount });
  }
  rows.sort((a, b) => b.missing - a.missing);
  const out: string[] = [];
  for (const r of rows.slice(0, maxListed)) {
    out.push(
      `Fungsi terpotong: ${r.name} — ukuran ${r.size} byte, ${r.read} dari ±${r.expected} instruksi terbaca (${r.pct.toFixed(1)}%).`,
    );
  }
  if (rows.length > maxListed) {
    out.push(`Terdapat ${rows.length - maxListed} fungsi lain yang juga terpotong (tidak dirinci).`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Pembangun alur kripto
// ---------------------------------------------------------------------------

type FnInfo = MappedAnalysisJson['functions'][number];

interface FuncScan {
  imports: FlowImportCallEntry[];
  constants: FlowConstantEntry[];
  offsets: FlowOffsetAccessEntry[];
  jni: FlowCryptoJniCall[];
}

const CLOSURE_DEPTH = 2;

export function buildCryptoFlowAnalysis(
  summary: NativeAnalysisSummary,
  analysis: MappedAnalysisJson,
  disasms: DisasmFunctionResult[],
  rawBytes: Uint8Array | null = null,
): CryptoFlowJson {
  const generatedAt = new Date().toISOString();
  const globalWarnings: string[] = [];
  const literalReader = makeLiteralReader(rawBytes, summary.programHeaders);

  const validSyms = summary.symbols.filter((s) => !s.kind || s.kind === 'FUNC');
  const validFuncSet = new Set(validSyms.map((s) => s.address));
  const disasmByAddr = new Map<number, DisasmFunctionResult>();
  for (const d of disasms) {
    if (validFuncSet.has(d.symbolAddress)) disasmByAddr.set(d.symbolAddress, d);
  }

  const cryptoImportByPlt = new Map<number, { name: string; category: string; library: string; gotAddr: number; pltAddr: number }>();
  const cryptoImportByName = new Map<string, { name: string; category: string; library: string; gotAddr: number; pltAddr: number }>();
  for (const imp of summary.dynamic.imports) {
    const cat = classifyImportCategory(imp.name);
    if (cat !== 'crypto') continue;
    const rec = { name: imp.name, category: cat, library: imp.library || '-', gotAddr: imp.gotAddr, pltAddr: imp.pltAddr };
    if (imp.pltAddr > 0) cryptoImportByPlt.set(imp.pltAddr, rec);
    cryptoImportByName.set(imp.name, rec);
    cryptoImportByName.set(`${imp.name}@plt`, rec);
  }

  // Indeks fungsi (analysis.functions dapat di-cap; fungsi lain dibuat minimal dari simbol).
  const fnByName = new Map<string, FnInfo>();
  for (const fn of analysis.functions) fnByName.set(fn.name, fn);
  const symByName = new Map<string, (typeof validSyms)[number]>();
  for (const s of validSyms) symByName.set(s.fullName, s);
  const getFn = (name: string): FnInfo | null => {
    const hit = fnByName.get(name);
    if (hit) return hit;
    const sym = symByName.get(name);
    if (!sym) return null;
    const symAddrName = (a: number): string => symByAddrName.get(a) ?? formatHex(a);
    const info: FnInfo = {
      addr: formatHex(sym.address),
      name: sym.fullName,
      size: sym.size,
      insnCount: sym.insnCount,
      refStrings: [],
      callees: (summary.callGraph.callees[sym.address] ?? []).map(symAddrName),
      callers: (summary.callGraph.callers[sym.address] ?? []).map(symAddrName),
    };
    fnByName.set(name, info);
    return info;
  };
  const symByAddrName = new Map<number, string>();
  for (const s of validSyms) symByAddrName.set(s.address, s.fullName);

  // --- Pemindaian per fungsi (cache) ---
  const rawByAddr = new Map<number, (typeof summary.rawStrings)[number]>();
  for (const rs of summary.rawStrings) if (rs.addr > 0 && !rawByAddr.has(rs.addr)) rawByAddr.set(rs.addr, rs);

  const scanCache = new Map<string, FuncScan>();
  const scanFunction = (fn: FnInfo): FuncScan => {
    const cached = scanCache.get(fn.name);
    if (cached) return cached;
    const addr = hexToNum(fn.addr);
    const dis = Number.isFinite(addr) ? disasmByAddr.get(addr) : undefined;
    const scan: FuncScan = { imports: [], constants: [], offsets: [], jni: [] };

    // JNI/JCE dari refStrings (pc dari instruksi bila disasm tersedia)
    const pcByStrAddr = new Map<number, number>();
    if (dis) {
      for (const insn of dis.instructions) {
        if (insn.refStringAddr !== undefined && insn.refString !== undefined && !pcByStrAddr.has(insn.refStringAddr)) {
          pcByStrAddr.set(insn.refStringAddr, insn.address);
        }
      }
    }
    const strongHits: Array<{ rs: { addr: string; text: string }; hit: JceHit }> = [];
    const weakHits: Array<{ rs: { addr: string; text: string }; hit: JceHit }> = [];
    for (const rs of fn.refStrings) {
      for (const hit of detectJceMarkers(rs.text)) {
        (hit.strong ? strongHits : weakHits).push({ rs, hit });
      }
    }
    if (strongHits.length > 0) {
      const classes = Array.from(
        new Set(strongHits.filter((h) => h.hit.javaClass).map((h) => h.hit.javaClass as string)),
      );
      for (const { rs, hit } of [...strongHits, ...weakHits]) {
        const pc = pcByStrAddr.get(hexToNum(rs.addr));
        const javaClass = hit.kind === 'method' ? classListForMethod(hit.javaMethod ?? '', classes) : hit.javaClass;
        scan.jni.push({
          func: fn.name,
          funcAddr: fn.addr,
          pc: pc !== undefined ? formatHex(pc) : null,
          string: rs.text.slice(0, 120),
          stringAddr: rs.addr,
          marker: hit.marker,
          kind: hit.kind,
          javaClass,
          javaMethod: hit.javaMethod,
          detail: hit.kind === 'method' && !javaClass ? `${hit.detail}; kelas Java tidak terpastikan` : hit.detail,
        });
      }
    }

    if (dis) {
      for (const insn of dis.instructions) {
        if (insn.targetAddr && cryptoImportByPlt.has(insn.targetAddr)) {
          const imp = cryptoImportByPlt.get(insn.targetAddr)!;
          scan.imports.push({
            name: imp.name,
            category: imp.category,
            library: imp.library,
            gotAddr: imp.gotAddr ? formatHex(imp.gotAddr) : null,
            pltAddr: imp.pltAddr ? formatHex(imp.pltAddr) : null,
            callSitePc: formatHex(insn.address),
            callerFunc: fn.name,
          });
        }
      }
      for (const c of extractNativeConstants(dis.instructions, { readWord: literalReader, maxItems: 40 })) {
        scan.constants.push({
          func: fn.name,
          value: c.value,
          hex: c.hex,
          pc: formatHex(c.pc),
          reg: c.reg,
          kind: c.kind ?? 'movz_movk',
          note: c.note ?? '',
          occurrences: c.occurrences ?? 1,
        });
      }
      for (const off of extractOffsetAccesses(dis.instructions, fn.name, addr, 40)) {
        scan.offsets.push({
          func: off.func,
          pc: formatHex(off.pc),
          mnemonic: off.mnemonic,
          opStr: off.opStr,
          offsetHex: off.offsetHex,
          offsetDec: off.offsetDec,
          baseAddr: off.baseAddr ? formatHex(off.baseAddr) : null,
          baseReg: off.baseReg,
          context: off.context,
          note: off.note ?? '',
        });
      }
    }
    scanCache.set(fn.name, scan);
    return scan;
  };

  // --- Klasifikasi string ---
  const groupsInfo = detectGroupedPrefixes(analysis.strings.header, analysis.strings.crypto);
  const groups = groupsInfo.groups;

  // Fungsi yang memuat penanda kripto (JNI/JCE, impor kripto native, string kripto non-format)
  const jniByFunc = new Map<string, FlowCryptoJniCall[]>();
  const allJni: FlowCryptoJniCall[] = [];
  for (const fn of analysis.functions) {
    const scan = scanFunction(fn);
    if (scan.jni.length > 0) {
      jniByFunc.set(fn.name, scan.jni);
      allJni.push(...scan.jni);
    }
  }

  const helperNames = new Set<string>();
  for (const name of jniByFunc.keys()) helperNames.add(name);
  for (const s of groupsInfo.helperStrings) {
    for (const n of s.xrefFunction.split(',').map((x) => x.trim()).filter(Boolean)) helperNames.add(n);
  }
  for (const fn of analysis.functions) {
    if (fn.callees.some((c) => cryptoImportByName.has(c) || cryptoImportByName.has(c.replace(/@plt$/i, '')))) {
      helperNames.add(fn.name);
    }
  }

  // Penanda JCE yang hanya berdekatan dengan string JCE lain (tanpa xref fungsi langsung), mis. updateAAD
  const referencedStrAddrs = new Set<number>();
  for (const entry of summary.stringXrefGroups) if (entry.functions.length > 0) referencedStrAddrs.add(entry.addr);
  const adjacencyJni: FlowCryptoJniCall[] = [];
  {
    const jniStrAddrs = new Set<number>(allJni.map((j) => hexToNum(j.stringAddr)));
    const rs = summary.rawStrings;
    for (let i = 0; i < rs.length; i++) {
      const cand = rs[i];
      if (!JCE_METHOD_NAMES.has(cand.text.trim())) continue;
      if (cand.addr > 0 && jniStrAddrs.has(cand.addr)) continue;
      let nearClass: string | null = null;
      for (let k = Math.max(0, i - 4); k <= Math.min(rs.length - 1, i + 4); k++) {
        if (k === i) continue;
        const hits = detectJceMarkers(rs[k].text).filter((h) => h.strong);
        if (hits.length > 0) {
          nearClass = rs[k].text.slice(0, 60);
          break;
        }
      }
      if (!nearClass) continue;
      adjacencyJni.push({
        func: '(tanpa xref fungsi langsung)',
        funcAddr: '',
        pc: null,
        string: cand.text,
        stringAddr: cand.addr > 0 ? formatHex(cand.addr) : formatHex(cand.offset),
        marker: cand.text.trim(),
        kind: 'method',
        javaClass: classListForMethod(cand.text.trim(), allJni.map((j) => j.javaClass ?? '').filter(Boolean)),
        javaMethod: cand.text.trim(),
        detail: `string metode Java berdekatan dengan string kripto "${nearClass}" pada rodata`,
        viaAdjacency: true,
      });
    }
  }

  // --- Famili format ---
  const formatPrefixes = Array.from(groups.keys()).filter((k) => k !== 'GENERAL');
  const hasFormat = formatPrefixes.length > 0;
  const familyDefs: Array<{ prefix: string; kind: FamilyKind; strings: MappedStringItem[] }> = [];
  for (const [prefix, items] of groups.entries()) {
    familyDefs.push({ prefix, kind: prefix === 'GENERAL' ? 'general' : 'format', strings: items });
  }
  if (!hasFormat) {
    // Tidak ada famili format: helper kripto ditampilkan sebagai satu kelompok mandiri.
    familyDefs.push({ prefix: 'CRYPTO_CORE', kind: 'crypto_core', strings: groupsInfo.helperStrings });
  }
  if (familyDefs.length === 0) familyDefs.push({ prefix: 'GENERAL', kind: 'general', strings: [] });

  const closureCache = new Map<string, Map<string, number>>();
  const callerClosure = (name: string): Map<string, number> => {
    const hit = closureCache.get(name);
    if (hit) return hit;
    const out = new Map<string, number>();
    let frontier = [name];
    for (let depth = 1; depth <= CLOSURE_DEPTH; depth++) {
      const next: string[] = [];
      for (const cur of frontier) {
        for (const c of getFn(cur)?.callers ?? []) {
          if (c === name || out.has(c)) continue;
          out.set(c, depth);
          next.push(c);
        }
      }
      frontier = next;
    }
    closureCache.set(name, out);
    return out;
  };

  const families: FlowFamily[] = [];
  const countedFuncs = new Set<string>();
  const countedDisasm = new Set<string>();
  const helperUsed = new Set<string>();
  let truncatedFuncCount = 0;
  const truncatedSeen = new Set<string>();

  const formatFamilyCount = familyDefs.filter((f) => f.kind === 'format').length;

  for (const def of familyDefs) {
    const prefix = def.prefix;
    const famWarnings: string[] = [];
    const strItems = def.strings;
    const flowStrings: FlowStringEntry[] = strItems
      .slice(0, 60)
      .map((s) => toFlowString(s, isCryptoOrigin(s) ? 'crypto' : 'format'));
    if (strItems.length > 60) {
      famWarnings.push(`String pada famili ${prefix} dibatasi 60 dari ${strItems.length} item.`);
    }

    // Fungsi langsung dari xref string famili
    const formatFns = new Map<string, FnInfo>();
    for (const s of strItems) {
      for (const name of s.xrefFunction.split(',').map((n) => n.trim()).filter(Boolean)) {
        const fn = getFn(name);
        if (fn) formatFns.set(fn.name, fn);
      }
    }

    interface FnRole {
      fn: FnInfo;
      role: 'format' | 'helper' | 'jni-entry';
      evidence: string;
    }
    const roleByName = new Map<string, FnRole>();
    for (const fn of formatFns.values()) {
      roleByName.set(fn.name, { fn, role: 'format', evidence: 'mereferensi string famili (xref)' });
    }
    const helperLinks: FlowHelperLink[] = [];

    if (def.kind === 'crypto_core') {
      for (const name of helperNames) {
        if (roleByName.size >= 40) break;
        const fn = getFn(name);
        if (fn) roleByName.set(fn.name, { fn, role: 'helper', evidence: 'fungsi kripto (JNI/JCE, impor, atau string kripto)' });
      }
    } else if (def.kind === 'format') {
      // Hubungkan helper kripto ke famili format: panggilan langsung, caller bersama (termasuk JNI), atau fallback
      const famClosures = new Map<string, Map<string, number>>();
      for (const fn of formatFns.values()) famClosures.set(fn.name, callerClosure(fn.name));
      for (const hName of helperNames) {
        if (roleByName.has(hName)) continue;
        const helper = getFn(hName);
        if (!helper) continue;
        let link: Omit<FlowHelperLink, 'helper' | 'helperAddr' | 'roles'> | null = null;
        for (const fn of formatFns.values()) {
          if (fn.callees.includes(hName)) {
            link = { linkType: 'direct_call', via: fn.name, confidence: 'high', evidence: `${fn.name} memanggil ${hName}` };
            break;
          }
          if (helper.callees.includes(fn.name)) {
            link = { linkType: 'called_by_helper', via: fn.name, confidence: 'high', evidence: `${hName} memanggil ${fn.name}` };
            break;
          }
        }
        if (!link) {
          const hClosure = callerClosure(hName);
          let bestShared: { name: string; jni: boolean; depth: number; fnName: string } | null = null;
          for (const [fName, fClosure] of famClosures) {
            for (const [c, d1] of fClosure) {
              const d2 = hClosure.get(c);
              if (d2 === undefined) continue;
              const jni = /^Java_/.test(c);
              const depth = Math.max(d1, d2);
              if (!bestShared || (jni && !bestShared.jni) || (jni === bestShared.jni && depth < bestShared.depth)) {
                bestShared = { name: c, jni, depth, fnName: fName };
              }
            }
          }
          if (bestShared) {
            link = bestShared.jni
              ? {
                  linkType: 'shared_jni_caller',
                  via: bestShared.name,
                  confidence: 'medium',
                  evidence: `${hName} dan ${bestShared.fnName} berbagi caller JNI ${bestShared.name} (kedalaman ${bestShared.depth})`,
                }
              : {
                  linkType: 'shared_caller',
                  via: bestShared.name,
                  confidence: 'low',
                  evidence: `${hName} dan ${bestShared.fnName} berbagi caller ${bestShared.name} (kedalaman ${bestShared.depth})`,
                };
          }
        }
        if (!link && formatFamilyCount === 1 && formatFns.size > 0) {
          link = {
            linkType: 'single_family_fallback',
            via: '-',
            confidence: 'low',
            evidence: 'tidak ada hubungan call graph terdeteksi; dikaitkan karena hanya ada satu famili format (perlu verifikasi)',
          };
        }
        if (link) {
          helperLinks.push({ helper: hName, helperAddr: helper.addr, roles: [], ...link });
          roleByName.set(hName, { fn: helper, role: 'helper', evidence: link.evidence });
          helperUsed.add(hName);
        }
      }
    }

    // Entry point JNI (Java_*) sebagai caller fungsi famili/helper hingga kedalaman 2
    if (def.kind !== 'general') {
      const entryAdded = new Set<string>();
      for (const [name, r] of Array.from(roleByName.entries())) {
        if (r.role === 'jni-entry') continue;
        for (const [c, depth] of callerClosure(name)) {
          if (!/^Java_/.test(c) || roleByName.has(c) || entryAdded.size >= 12) continue;
          const entry = getFn(c);
          if (!entry) continue;
          entryAdded.add(c);
          roleByName.set(c, { fn: entry, role: 'jni-entry', evidence: `entry point JNI yang memanggil ${name} (kedalaman ${depth})` });
        }
      }
    }

    // String JCE/JNI dari fungsi famili+helper, termasuk updateAAD
    const strSeen = new Set<string>(flowStrings.map((s) => s.addr || s.offset));
    const famJni: FlowCryptoJniCall[] = [];
    const jniSeen = new Set<string>();
    const addJni = (j: FlowCryptoJniCall): void => {
      const k = `${j.func}|${j.stringAddr}|${j.marker}`;
      if (jniSeen.has(k)) return;
      jniSeen.add(k);
      famJni.push(j);
    };
    for (const r of roleByName.values()) {
      for (const j of scanFunction(r.fn).jni) {
        addJni(j);
        const key = j.stringAddr;
        if (!strSeen.has(key) && flowStrings.length < 120) {
          strSeen.add(key);
          const raw = rawByAddr.get(hexToNum(j.stringAddr));
          flowStrings.push({
            addr: j.stringAddr,
            offset: raw ? formatHex(raw.offset) : '',
            length: raw ? raw.length : j.string.length,
            text: j.string,
            xrefFunction: j.func,
            bytesBeforeHex: '',
            bytesFromAddrHex: '',
            bytesAfterHex: '',
            neighbors: { before: [], after: [] },
            origin: 'jce',
          });
        }
      }
    }
    if (famJni.length > 0 || def.kind === 'crypto_core' || helperLinks.length > 0) {
      for (const adj of adjacencyJni) {
        addJni(adj);
        if (!strSeen.has(adj.stringAddr) && flowStrings.length < 120) {
          strSeen.add(adj.stringAddr);
          flowStrings.push({
            addr: adj.stringAddr,
            offset: '',
            length: adj.string.length,
            text: adj.string,
            xrefFunction: '-',
            bytesBeforeHex: '',
            bytesFromAddrHex: '',
            bytesAfterHex: '',
            neighbors: { before: [], after: [] },
            origin: 'jce',
          });
        }
      }
    }

    const flowFuncs: FlowFunctionEntry[] = [];
    const famImports: FlowImportCallEntry[] = [];
    const famConstants: FlowConstantEntry[] = [];
    const famOffsets: FlowOffsetAccessEntry[] = [];
    const famRoles: FlowInferredRole[] = [];
    const roleSeen = new Set<string>();

    const addRole = (
      item: string,
      role: string,
      confidence: ConfidenceLevel,
      reason: string,
      alternatives?: FlowInferredRole['alternatives'],
    ): void => {
      const k = `${item}|${role}`;
      if (roleSeen.has(k)) return;
      roleSeen.add(k);
      famRoles.push({ item, role, confidence, reason, alternatives });
    };

    for (const s of flowStrings) {
      if (s.origin === 'jce') continue;
      const r = inferRoleFromText(s.text);
      if (r) addRole(`${s.addr || s.offset}: ${s.text.slice(0, 48)}`, r.role, r.confidence, r.reason, r.alternatives);
    }

    const roleOrder = { format: 0, helper: 1, 'jni-entry': 2 } as const;
    const ordered = Array.from(roleByName.values()).sort(
      (a, b) =>
        roleOrder[a.role] - roleOrder[b.role] ||
        b.fn.refStrings.length + b.fn.callees.length - (a.fn.refStrings.length + a.fn.callees.length),
    );

    for (const r of ordered) {
      const fn = r.fn;
      const addr = hexToNum(fn.addr);
      const dis = Number.isFinite(addr) ? disasmByAddr.get(addr) : undefined;
      if (dis) countedDisasm.add(fn.name);
      countedFuncs.add(fn.name);
      const expected = fn.size > 0 ? Math.floor(fn.size / 4) : 0;
      const readInsns = dis ? dis.insnCount : fn.insnCount;
      const coverage = dis && expected > 0 ? Math.min(100, (dis.insnCount / expected) * 100) : null;
      flowFuncs.push({
        addr: fn.addr,
        name: fn.name,
        size: fn.size,
        disassembled: Boolean(dis),
        insnCount: readInsns,
        expectedInsnCount: expected > 0 ? expected : null,
        coveragePercent: coverage === null ? null : Math.round(coverage * 10) / 10,
        callers: fn.callers.slice(0, 12),
        callees: fn.callees.slice(0, 16),
        refStrings: fn.refStrings.slice(0, 12),
        role: r.role,
        linkEvidence: r.evidence,
      });

      if (!dis) {
        famWarnings.push(`Fungsi ${fn.name} (${fn.addr}) belum ter-disasm penuh (parsial/batas batch).`);
        continue;
      }
      if (coverage !== null && coverage < 99.5) {
        famWarnings.push(
          `Fungsi terpotong: ${fn.name} — ukuran ${fn.size} byte, ${dis.insnCount} dari ±${expected} instruksi terbaca (${coverage.toFixed(1)}%).`,
        );
        if (!truncatedSeen.has(fn.name)) {
          truncatedSeen.add(fn.name);
          truncatedFuncCount++;
        }
      }

      const scan = scanFunction(fn);
      famImports.push(...scan.imports);
      famConstants.push(...scan.constants);
      famOffsets.push(...scan.offsets);
      for (const off of scan.offsets) {
        if (off.context !== 'data') continue;
        const ir = inferRoleFromOffset(off.offsetDec);
        if (ir) addRole(`${off.func} @ ${off.pc} (${off.offsetHex})`, ir.role, ir.confidence, ir.reason);
      }
    }

    // Peran helper (dari JNI/JCE, string, impor)
    const roleEvidence = computeRoleEvidence(ordered.map((o) => o.fn), scanFunction, flowStrings);
    for (const link of helperLinks) {
      const labels = new Set<string>();
      for (const ev of roleEvidence) if (ev.functions.includes(link.helper)) labels.add(roleLabel(ev.role));
      link.roles = Array.from(labels);
    }

    if (flowFuncs.length === 0) {
      famWarnings.push(`Belum ada xref fungsi langsung terdeteksi untuk famili ${prefix}.`);
    }
    if (def.kind === 'format' && formatFns.size > 0 && helperLinks.length === 0 && helperNames.size > 0) {
      famWarnings.push(
        `Helper kripto terdeteksi pada berkas (${helperNames.size} fungsi) tetapi tidak terhubung ke famili ${prefix} lewat call graph/caller bersama.`,
      );
    }
    if (famImports.length === 0) {
      if (famJni.some((j) => !j.viaAdjacency)) {
        const classes = Array.from(new Set(famJni.map((j) => j.javaClass).filter((c): c is string => Boolean(c)))).slice(0, 6);
        famWarnings.push(
          `Tidak ada panggilan impor kripto native pada famili ${prefix}; kripto terdeteksi via JNI/JCE (${famJni.filter((j) => !j.viaAdjacency).length} penanda${classes.length > 0 ? `: ${classes.join(', ')}` : ''}).`,
        );
      } else {
        famWarnings.push(
          `Tidak ada panggilan impor kripto native maupun penanda JNI/JCE teramati dari fungsi yang sudah di-disasm pada famili ${prefix}.`,
        );
      }
    }

    // Offset: ringkas context agar audit mudah, tanpa mencampur ke draft field
    const byCtx = countByContext(famOffsets);
    if (famOffsets.length > 0 && byCtx.data === 0) {
      famWarnings.push(
        `Tidak cukup bukti offset field pada famili ${prefix}: seluruh ${famOffsets.length} akses offset berkonteks stack/jni/unknown dan dikecualikan dari draft field.`,
      );
    }

    families.push({
      prefix,
      kind: def.kind,
      strings: flowStrings,
      functions: flowFuncs,
      imports: famImports,
      cryptoJniCalls: famJni,
      helpers: helperLinks,
      cryptoRoles: roleEvidence,
      constants: famConstants,
      offsetAccesses: famOffsets,
      inferredRoles: famRoles,
      warnings: famWarnings,
    });
  }

  // Helper yang tidak terhubung ke famili format manapun
  if (hasFormat) {
    const orphan = Array.from(helperNames).filter((h) => !helperUsed.has(h) && !families.some((f) => f.functions.some((x) => x.name === h)));
    if (orphan.length > 0) {
      globalWarnings.push(
        `${orphan.length} fungsi helper kripto tidak terhubung ke famili format manapun: ${orphan.slice(0, 8).join(', ')}${orphan.length > 8 ? ', …' : ''}.`,
      );
    }
  }

  if (disasmByAddr.size === 0) {
    globalWarnings.push('Belum ada fungsi FUNC valid yang ter-disasm; sebagian besar metrik alur/offset/konstanta masih kosong.');
  }

  // Ringkasan global
  const jniDedup = new Map<string, FlowCryptoJniCall>();
  for (const j of [...allJni, ...adjacencyJni]) {
    const k = `${j.func}|${j.stringAddr}|${j.marker}`;
    if (!jniDedup.has(k)) jniDedup.set(k, j);
  }
  const jniList = Array.from(jniDedup.values());
  const jniCount = jniList.filter((j) => !j.viaAdjacency).length;
  const totalImportCalls = families.reduce((n, f) => n + f.imports.length, 0);
  if (jniCount > 0 && totalImportCalls === 0) {
    const classes = Array.from(new Set(jniList.map((j) => j.javaClass).filter((c): c is string => Boolean(c)))).slice(0, 8);
    globalWarnings.push(
      `Impor kripto native tidak teramati, tetapi ${jniCount} penanda kripto via JNI/JCE terdeteksi (${classes.join(', ') || 'kelas Java tidak terpastikan'}). Operasi kripto kemungkinan dilakukan melalui Java Cipher/Mac (JCE) dari kode native.`,
    );
  } else if (jniCount === 0 && totalImportCalls === 0) {
    globalWarnings.push('Tidak ada panggilan impor kripto native maupun penanda JNI/JCE (javax/crypto, Cipher, Mac, dll.) yang terdeteksi.');
  }
  const offsetByContext: Record<OffsetContext, number> = { stack: 0, jni: 0, data: 0, unknown: 0 };
  let constantsTotal = 0;
  const seenScan = new Set<string>();
  const uniqueScans: FuncScan[] = [];
  for (const f of families) {
    for (const fn of f.functions) {
      if (seenScan.has(fn.name)) continue;
      seenScan.add(fn.name);
      const sc = scanCache.get(fn.name);
      if (sc) uniqueScans.push(sc);
    }
  }
  for (const sc of uniqueScans) {
    constantsTotal += sc.constants.length;
    for (const o of sc.offsets) offsetByContext[o.context]++;
  }

  return {
    version: '1.1',
    generatedAt,
    fileName: summary.fileName,
    note: 'Seluruh inferensi peran dan urutan langkah bersifat heuristik/hipotesis berdasarkan analisis statis dan memerlukan verifikasi lebih lanjut.',
    families,
    cryptoJniCalls: jniList.slice(0, 400),
    summary: {
      familyCount: families.length,
      relevantFunctions: countedFuncs.size,
      disassembledRelevant: countedDisasm.size,
      cryptoImportCalls: totalImportCalls,
      cryptoJniCalls: jniCount,
      helperFunctions: helperNames.size,
      constantsCount: constantsTotal,
      offsetAccessCount: offsetByContext.stack + offsetByContext.jni + offsetByContext.data + offsetByContext.unknown,
      offsetAccessByContext: offsetByContext,
      truncatedFunctions: truncatedFuncCount,
    },
    warnings: globalWarnings,
  };

  function isCryptoOrigin(s: MappedStringItem): boolean {
    return CRYPTO_STRING_RE.test(s.text) && !isFormatPrefix(extractPrefixCandidate(s.text) ?? '');
  }
}

function countByContext(offs: FlowOffsetAccessEntry[]): Record<OffsetContext, number> {
  const out: Record<OffsetContext, number> = { stack: 0, jni: 0, data: 0, unknown: 0 };
  for (const o of offs) out[o.context]++;
  return out;
}

function roleLabel(role: CryptoRole): string {
  switch (role) {
    case 'kdf':
      return 'derivasi kunci (KDF)';
    case 'enc':
      return 'enkripsi (AES-GCM / cipher)';
    case 'mac':
      return 'integritas (HMAC)';
    case 'aad':
      return 'AAD (updateAAD)';
    case 'hash':
      return 'hash (SHA)';
  }
}

function confFromCount(n: number, highAt: number): ConfidenceLevel {
  if (n >= highAt) return 'high';
  if (n >= 2) return 'medium';
  return 'low';
}

/** Kumpulkan bukti per peran kripto (KDF/enkripsi/MAC/AAD/hash) dari JNI/JCE, string, dan impor native. */
function computeRoleEvidence(
  fns: FnInfo[],
  scanFn: (fn: FnInfo) => FuncScan,
  strings: FlowStringEntry[],
): FlowCryptoRoleEvidence[] {
  interface Acc {
    functions: Set<string>;
    strings: Set<string>;
    imports: Set<string>;
    jni: Set<string>;
    markers: Set<string>;
  }
  const mk = (): Acc => ({ functions: new Set(), strings: new Set(), imports: new Set(), jni: new Set(), markers: new Set() });
  const acc: Record<CryptoRole, Acc> = { kdf: mk(), enc: mk(), mac: mk(), aad: mk(), hash: mk() };

  for (const fn of fns) {
    const scan = scanFn(fn);
    const jni = scan.jni;
    const has = (pred: (j: FlowCryptoJniCall) => boolean): boolean => jni.some(pred);
    const classNames = jni.filter((j) => j.kind === 'class' || j.kind === 'spec').map((j) => simpleName(j.javaClass ?? j.marker));
    const hasCipher = classNames.includes('Cipher');
    const hasMac = classNames.includes('Mac');
    const hasDigest = classNames.includes('MessageDigest');
    const note = (role: CryptoRole, j: FlowCryptoJniCall, marker: string): void => {
      acc[role].functions.add(fn.name);
      acc[role].jni.add(`${fn.name}${j.pc ? ` @ ${j.pc}` : ''}: ${j.marker}${j.kind === 'method' ? ' (metode)' : ''}`);
      acc[role].markers.add(`${fn.name}:${marker}`);
    };
    for (const j of jni) {
      const m = j.marker;
      if (j.kind === 'class' && simpleName(m) === 'Cipher') note('enc', j, 'Cipher');
      else if (/^AES\/GCM\//i.test(m) || /^AES-?\d+-?GCM$/i.test(m)) note('enc', j, 'AES/GCM');
      else if (/AES\/(CBC|CTR|ECB|CCM)\//i.test(m)) note('enc', j, 'AES');
      else if (j.kind === 'spec' && simpleName(m) === 'GCMParameterSpec') note('enc', j, 'GCMParameterSpec');
      else if (j.kind === 'spec' && simpleName(m) === 'IvParameterSpec') note('enc', j, 'IvParameterSpec');
      else if (j.kind === 'spec' && simpleName(m) === 'SecretKeySpec' && (hasCipher || hasMac)) {
        if (hasCipher) note('enc', j, 'SecretKeySpec');
        if (hasMac) note('mac', j, 'SecretKeySpec');
      } else if (j.kind === 'method' && j.javaMethod === 'doFinal') {
        if (hasCipher) note('enc', j, 'doFinal');
        if (hasMac) note('mac', j, 'doFinal');
      } else if (j.kind === 'method' && j.javaMethod === 'updateAAD') {
        note('aad', j, 'updateAAD');
        if (hasCipher) note('enc', j, 'updateAAD');
      } else if (j.kind === 'method' && (j.javaMethod === 'init' || j.javaMethod === 'getInstance')) {
        if (hasCipher) note('enc', j, j.javaMethod);
        if (hasMac) note('mac', j, j.javaMethod);
        if (hasDigest) note('hash', j, j.javaMethod);
      } else if (j.kind === 'class' && simpleName(m) === 'Mac') note('mac', j, 'Mac');
      else if (/^Hmac/i.test(m)) note('mac', j, 'Hmac');
      else if (j.kind === 'class' && simpleName(m) === 'MessageDigest') note('hash', j, 'MessageDigest');
      else if (/^SHA(?:3)?-\d+$/i.test(m)) note('hash', j, 'SHA');
      else if (j.kind === 'kdf') {
        acc.kdf.functions.add(fn.name);
        acc.kdf.jni.add(`${fn.name}: ${j.marker}`);
        acc.kdf.markers.add(`${fn.name}:${j.marker}`);
      }
    }
    void has;

    for (const imp of scan.imports) {
      const n = imp.name;
      const role: CryptoRole | null = /argon2|pbkdf2|hkdf|scrypt/i.test(n)
        ? 'kdf'
        : /hmac|poly1305/i.test(n)
          ? 'mac'
          : /evp_(en|de)crypt|evp_cipher|chacha|aes|encrypt|decrypt|gcm/i.test(n)
            ? 'enc'
            : /sha|md5|digest|hash/i.test(n)
              ? 'hash'
              : null;
      if (!role) continue;
      acc[role].functions.add(fn.name);
      acc[role].imports.add(n);
      acc[role].markers.add(`${fn.name}:import:${n}`);
    }
    for (const rs of fn.refStrings) {
      if (/HKDF|PBKDF2|argon2|scrypt/i.test(rs.text) || /password/i.test(rs.text)) {
        acc.kdf.functions.add(fn.name);
        acc.kdf.strings.add(rs.text.slice(0, 96));
        acc.kdf.markers.add(`${fn.name}:str:${rs.text.slice(0, 24)}`);
      }
    }
  }
  for (const s of strings) {
    if (s.origin === 'jce') continue;
    if (/HKDF|PBKDF2|argon2|scrypt|password/i.test(s.text)) {
      acc.kdf.strings.add(s.text.slice(0, 96));
      acc.kdf.markers.add(`str:${s.text.slice(0, 24)}`);
    }
  }

  const out: FlowCryptoRoleEvidence[] = [];
  const notes: Record<CryptoRole, string> = {
    kdf: 'indikasi derivasi kunci dari string HKDF/password/PBKDF2 atau impor KDF',
    enc: 'indikasi enkripsi dari kelas Cipher, transformasi AES/GCM, spec, dan doFinal',
    mac: 'indikasi integritas dari kelas Mac, HmacSHA*, dan doFinal',
    aad: 'indikasi penanganan AAD dari metode updateAAD',
    hash: 'indikasi hash dari MessageDigest/SHA-*',
  };
  for (const role of ['kdf', 'enc', 'mac', 'aad', 'hash'] as CryptoRole[]) {
    const a = acc[role];
    if (a.markers.size === 0) continue;
    const highAt = role === 'enc' ? 4 : 3;
    let conf = confFromCount(a.markers.size, highAt);
    if (role === 'kdf' && conf === 'high') conf = 'medium';
    out.push({
      role,
      functions: Array.from(a.functions).slice(0, 8),
      strings: Array.from(a.strings).slice(0, 6),
      imports: Array.from(a.imports).slice(0, 8),
      jni: Array.from(a.jni).slice(0, 10),
      confidence: conf,
      note: notes[role],
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Draf spesifikasi format
// ---------------------------------------------------------------------------

function asciiOfValue(hex: string, littleEndian: boolean): string {
  let h = hex.replace(/^0x/i, '');
  if (h.length % 2 === 1) h = `0${h}`;
  const bytes: number[] = [];
  for (let i = 0; i < h.length; i += 2) bytes.push(Number.parseInt(h.slice(i, i + 2), 16));
  const ordered = littleEndian ? bytes.reverse() : bytes;
  return ordered.map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '\u0000')).join('');
}

function minConf(a: ConfidenceLevel, b: ConfidenceLevel): ConfidenceLevel {
  const rank = { low: 0, medium: 1, high: 2 } as const;
  return rank[a] <= rank[b] ? a : b;
}

export function buildFormatSpecAnalysis(flow: CryptoFlowJson): FormatSpecJson {
  const families: FormatSpecFamily[] = flow.families.map((fam) => {
    const famWarnings: string[] = ['Draf otomatis, perlu verifikasi manual terhadap alur kontrol dan buffer aktual.'];

    // --- String konteks / versi ---
    const formatStrings = fam.strings.filter((s) => s.origin !== 'jce');
    const contextStrings: FormatSpecContextString[] = [];
    const versionHints: string[] = [];
    for (const s of formatStrings) {
      if (isKdfContextString(s.text)) {
        contextStrings.push({
          text: s.text,
          role: 'KDF info / context string (hipotesis)',
          confidence: 'medium',
          alternatives: [{ role: 'versi / header (hipotesis)', confidence: 'low' }],
        });
      } else if (s.origin !== 'crypto' && /ver|v\d+|fmt|magic|header|cfg/i.test(s.text)) {
        versionHints.push(s.text);
      }
    }
    const versionHintsCapped = versionHints.slice(0, 8);

    const roleMap = new Map<CryptoRole, FlowCryptoRoleEvidence>();
    for (const r of fam.cryptoRoles) roleMap.set(r.role, r);
    const helperLinkConf = (fnName: string): ConfidenceLevel | null => {
      const link = fam.helpers.find((h) => h.helper === fnName);
      return link ? link.confidence : null;
    };
    // Keyakinan dibatasi oleh keyakinan hubungan helper -> famili (bila peran berasal dari helper)
    const limitByLink = (ev: FlowCryptoRoleEvidence): ConfidenceLevel => {
      let conf = ev.confidence;
      const fromHelperOnly = ev.functions.length > 0 && ev.functions.every((f) => helperLinkConf(f) !== null);
      if (fromHelperOnly) {
        const confs = ev.functions.map((f) => helperLinkConf(f) as ConfidenceLevel);
        const best = confs.reduce<ConfidenceLevel>((x, y) => (x === 'high' || y === 'high' ? 'high' : x === 'medium' || y === 'medium' ? 'medium' : 'low'), 'low');
        conf = minConf(conf, best);
      }
      return conf;
    };
    const sampleConsts = fam.constants
      .filter((c) => c.kind !== 'add_sub_imm' && c.kind !== 'adrp_add')
      .slice(0, 4)
      .map((c) => `${c.hex} (${c.value}) @ ${c.func} ${c.pc}`);

    const steps: FormatSpecStep[] = [];
    let stepNum = 1;
    const famFns = fam.functions.filter((f) => f.role !== 'jni-entry').map((f) => f.name);

    // 1) Identifikasi string konteks / versi
    if (formatStrings.length > 0 && fam.kind !== 'crypto_core') {
      const evStrings = (contextStrings.length > 0 ? contextStrings.map((c) => c.text) : formatStrings.map((s) => s.text)).slice(0, 4);
      steps.push({
        step: stepNum++,
        phase: 'Identifikasi string konteks / versi',
        description:
          contextStrings.length > 0
            ? `String berprefix ${fam.prefix} memuat kata kunci KDF (HKDF/password/AES-256-GCM) dan dibaca sebagai KDF info / context string (hipotesis); belum ada bukti byte magic biner sehingga tidak diperlakukan sebagai header pada offset tertentu.`
            : `Pengenalan prefix/versi format berdasarkan string yang teramati pada famili ${fam.prefix} (hipotesis).`,
        evidenceFunctions: famFns.slice(0, 3),
        evidenceImports: [],
        evidenceConstants: [],
        evidenceStrings: evStrings,
        evidenceJni: [],
        confidence: contextStrings.length > 0 ? 'medium' : versionHintsCapped.length > 0 ? 'medium' : 'low',
      });
    }

    // 2) Derivasi kunci
    const kdf = roleMap.get('kdf');
    if (kdf) {
      steps.push({
        step: stepNum++,
        phase: 'Derivasi kunci (HKDF / password)',
        description: `Indikasi derivasi kunci dari ${kdf.strings.length > 0 ? 'string HKDF/password' : 'penanda KDF'}${kdf.imports.length > 0 ? ' dan impor KDF native' : ''} (hipotesis). ${roleMap.has('mac') ? 'Primitif HMAC pada helper terkait konsisten dengan HKDF-HMAC, namun belum terverifikasi.' : ''}`.trim(),
        evidenceFunctions: kdf.functions.length > 0 ? kdf.functions : famFns.slice(0, 3),
        evidenceImports: kdf.imports,
        evidenceConstants: sampleConsts,
        evidenceStrings: kdf.strings,
        evidenceJni: kdf.jni,
        confidence: limitByLink(kdf) === 'high' ? 'medium' : limitByLink(kdf),
      });
    }

    // 3) Enkripsi
    const enc = roleMap.get('enc');
    if (enc) {
      const viaJce = enc.jni.length > 0;
      steps.push({
        step: stepNum++,
        phase: viaJce ? 'Enkripsi (AES-256-GCM via JCE/JNI)' : 'Enkripsi (cipher native)',
        description: viaJce
          ? 'Indikasi enkripsi/dekripsi AES-GCM melalui javax.crypto.Cipher dari kode native lewat JNI (hipotesis); varian kunci 256-bit berasal dari string konteks, bukan dari parameter terverifikasi.'
          : 'Indikasi pemanggilan primitif cipher native pada fungsi terkait (hipotesis).',
        evidenceFunctions: enc.functions,
        evidenceImports: enc.imports,
        evidenceConstants: sampleConsts,
        evidenceStrings: fam.strings.filter((s) => /AES\/GCM|AES-?\d+-?GCM|GCMParameterSpec|SecretKeySpec|javax\/crypto\/Cipher/i.test(s.text)).map((s) => s.text.slice(0, 80)).slice(0, 5),
        evidenceJni: enc.jni,
        confidence: limitByLink(enc),
      });
    }

    // 4) Integritas
    const mac = roleMap.get('mac');
    if (mac) {
      const viaJce = mac.jni.length > 0;
      steps.push({
        step: stepNum++,
        phase: viaJce ? 'Integritas (HMAC-SHA256 via JCE/JNI)' : 'Integritas (hash/MAC native)',
        description: viaJce
          ? 'Indikasi verifikasi/pembuatan MAC melalui javax.crypto.Mac (HmacSHA256) dari kode native lewat JNI (hipotesis).'
          : 'Indikasi pemanggilan fungsi hash/MAC native untuk integritas data (hipotesis).',
        evidenceFunctions: mac.functions,
        evidenceImports: mac.imports,
        evidenceConstants: sampleConsts,
        evidenceStrings: fam.strings.filter((s) => /Hmac|javax\/crypto\/Mac/i.test(s.text)).map((s) => s.text.slice(0, 80)).slice(0, 4),
        evidenceJni: mac.jni,
        confidence: limitByLink(mac),
      });
    } else {
      const hash = roleMap.get('hash');
      if (hash) {
        steps.push({
          step: stepNum++,
          phase: 'Hash / verifikasi integritas',
          description: 'Indikasi pemanggilan fungsi hash (SHA/MessageDigest) untuk integritas atau derivasi (hipotesis).',
          evidenceFunctions: hash.functions,
          evidenceImports: hash.imports,
          evidenceConstants: sampleConsts,
          evidenceStrings: [],
          evidenceJni: hash.jni,
          confidence: limitByLink(hash),
        });
      }
    }

    // 5) AAD
    const aad = roleMap.get('aad');
    if (aad) {
      steps.push({
        step: stepNum++,
        phase: 'Penanganan AAD (updateAAD)',
        description: 'Metode updateAAD pada Cipher terdeteksi sehingga data terautentikasi tambahan (AAD) kemungkinan dimasukkan sebelum doFinal pada mode GCM (hipotesis).',
        evidenceFunctions: aad.functions,
        evidenceImports: [],
        evidenceConstants: [],
        evidenceStrings: fam.strings.filter((s) => /updateAAD/.test(s.text)).map((s) => s.text),
        evidenceJni: aad.jni,
        confidence: limitByLink(aad),
      });
    }

    // --- Draf field ---
    const draftFields: FormatSpecFieldDraft[] = [];
    if (fam.kind === 'format') {
      const prefix = fam.prefix;
      // Bukti magic nyata: konstanta immediate yang menyusun byte ASCII prefix
      let magicEvidence: { func: string; pc: string; hex: string } | null = null;
      const magicFuncs = new Set<string>();
      if (prefix.length >= 3 && prefix.length <= 8) {
        for (const c of fam.constants) {
          if (c.kind === 'adrp_add' || c.kind === 'add_sub_imm') continue;
          const le = asciiOfValue(c.hex, true).replace(/\u0000+$/g, '');
          const be = asciiOfValue(c.hex, false).replace(/^\u0000+/g, '');
          if (le.toUpperCase() === prefix || be.toUpperCase() === prefix) {
            magicFuncs.add(c.func);
            if (!magicEvidence) magicEvidence = { func: c.func, pc: c.pc, hex: c.hex };
          }
        }
      }
      const standalone = formatStrings.some((s) => s.origin !== 'crypto' && s.text.trim() === prefix);
      if (magicEvidence) {
        draftFields.push({
          nameHypothesis: 'magic_or_prefix',
          typeEstimate: 'bytes / ASCII',
          sizeEstimate: `${prefix.length} byte (perkiraan)`,
          offset: '0x0',
          confidence: magicFuncs.size >= 2 ? 'high' : 'medium',
          notes: `Konstanta ${magicEvidence.hex} pada ${magicEvidence.func} @ ${magicEvidence.pc} menyusun byte "${prefix}" (bukti magic nyata). Offset 0x0 adalah asumsi awal buffer; perlu verifikasi.`,
        });
      } else if (standalone) {
        draftFields.push({
          nameHypothesis: 'magic_or_prefix_candidate',
          typeEstimate: 'bytes / ASCII',
          sizeEstimate: `${prefix.length} byte (perkiraan)`,
          offset: null,
          confidence: 'low',
          notes: `String "${prefix}" berdiri sendiri pada rodata, tetapi belum ada bukti penggunaan sebagai byte magic pada data; offset tidak ditetapkan.`,
        });
      }
      for (const cs of contextStrings.slice(0, 3)) {
        draftFields.push({
          nameHypothesis: 'kdf_info_candidate',
          typeEstimate: 'string konteks ASCII (input info HKDF, bukan field data)',
          sizeEstimate: `${cs.text.length} byte`,
          offset: null,
          confidence: cs.confidence,
          notes: `"${cs.text.slice(0, 64)}" — kandidat string info/konteks derivasi kunci (hipotesis). Alternatif: ${cs.alternatives.map((a) => `${a.role} [${a.confidence}]`).join(', ')}.`,
        });
      }
    }

    // Field dari akses data berbasis string/data jelas saja (stack/JNI/register-index tidak diikutsertakan)
    const uniqueOffsets = new Map<string, FlowOffsetAccessEntry>();
    for (const off of fam.offsetAccesses) {
      if (off.context !== 'data' || off.baseAddr === null) continue;
      if (off.offsetDec < 4 || off.offsetDec > 0x200) continue;
      const key = `${off.baseAddr}:${off.offsetHex}`;
      if (!uniqueOffsets.has(key)) uniqueOffsets.set(key, off);
    }
    for (const off of Array.from(uniqueOffsets.values()).slice(0, 12)) {
      draftFields.push({
        nameHypothesis: `field_at_${off.offsetHex}`,
        typeEstimate: 'unknown (perlu verifikasi)',
        sizeEstimate: 'belum terverifikasi',
        offset: off.offsetHex,
        confidence: 'low',
        notes: `Diakses oleh ${off.func} @ ${off.pc} (${off.mnemonic} ${off.opStr}); basis data ${off.baseAddr}`,
      });
    }
    if (uniqueOffsets.size === 0) {
      famWarnings.push('Tidak cukup bukti offset field: tidak ada akses offset berbasis string/data yang jelas (akses stack, tabel JNIEnv, dan register-index dikecualikan).');
    }

    // --- Parameter ---
    const parameters: FormatSpecParameter[] = [];
    const paramSeen = new Set<string>();
    const addParam = (p: FormatSpecParameter): void => {
      const k = `${p.name}|${p.source}`;
      if (paramSeen.has(k)) return;
      paramSeen.add(k);
      parameters.push(p);
    };
    for (const j of fam.cryptoJniCalls) {
      if (j.kind === 'algorithm' && /^AES\/GCM\//i.test(j.marker)) {
        addParam({ name: 'cipher_transformation', valueEstimate: j.marker, source: `${j.func}${j.pc ? ` @ ${j.pc}` : ''} (string JCE)`, confidence: 'medium' });
      } else if (j.kind === 'algorithm' && /^Hmac/i.test(j.marker)) {
        addParam({ name: 'mac_algorithm', valueEstimate: j.marker, source: `${j.func}${j.pc ? ` @ ${j.pc}` : ''} (string JCE)`, confidence: 'medium' });
      } else if (j.kind === 'algorithm' && /AES-?\d+-?GCM/i.test(j.marker) && j.func !== '-') {
        addParam({ name: 'cipher_variant_hint', valueEstimate: j.marker, source: `${j.func} (string konteks)`, confidence: 'low' });
      } else if (j.kind === 'kdf') {
        addParam({ name: 'kdf_hint', valueEstimate: j.marker, source: `${j.func} (string)`, confidence: 'low' });
      }
    }
    const knownSizes = new Set([12, 16, 24, 32, 64]);
    for (const c of fam.constants) {
      if (c.kind === 'add_sub_imm' || c.kind === 'adrp_add') continue;
      const n = Number(c.value);
      if (knownSizes.has(n)) {
        addParam({
          name: `kandidat_ukuran_${n}B`,
          valueEstimate: `${n} byte (${c.hex})`,
          source: `${c.func} @ ${c.pc}`,
          confidence: 'low',
        });
      }
    }

    if (steps.length === 0) {
      famWarnings.push('Urutan langkah kriptografi belum dapat diidentifikasi dari sampel disasm yang tersedia.');
    }
    famWarnings.push(...fam.warnings);

    return {
      prefix: fam.prefix,
      kind: fam.kind,
      status: 'draf otomatis, perlu verifikasi',
      versionHints: versionHintsCapped,
      contextStrings,
      helperFunctions: fam.helpers.map((h) => h.helper),
      steps,
      draftFields,
      parameters: parameters.slice(0, 20),
      warnings: famWarnings,
    };
  });

  return {
    version: '1.1',
    generatedAt: flow.generatedAt,
    fileName: flow.fileName,
    status: 'draf otomatis, perlu verifikasi',
    families,
    warnings: flow.warnings,
  };
}

function splitMarkdownByLines(
  prefixNum: string,
  baseName: string,
  title: string,
  lines: string[],
): Array<{ fileName: string; content: string }> {
  if (lines.length <= MAX_SPLIT_LINES) {
    return [{ fileName: `${prefixNum}_${baseName}.md`, content: lines.join('\n') }];
  }
  const letters = 'abcdefghijklmnopqrstuvwxyz';
  const out: Array<{ fileName: string; content: string }> = [];
  const chunkSize = MAX_SPLIT_LINES - 6;
  for (let i = 0, part = 0; i < lines.length; i += chunkSize, part++) {
    const suffix = part < letters.length ? letters[part] : `p${part + 1}`;
    const slice = lines.slice(i, i + chunkSize);
    out.push({
      fileName: `${prefixNum}${suffix}_${baseName}.md`,
      content: [
        `# ${title} — Bagian ${part + 1}`,
        '',
        ...slice,
        '',
      ].join('\n'),
    });
  }
  return out;
}

export function buildSplitCryptoFlowMdFiles(flow: CryptoFlowJson): Array<{ fileName: string; content: string }> {
  const s = flow.summary;
  const lines: string[] = [
    `# Crypto / Data Flow Reconstruction — ${flow.fileName}`,
    '',
    `> **Catatan**: ${flow.note}`,
    '',
    `- **Famili terdeteksi**: ${s.familyCount}`,
    `- **Fungsi relevan**: ${s.relevantFunctions} (${s.disassembledRelevant} ter-disasm; ${s.truncatedFunctions} terpotong)`,
    `- **Panggilan impor kripto (native)**: ${s.cryptoImportCalls}`,
    `- **Panggilan kripto via JNI/JCE (cryptoJniCalls)**: ${s.cryptoJniCalls}`,
    `- **Helper kripto**: ${s.helperFunctions}`,
    `- **Konstanta**: ${s.constantsCount}`,
    `- **Akses offset**: ${s.offsetAccessCount} (stack ${s.offsetAccessByContext.stack}, jni ${s.offsetAccessByContext.jni}, data ${s.offsetAccessByContext.data}, unknown ${s.offsetAccessByContext.unknown})`,
    '',
  ];

  if (flow.warnings.length > 0) {
    lines.push('## Catatan Global', '');
    for (const w of flow.warnings) lines.push(`- ${escCell(w)}`);
    lines.push('');
  }

  lines.push(`## Panggilan Kripto via JNI/JCE (${s.cryptoJniCalls})`, '');
  if (flow.cryptoJniCalls.length === 0) {
    lines.push('_Tidak ada penanda JNI/JCE (javax/crypto, java/security, Cipher, Mac, getInstance, init, doFinal, updateAAD, dll.) pada string yang direferensi fungsi._', '');
  } else {
    lines.push('| Fungsi | PC | Kelas Java | Metode | Penanda | String |', '| --- | --- | --- | --- | --- | --- |');
    for (const j of flow.cryptoJniCalls.slice(0, 80)) {
      lines.push(
        `| \`${escCell(j.func)}\` | \`${j.pc ?? '-'}\` | ${escCell(j.javaClass ?? '-')} | ${escCell(j.javaMethod ?? '-')} | \`${escCell(j.marker)}\` (${j.kind}) | \`${escCell(j.string.slice(0, 60))}\`${j.viaAdjacency ? ' _(berdekatan)_' : ''} |`,
      );
    }
    lines.push('');
  }

  for (const fam of flow.families) {
    const kindLabel = fam.kind === 'format' ? 'famili format' : fam.kind === 'crypto_core' ? 'helper kripto mandiri (tanpa famili format)' : 'string umum';
    lines.push(`## Famili: \`${fam.prefix}\` (${kindLabel})`, '');
    lines.push(`### String Terkait (${fam.strings.length})`, '');
    if (fam.strings.length === 0) {
      lines.push('_Tidak ada string pada famili ini._', '');
    } else {
      for (const st of fam.strings.slice(0, 24)) {
        lines.push(`- \`${st.addr || st.offset}\` (${st.length}B${st.origin === 'jce' ? ', JCE/JNI' : ''}) \`${escCell(st.text.slice(0, 90))}\` — xref: ${escCell(st.xrefFunction || '-')}`);
        if (st.bytesBeforeHex) lines.push(`  - Before (16B): \`${st.bytesBeforeHex}\``);
        if (st.bytesFromAddrHex) lines.push(`  - FromAddr (64B): \`${st.bytesFromAddrHex}\``);
        if (st.bytesAfterHex) lines.push(`  - After (32B): \`${st.bytesAfterHex}\``);
      }
      lines.push('');
    }

    lines.push(`### Urutan Fungsi Terkait (${fam.functions.length})`, '');
    if (fam.functions.length === 0) {
      lines.push('_Belum ada fungsi terkait terdeteksi._', '');
    } else {
      lines.push('| Addr | Fungsi | Peran | Ukuran | Disasm | Cakupan | Callers | Callees |', '| --- | --- | --- | --- | --- | --- | --- | --- |');
      for (const fn of fam.functions.slice(0, 40)) {
        const cov = fn.coveragePercent === null ? '-' : `${fn.coveragePercent}%${fn.expectedInsnCount ? ` (±${fn.expectedInsnCount}i)` : ''}`;
        lines.push(
          `| \`${fn.addr}\` | \`${escCell(fn.name)}\` | ${fn.role} | ${fn.size}B | ${fn.disassembled ? `ya (${fn.insnCount}i)` : 'belum'} | ${cov} | ${fn.callers.length} | ${fn.callees.length} |`,
        );
      }
      lines.push('');
    }

    if (fam.helpers.length > 0) {
      lines.push(`### Helper Kripto Terhubung (${fam.helpers.length})`, '');
      lines.push('| Helper | Peran | Jenis Hubungan | Keyakinan | Bukti |', '| --- | --- | --- | --- | --- |');
      for (const h of fam.helpers) {
        lines.push(`| \`${escCell(h.helper)}\` | ${escCell(h.roles.join(', ') || '-')} | ${h.linkType} | \`${h.confidence}\` | ${escCell(h.evidence)} |`);
      }
      lines.push('');
    }

    if (fam.cryptoRoles.length > 0) {
      lines.push(`### Peran Kripto Berbasis Bukti (${fam.cryptoRoles.length})`, '');
      for (const r of fam.cryptoRoles) {
        lines.push(`- **${roleLabel(r.role)}** _(keyakinan: \`${r.confidence}\`)_ — ${escCell(r.note)}`);
        if (r.functions.length > 0) lines.push(`  - Fungsi: ${r.functions.map((f) => `\`${escCell(f)}\``).join(', ')}`);
        if (r.jni.length > 0) lines.push(`  - JNI/JCE: ${r.jni.slice(0, 6).map((j) => `\`${escCell(j)}\``).join(', ')}`);
        if (r.imports.length > 0) lines.push(`  - Impor: ${r.imports.map((i) => `\`${escCell(i)}\``).join(', ')}`);
        if (r.strings.length > 0) lines.push(`  - String: ${r.strings.slice(0, 3).map((x) => `\`${escCell(x)}\``).join(', ')}`);
      }
      lines.push('');
    }

    lines.push(`### Panggilan Impor Kripto Native (${fam.imports.length})`, '');
    if (fam.imports.length === 0) {
      lines.push(
        fam.cryptoJniCalls.some((j) => !j.viaAdjacency)
          ? `_Tidak ada impor kripto native; kripto terdeteksi via JNI/JCE (${fam.cryptoJniCalls.filter((j) => !j.viaAdjacency).length} penanda, lihat tabel di atas)._`
          : '_Tidak ada impor kripto native maupun penanda JNI/JCE yang teramati pada fungsi yang ter-disasm._',
        '',
      );
    } else {
      lines.push('| Impor | Library | GOT | PLT | Call Site PC | Caller |', '| --- | --- | --- | --- | --- | --- |');
      for (const imp of fam.imports.slice(0, 40)) {
        lines.push(
          `| \`${escCell(imp.name)}\` | \`${escCell(imp.library)}\` | \`${imp.gotAddr ?? '-'}\` | \`${imp.pltAddr ?? '-'}\` | \`${imp.callSitePc ?? '-'}\` | \`${escCell(imp.callerFunc)}\` |`,
        );
      }
      lines.push('');
    }

    if (fam.cryptoJniCalls.length > 0) {
      lines.push(`### JNI/JCE pada Famili (${fam.cryptoJniCalls.length})`, '');
      lines.push('| Fungsi | PC | Kelas Java | Metode | Penanda |', '| --- | --- | --- | --- | --- |');
      for (const j of fam.cryptoJniCalls.slice(0, 40)) {
        lines.push(`| \`${escCell(j.func)}\` | \`${j.pc ?? '-'}\` | ${escCell(j.javaClass ?? '-')} | ${escCell(j.javaMethod ?? '-')} | \`${escCell(j.marker)}\` (${j.kind}) |`);
      }
      lines.push('');
    }

    if (fam.constants.length > 0) {
      lines.push(`### Konstanta Terdeteksi (${fam.constants.length})`, '');
      lines.push('| Fungsi | PC | Reg | Hex | Desimal | Sumber | Jumlah |', '| --- | --- | --- | --- | --- | --- | --- |');
      for (const c of fam.constants.slice(0, 60)) {
        lines.push(`| \`${escCell(c.func)}\` | \`${c.pc}\` | \`${c.reg}\` | \`${c.hex}\` | ${c.value} | ${escCell(c.kind + (c.note ? `: ${c.note}` : ''))} | ${c.occurrences} |`);
      }
      lines.push('');
    }

    if (fam.offsetAccesses.length > 0) {
      const byCtx = countByContext(fam.offsetAccesses);
      lines.push(
        `### Pola Akses Offset (${fam.offsetAccesses.length}; stack ${byCtx.stack}, jni ${byCtx.jni}, data ${byCtx.data}, unknown ${byCtx.unknown})`,
        '',
      );
      lines.push('| Fungsi | PC | Konteks | Instruksi | Offset | Basis |', '| --- | --- | --- | --- | --- | --- |');
      const order: Record<OffsetContext, number> = { data: 0, jni: 1, unknown: 2, stack: 3 };
      const sorted = [...fam.offsetAccesses].sort((a, b) => order[a.context] - order[b.context]);
      for (const off of sorted.slice(0, 50)) {
        lines.push(
          `| \`${escCell(off.func)}\` | \`${off.pc}\` | ${off.context} | \`${escCell(`${off.mnemonic} ${off.opStr}`)}\` | \`${off.offsetHex}\` | \`${off.baseAddr ?? off.baseReg}\` |`,
        );
      }
      lines.push('');
    }

    if (fam.inferredRoles.length > 0) {
      lines.push(`### Peran Hipotesis & Keyakinan (${fam.inferredRoles.length})`, '');
      lines.push('| Item | Peran (Hipotesis) | Keyakinan | Alasan | Alternatif |', '| --- | --- | --- | --- | --- |');
      for (const r of fam.inferredRoles.slice(0, 40)) {
        const alt = (r.alternatives ?? []).map((a) => `${a.role} [${a.confidence}]`).join('; ') || '-';
        lines.push(`| \`${escCell(r.item.slice(0, 64))}\` | ${escCell(r.role)} | \`${r.confidence}\` | ${escCell(r.reason)} | ${escCell(alt)} |`);
      }
      lines.push('');
    }

    if (fam.warnings.length > 0) {
      lines.push(`### Ketidakpastian / Warning (${fam.warnings.length})`, '');
      for (const w of fam.warnings) lines.push(`- ${escCell(w)}`);
      lines.push('');
    }
  }

  return splitMarkdownByLines('11', 'crypto_flow', 'Crypto / Data Flow Reconstruction', lines);
}

export function buildSplitFormatSpecMdFiles(spec: FormatSpecJson): Array<{ fileName: string; content: string }> {
  const lines: string[] = [
    `# Draft Format Specification — ${spec.fileName}`,
    '',
    `> **Status**: ${spec.status}. Dokumen ini adalah spesifikasi terstruktur hasil inferensi statis, bukan kode program.`,
    '',
  ];
  if (spec.warnings.length > 0) {
    for (const w of spec.warnings) lines.push(`- ${escCell(w)}`);
    lines.push('');
  }

  for (const fam of spec.families) {
    lines.push(`## Famili: \`${fam.prefix}\` (${fam.status})`, '');
    if (fam.helperFunctions.length > 0) {
      lines.push(`_Helper kripto pendukung:_ ${fam.helperFunctions.map((h) => `\`${escCell(h)}\``).join(', ')}`, '');
    }
    if (fam.contextStrings.length > 0) {
      lines.push('### String Konteks (KDF info / context, hipotesis)', '');
      for (const c of fam.contextStrings) {
        lines.push(`- \`${escCell(c.text)}\` — ${escCell(c.role)} [\`${c.confidence}\`]; alternatif: ${c.alternatives.map((a) => `${escCell(a.role)} [\`${a.confidence}\`]`).join(', ')}`);
      }
      lines.push('');
    }
    if (fam.versionHints.length > 0) {
      lines.push('### Hint Header / Versi', '');
      for (const h of fam.versionHints) lines.push(`- \`${escCell(h)}\``);
      lines.push('');
    }

    lines.push('### Urutan Langkah Teramati', '');
    if (fam.steps.length === 0) {
      lines.push('_Belum cukup bukti statis untuk menyusun langkah kriptografi._', '');
    } else {
      for (const st of fam.steps) {
        lines.push(`${st.step}. **${st.phase}** _(keyakinan: \`${st.confidence}\`)_ — ${st.description}`);
        if (st.evidenceFunctions.length > 0) lines.push(`   - Fungsi pendukung: ${st.evidenceFunctions.map((f) => `\`${escCell(f)}\``).join(', ')}`);
        if (st.evidenceStrings.length > 0) lines.push(`   - String pendukung: ${st.evidenceStrings.map((x) => `\`${escCell(x.slice(0, 80))}\``).join(', ')}`);
        if (st.evidenceJni.length > 0) lines.push(`   - JNI/JCE: ${st.evidenceJni.map((j) => `\`${escCell(j)}\``).join(', ')}`);
        if (st.evidenceImports.length > 0) lines.push(`   - Impor pendukung: ${st.evidenceImports.map((i) => `\`${escCell(i)}\``).join(', ')}`);
        if (st.evidenceConstants.length > 0) lines.push(`   - Konstanta sampel: ${st.evidenceConstants.map((c) => `\`${escCell(c)}\``).join(', ')}`);
      }
      lines.push('');
    }

    lines.push('### Draf Susunan Field (draf otomatis, perlu verifikasi)', '');
    if (fam.draftFields.length === 0) {
      lines.push('_Belum ada field yang cukup bukti (offset stack/JNI/register-index dikecualikan)._', '');
    } else {
      lines.push('| Nama Hipotesis | Tipe Perkiraan | Ukuran | Offset | Keyakinan | Catatan |', '| --- | --- | --- | --- | --- | --- |');
      for (const fld of fam.draftFields) {
        lines.push(
          `| \`${escCell(fld.nameHypothesis)}\` | ${escCell(fld.typeEstimate)} | ${escCell(fld.sizeEstimate)} | \`${fld.offset ?? '-'}\` | \`${fld.confidence}\` | ${escCell(fld.notes)} |`,
        );
      }
      lines.push('');
    }

    if (fam.parameters.length > 0) {
      lines.push('### Kandidat Parameter (dari string JCE / konstanta)', '');
      lines.push('| Nama | Estimasi Nilai | Sumber | Keyakinan |', '| --- | --- | --- | --- |');
      for (const p of fam.parameters) {
        lines.push(`| \`${escCell(p.name)}\` | ${escCell(p.valueEstimate)} | \`${escCell(p.source)}\` | \`${p.confidence}\` |`);
      }
      lines.push('');
    }

    if (fam.warnings.length > 0) {
      lines.push('### Catatan & Ketidakpastian', '');
      for (const w of fam.warnings) lines.push(`- ${escCell(w)}`);
      lines.push('');
    }
  }

  return splitMarkdownByLines('12', 'format_spec', 'Draft Format Specification', lines);
}
