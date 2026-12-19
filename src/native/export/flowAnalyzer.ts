import type { DisasmFunctionResult } from '../../core/types/elf';
import { formatHex } from '../../core/ui/format';
import { extractNativeConstants64, extractOffsetAccesses } from '../disasm/nativeConstants';
import { CRYPTO_STRING_RE, classifyImportCategory, type MappedAnalysisJson, type MappedStringItem } from './mappedReport';
import type { NativeAnalysisSummary } from '../types';

const MAX_SPLIT_LINES = 500;

export type ConfidenceLevel = 'high' | 'medium' | 'low';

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
}

export interface FlowFunctionEntry {
  addr: string;
  name: string;
  size: number;
  disassembled: boolean;
  insnCount: number;
  callers: string[];
  callees: string[];
  refStrings: Array<{ addr: string; text: string }>;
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

export interface FlowConstantEntry {
  func: string;
  value: string;
  hex: string;
  pc: string;
  reg: string;
}

export interface FlowOffsetAccessEntry {
  func: string;
  pc: string;
  mnemonic: string;
  opStr: string;
  offsetHex: string;
  offsetDec: number;
  baseAddr: string | null;
}

export interface FlowInferredRole {
  item: string;
  role: string;
  confidence: ConfidenceLevel;
  reason: string;
}

export interface FlowFamily {
  prefix: string;
  strings: FlowStringEntry[];
  functions: FlowFunctionEntry[];
  imports: FlowImportCallEntry[];
  constants: FlowConstantEntry[];
  offsetAccesses: FlowOffsetAccessEntry[];
  inferredRoles: FlowInferredRole[];
  warnings: string[];
}

export interface CryptoFlowJson {
  version: '1.0';
  generatedAt: string;
  fileName: string;
  note: string;
  families: FlowFamily[];
  summary: {
    familyCount: number;
    relevantFunctions: number;
    disassembledRelevant: number;
    cryptoImportCalls: number;
    constantsCount: number;
    offsetAccessCount: number;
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

export interface FormatSpecFamily {
  prefix: string;
  status: string;
  versionHints: string[];
  steps: FormatSpecStep[];
  draftFields: FormatSpecFieldDraft[];
  parameters: FormatSpecParameter[];
  warnings: string[];
}

export interface FormatSpecJson {
  version: '1.0';
  generatedAt: string;
  fileName: string;
  status: string;
  families: FormatSpecFamily[];
  warnings: string[];
}

function escCell(s: string): string {
  return s.replace(/\|/g, '\\|').replace(/`/g, "'").replace(/[\r\n]+/g, ' ');
}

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

function toFlowString(s: MappedStringItem): FlowStringEntry {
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
  };
}

function inferRoleFromText(text: string): { role: string; confidence: ConfidenceLevel; reason: string } | null {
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
    return { role: 'header / versi / panjang field (hipotesis)', confidence: 'low', reason: `akses offset awal +0x${offsetDec.toString(16)} lazim untuk field header` };
  }
  if (offsetDec === 0x10 || offsetDec === 0x18 || offsetDec === 0x20) {
    return { role: 'metadata / salt / nonce / field terstruktur (hipotesis)', confidence: 'low', reason: `akses offset +0x${offsetDec.toString(16)} dari base string/struct; perlu verifikasi dinamis/manual` };
  }
  return null;
}

function detectGroupedPrefixes(headerStrings: MappedStringItem[], cryptoStrings: MappedStringItem[]): Map<string, MappedStringItem[]> {
  const counts = new Map<string, number>();
  for (const s of headerStrings) {
    const p = extractPrefixCandidate(s.text);
    if (p) counts.set(p, (counts.get(p) ?? 0) + 1);
  }

  const groups = new Map<string, MappedStringItem[]>();
  for (const s of headerStrings) {
    const p = extractPrefixCandidate(s.text);
    const key = p && (counts.get(p) ?? 0) >= 1 ? p : 'GENERAL';
    let list = groups.get(key);
    if (!list) {
      list = [];
      groups.set(key, list);
    }
    list.push(s);
  }

  // Sertakan string crypto ke famili yang cocok prefix atau ke famili CRYPTO_CORE
  for (const s of cryptoStrings) {
    const p = extractPrefixCandidate(s.text);
    const key = p && groups.has(p) ? p : 'CRYPTO_CORE';
    let list = groups.get(key);
    if (!list) {
      list = [];
      groups.set(key, list);
    }
    list.push(s);
  }

  if (groups.size === 0) {
    groups.set('GENERAL', []);
  }
  return groups;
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

export function buildCryptoFlowAnalysis(
  summary: NativeAnalysisSummary,
  analysis: MappedAnalysisJson,
  disasms: DisasmFunctionResult[],
): CryptoFlowJson {
  const generatedAt = new Date().toISOString();
  const globalWarnings: string[] = [];

  const validFuncSet = new Set(
    summary.symbols.filter((s) => !s.kind || s.kind === 'FUNC').map((s) => s.address),
  );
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

  const groups = detectGroupedPrefixes(analysis.strings.header, analysis.strings.crypto);
  const fnByName = new Map<string, MappedAnalysisJson['functions'][number]>();
  for (const fn of analysis.functions) fnByName.set(fn.name, fn);

  const families: FlowFamily[] = [];
  let totalRelevantFuncs = 0;
  let totalDisasmRelevant = 0;
  let totalImportCalls = 0;
  let totalConstants = 0;
  let totalOffsets = 0;

  for (const [prefix, strItems] of groups.entries()) {
    const famWarnings: string[] = [];
    const flowStrings = strItems.slice(0, 60).map(toFlowString);
    if (strItems.length > 60) {
      famWarnings.push(`String pada famili ${prefix} dibatasi 60 dari ${strItems.length} item.`);
    }

    const fnAddrSet = new Set<number>();
    const fnMap = new Map<string, MappedAnalysisJson['functions'][number]>();

    // Hubungkan fungsi lewat xref string
    for (const s of strItems) {
      if (!s.xrefFunction) continue;
      for (const name of s.xrefFunction.split(',').map((n) => n.trim()).filter(Boolean)) {
        const fn = fnByName.get(name);
        if (fn) {
          fnMap.set(fn.name, fn);
          const addr = Number.parseInt(fn.addr, 16);
          if (Number.isFinite(addr)) fnAddrSet.add(addr);
        }
      }
    }

    // Untuk famili CRYPTO_CORE, sertakan juga fungsi valid yang memanggil impor crypto
    if (prefix === 'CRYPTO_CORE' || fnMap.size === 0) {
      for (const fn of analysis.functions) {
        if (fnMap.size >= 40) break;
        const callsCrypto = fn.callees.some(
          (c) => cryptoImportByName.has(c) || cryptoImportByName.has(c.replace(/@plt$/i, '')),
        );
        if (callsCrypto) {
          fnMap.set(fn.name, fn);
          const addr = Number.parseInt(fn.addr, 16);
          if (Number.isFinite(addr)) fnAddrSet.add(addr);
        }
      }
    }

    const flowFuncs: FlowFunctionEntry[] = [];
    const famImports: FlowImportCallEntry[] = [];
    const famConstants: FlowConstantEntry[] = [];
    const famOffsets: FlowOffsetAccessEntry[] = [];
    const famRoles: FlowInferredRole[] = [];
    const roleSeen = new Set<string>();

    const addRole = (item: string, role: string, confidence: ConfidenceLevel, reason: string) => {
      const k = `${item}|${role}`;
      if (roleSeen.has(k)) return;
      roleSeen.add(k);
      famRoles.push({ item, role, confidence, reason });
    };

    for (const s of flowStrings) {
      const r = inferRoleFromText(s.text);
      if (r) addRole(`${s.addr || s.offset}: ${s.text.slice(0, 48)}`, r.role, r.confidence, r.reason);
    }

    // Urutkan fungsi berdasarkan jumlah referensi (callers + callees + refStrings)
    const orderedFns = Array.from(fnMap.values()).sort(
      (a, b) =>
        b.refStrings.length + b.callees.length - (a.refStrings.length + a.callees.length),
    );

    for (const fn of orderedFns) {
      const addr = Number.parseInt(fn.addr, 16);
      const dis = Number.isFinite(addr) ? disasmByAddr.get(addr) : undefined;
      if (dis) totalDisasmRelevant++;
      flowFuncs.push({
        addr: fn.addr,
        name: fn.name,
        size: fn.size,
        disassembled: Boolean(dis),
        insnCount: dis ? dis.insnCount : fn.insnCount,
        callers: fn.callers.slice(0, 12),
        callees: fn.callees.slice(0, 16),
        refStrings: fn.refStrings.slice(0, 12),
      });

      if (!dis) {
        famWarnings.push(`Fungsi ${fn.name} (${fn.addr}) belum ter-disasm penuh (parsial/batas batch).`);
        continue;
      }

      // Ekstrak panggilan impor kripto dari instruksi disasm
      for (const insn of dis.instructions) {
        if (insn.targetAddr && cryptoImportByPlt.has(insn.targetAddr)) {
          const imp = cryptoImportByPlt.get(insn.targetAddr)!;
          famImports.push({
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

      // Ekstrak konstanta 64-bit MOVZ/MOVK
      for (const c of extractNativeConstants64(dis.instructions).slice(0, 20)) {
        famConstants.push({
          func: fn.name,
          value: c.value,
          hex: c.hex,
          pc: formatHex(c.pc),
          reg: c.reg,
        });
      }

      // Ekstrak akses offset (+0x10 / +0x18 / dll)
      for (const off of extractOffsetAccesses(dis.instructions, fn.name, addr, 25)) {
        famOffsets.push({
          func: off.func,
          pc: formatHex(off.pc),
          mnemonic: off.mnemonic,
          opStr: off.opStr,
          offsetHex: off.offsetHex,
          offsetDec: off.offsetDec,
          baseAddr: off.baseAddr ? formatHex(off.baseAddr) : null,
        });
        const r = inferRoleFromOffset(off.offsetDec);
        if (r) addRole(`${off.func} @ ${formatHex(off.pc)} (${off.offsetHex})`, r.role, r.confidence, r.reason);
      }
    }

    if (flowFuncs.length === 0) {
      famWarnings.push(`Belum ada xref fungsi langsung terdeteksi untuk famili ${prefix}.`);
    }
    if (famImports.length === 0) {
      famWarnings.push(`Tidak ada panggilan impor kripto teramati dari fungsi yang sudah di-disasm pada famili ${prefix}.`);
    }

    totalRelevantFuncs += flowFuncs.length;
    totalImportCalls += famImports.length;
    totalConstants += famConstants.length;
    totalOffsets += famOffsets.length;

    families.push({
      prefix,
      strings: flowStrings,
      functions: flowFuncs,
      imports: famImports,
      constants: famConstants,
      offsetAccesses: famOffsets,
      inferredRoles: famRoles,
      warnings: famWarnings,
    });
  }

  if (disasmByAddr.size === 0) {
    globalWarnings.push('Belum ada fungsi FUNC valid yang ter-disasm; sebagian besar metrik alur/offset/konstanta masih kosong.');
  }

  return {
    version: '1.0',
    generatedAt,
    fileName: summary.fileName,
    note: 'Seluruh inferensi peran dan urutan langkah bersifat heuristik/hipotesis berdasarkan analisis statis dan memerlukan verifikasi lebih lanjut.',
    families,
    summary: {
      familyCount: families.length,
      relevantFunctions: totalRelevantFuncs,
      disassembledRelevant: totalDisasmRelevant,
      cryptoImportCalls: totalImportCalls,
      constantsCount: totalConstants,
      offsetAccessCount: totalOffsets,
    },
    warnings: globalWarnings,
  };
}

export function buildFormatSpecAnalysis(flow: CryptoFlowJson): FormatSpecJson {
  const families: FormatSpecFamily[] = flow.families.map((fam) => {
    const versionHints = fam.strings
      .map((s) => s.text)
      .filter((t) => /ver|v\d+|fmt|magic|header|1ft|cfg/i.test(t))
      .slice(0, 8);

    const steps: FormatSpecStep[] = [];
    const kdfImps = fam.imports.filter((i) => /argon2|pbkdf2|hkdf|scrypt/i.test(i.name));
    const encImps = fam.imports.filter((i) => /evp_|chacha|aes|cipher|encrypt|decrypt/i.test(i.name));
    const macImps = fam.imports.filter((i) => /hmac|sha|poly1305|mac|hash|digest/i.test(i.name));
    const sampleConsts = fam.constants.slice(0, 4).map((c) => `${c.hex} (${c.value})`);

    let stepNum = 1;
    if (fam.strings.length > 0) {
      steps.push({
        step: stepNum++,
        phase: 'Identifikasi Header / Magic',
        description: `Pengenalan prefix/versi format berdasarkan string header yang teramati pada famili ${fam.prefix} (hipotesis).`,
        evidenceFunctions: fam.functions.slice(0, 3).map((f) => f.name),
        evidenceImports: [],
        evidenceConstants: [],
        confidence: versionHints.length > 0 ? 'medium' : 'low',
      });
    }
    if (kdfImps.length > 0) {
      steps.push({
        step: stepNum++,
        phase: 'Derivasi Kunci (KDF)',
        description: 'Indikasi pemanggilan fungsi derivasi kunci berdasarkan impor kripto yang teramati (hipotesis).',
        evidenceFunctions: Array.from(new Set(kdfImps.map((i) => i.callerFunc))).slice(0, 5),
        evidenceImports: Array.from(new Set(kdfImps.map((i) => i.name))),
        evidenceConstants: sampleConsts,
        confidence: 'medium',
      });
    }
    if (encImps.length > 0) {
      steps.push({
        step: stepNum++,
        phase: 'Pemrosesan Cipher / Enkripsi-Dekripsi',
        description: 'Indikasi pemanggilan primitf cipher pada fungsi terkait (hipotesis).',
        evidenceFunctions: Array.from(new Set(encImps.map((i) => i.callerFunc))).slice(0, 5),
        evidenceImports: Array.from(new Set(encImps.map((i) => i.name))),
        evidenceConstants: sampleConsts,
        confidence: 'medium',
      });
    }
    if (macImps.length > 0) {
      steps.push({
        step: stepNum++,
        phase: 'Hash / Verifikasi Integritas',
        description: 'Indikasi pemanggilan fungsi hash atau MAC untuk integritas data (hipotesis).',
        evidenceFunctions: Array.from(new Set(macImps.map((i) => i.callerFunc))).slice(0, 5),
        evidenceImports: Array.from(new Set(macImps.map((i) => i.name))),
        evidenceConstants: sampleConsts,
        confidence: 'medium',
      });
    }

    const draftFields: FormatSpecFieldDraft[] = [];
    const uniqueOffsets = new Map<string, FlowOffsetAccessEntry>();
    for (const off of fam.offsetAccesses) {
      if (!uniqueOffsets.has(off.offsetHex)) uniqueOffsets.set(off.offsetHex, off);
    }
    if (fam.prefix !== 'CRYPTO_CORE' && fam.prefix !== 'GENERAL') {
      draftFields.push({
        nameHypothesis: 'magic_or_prefix',
        typeEstimate: 'bytes / ASCII',
        sizeEstimate: `${fam.prefix.length} byte (perkiraan)`,
        offset: '0x0',
        confidence: 'medium',
        notes: `Terdeteksi dari string prefix "${fam.prefix}" (draf otomatis, perlu verifikasi).`,
      });
    }
    for (const [offHex, off] of Array.from(uniqueOffsets.entries()).slice(0, 12)) {
      draftFields.push({
        nameHypothesis: `field_at_${offHex}`,
        typeEstimate: 'unknown (perlu verifikasi)',
        sizeEstimate: 'belum terverifikasi',
        offset: offHex,
        confidence: 'low',
        notes: `Diakses oleh ${off.func} @ ${off.pc} (${off.mnemonic} ${off.opStr})`,
      });
    }

    const parameters: FormatSpecParameter[] = [];
    const knownSizes = new Set([12, 16, 24, 32, 64]);
    for (const c of fam.constants) {
      const n = Number(c.value);
      if (knownSizes.has(n)) {
        parameters.push({
          name: `kandidat_ukuran_${n}B`,
          valueEstimate: `${n} byte (${c.hex})`,
          source: `${c.func} @ ${c.pc}`,
          confidence: 'low',
        });
      }
    }

    const famWarnings = [
      'Draf otomatis, perlu verifikasi manual terhadap alur kontrol dan buffer aktual.',
      ...fam.warnings,
    ];
    if (steps.length === 0) {
      famWarnings.push('Urutan langkah kriptografi belum dapat diidentifikasi dari sampel disasm yang tersedia.');
    }

    return {
      prefix: fam.prefix,
      status: 'draf otomatis, perlu verifikasi',
      versionHints,
      steps,
      draftFields,
      parameters: parameters.slice(0, 16),
      warnings: famWarnings,
    };
  });

  return {
    version: '1.0',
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
  const lines: string[] = [
    `# Crypto / Data Flow Reconstruction — ${flow.fileName}`,
    '',
    `> **Catatan**: ${flow.note}`,
    '',
    `- **Famili terdeteksi**: ${flow.summary.familyCount}`,
    `- **Fungsi relevan**: ${flow.summary.relevantFunctions} (${flow.summary.disassembledRelevant} ter-disasm)`,
    `- **Panggilan impor kripto**: ${flow.summary.cryptoImportCalls}`,
    `- **Konstanta 64-bit**: ${flow.summary.constantsCount}`,
    `- **Akses offset**: ${flow.summary.offsetAccessCount}`,
    '',
  ];

  for (const fam of flow.families) {
    lines.push(`## Famili: \`${fam.prefix}\``, '');
    lines.push(`### String Terkait (${fam.strings.length})`, '');
    if (fam.strings.length === 0) {
      lines.push('_Tidak ada string pada famili ini._', '');
    } else {
      for (const s of fam.strings.slice(0, 20)) {
        lines.push(`- \`${s.addr || s.offset}\` (${s.length}B) \`${escCell(s.text.slice(0, 90))}\` — xref: ${escCell(s.xrefFunction || '-')}`);
        if (s.bytesBeforeHex) lines.push(`  - Before (16B): \`${s.bytesBeforeHex}\``);
        if (s.bytesFromAddrHex) lines.push(`  - FromAddr (64B): \`${s.bytesFromAddrHex}\``);
        if (s.bytesAfterHex) lines.push(`  - After (32B): \`${s.bytesAfterHex}\``);
      }
      lines.push('');
    }

    lines.push(`### Urutan Fungsi Terkait (${fam.functions.length})`, '');
    if (fam.functions.length === 0) {
      lines.push('_Belum ada fungsi terkait terdeteksi._', '');
    } else {
      lines.push('| Addr | Fungsi | Disasm | Callers | Callees |', '| --- | --- | --- | --- | --- |');
      for (const fn of fam.functions.slice(0, 30)) {
        lines.push(
          `| \`${fn.addr}\` | \`${escCell(fn.name)}\` | ${fn.disassembled ? `ya (${fn.insnCount}i)` : 'belum'} | ${fn.callers.length} | ${fn.callees.length} |`,
        );
      }
      lines.push('');
    }

    if (fam.imports.length > 0) {
      lines.push(`### Panggilan Impor Kripto (${fam.imports.length})`, '');
      lines.push('| Impor | Library | GOT | PLT | Call Site PC | Caller |', '| --- | --- | --- | --- | --- | --- |');
      for (const imp of fam.imports.slice(0, 40)) {
        lines.push(
          `| \`${escCell(imp.name)}\` | \`${escCell(imp.library)}\` | \`${imp.gotAddr ?? '-'}\` | \`${imp.pltAddr ?? '-'}\` | \`${imp.callSitePc ?? '-'}\` | \`${escCell(imp.callerFunc)}\` |`,
        );
      }
      lines.push('');
    }

    if (fam.constants.length > 0) {
      lines.push(`### Konstanta 64-bit Terdeteksi (${fam.constants.length})`, '');
      lines.push('| Fungsi | PC | Reg | Hex | Desimal |', '| --- | --- | --- | --- | --- |');
      for (const c of fam.constants.slice(0, 40)) {
        lines.push(`| \`${escCell(c.func)}\` | \`${c.pc}\` | \`${c.reg}\` | \`${c.hex}\` | ${c.value} |`);
      }
      lines.push('');
    }

    if (fam.offsetAccesses.length > 0) {
      lines.push(`### Pola Akses Offset (${fam.offsetAccesses.length})`, '');
      lines.push('| Fungsi | PC | Instruksi | Offset | Base Addr |', '| --- | --- | --- | --- | --- |');
      for (const off of fam.offsetAccesses.slice(0, 40)) {
        lines.push(
          `| \`${escCell(off.func)}\` | \`${off.pc}\` | \`${escCell(`${off.mnemonic} ${off.opStr}`)}\` | \`${off.offsetHex}\` (${off.offsetDec}) | \`${off.baseAddr ?? '-'}\` |`,
        );
      }
      lines.push('');
    }

    if (fam.inferredRoles.length > 0) {
      lines.push(`### Peran Hipotesis & Keyakinan (${fam.inferredRoles.length})`, '');
      lines.push('| Item | Peran (Hipotesis) | Keyakinan | Alasan |', '| --- | --- | --- | --- |');
      for (const r of fam.inferredRoles.slice(0, 40)) {
        lines.push(`| \`${escCell(r.item.slice(0, 64))}\` | ${escCell(r.role)} | \`${r.confidence}\` | ${escCell(r.reason)} |`);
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

  for (const fam of spec.families) {
    lines.push(`## Famili: \`${fam.prefix}\` (${fam.status})`, '');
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
        if (st.evidenceImports.length > 0) lines.push(`   - Impor pendukung: ${st.evidenceImports.map((i) => `\`${escCell(i)}\``).join(', ')}`);
        if (st.evidenceConstants.length > 0) lines.push(`   - Konstanta sampel: ${st.evidenceConstants.map((c) => `\`${c}\``).join(', ')}`);
      }
      lines.push('');
    }

    lines.push('### Draf Susunan Field (draf otomatis, perlu verifikasi)', '');
    if (fam.draftFields.length === 0) {
      lines.push('_Belum ada offset field yang terdeteksi._', '');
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
      lines.push('### Kandidat Parameter (dari konstanta / offset)', '');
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
