import type { DisasmFunctionResult } from '../../core/types/elf';
import { formatHex } from '../../core/ui/format';
import { ZipWriter, csvEscape } from '../../core/zip/writer';
import { RELOC_SECTION_NAMES, relocTypeName } from '../parsers/dynamicInfo';
import { detectAlgorithmKeywords, detectHeaderVersionStrings } from '../parsers/rawStrings';
import {
  CRYPTO_STRING_RE,
  buildMappedAnalysis,
  classifyImportCategory,
  type MappedAnalysisJson,
  type MappedStringItem,
} from './mappedReport';
import {
  buildCryptoFlowAnalysis,
  buildTruncationWarnings,
  buildFormatSpecAnalysis,
  buildSplitCryptoFlowMdFiles,
  buildSplitFormatSpecMdFiles,
} from './flowAnalyzer';
import type { NativeAnalysisSummary } from '../types';

const MAX_MD_LINES_PER_SPLIT = 500;
const TOP_PRIORITY_FUNCTIONS = 200;

function escMdInline(s: string): string {
  return s.replace(/`/g, "'").replace(/[\r\n]+/g, ' ');
}

function escMdCell(s: string): string {
  return s.replace(/\|/g, '\\|').replace(/`/g, "'").replace(/[\r\n]+/g, ' ');
}

function buildImportsCsv(summary: NativeAnalysisSummary): string {
  const lines = [
    'name,version,library,library_source,label,symbol_index,got_addr,plt_addr,call_sites,binding,type',
  ];
  for (const i of summary.dynamic.imports) {
    lines.push(
      [
        csvEscape(i.name),
        csvEscape(i.version),
        csvEscape(i.library),
        i.libSource,
        csvEscape(i.label),
        i.symbolIndex,
        i.gotAddr ? formatHex(i.gotAddr) : '',
        i.pltAddr ? formatHex(i.pltAddr) : '',
        i.callSites,
        i.binding,
        i.type,
      ].join(','),
    );
  }
  return `${lines.join('\n')}\n`;
}

function buildExportsCsv(summary: NativeAnalysisSummary): string {
  const lines = ['name,address,size,binding,visibility,type,version'];
  for (const e of summary.dynamic.exports) {
    lines.push(
      [
        csvEscape(e.name),
        formatHex(e.address),
        e.size,
        e.binding,
        e.visibility,
        e.type,
        csvEscape(e.version),
      ].join(','),
    );
  }
  return `${lines.join('\n')}\n`;
}

function buildRelocationsCsv(summary: NativeAnalysisSummary): string {
  const t = summary.dynamic.relocations;
  const names = summary.dynamic.symNames;
  const lines = [
    'offset,type,type_name,symbol_index,symbol_name,addend,target_vaddr,source',
  ];
  for (let i = 0; i < t.count; i++) {
    const sym = t.symbolIndex[i];
    lines.push(
      [
        formatHex(t.offset[i]),
        t.type[i],
        relocTypeName(t.type[i]),
        sym,
        sym > 0 ? csvEscape(names[sym] ?? '') : '',
        t.addend[i],
        t.targetVaddr[i] ? formatHex(t.targetVaddr[i]) : '',
        RELOC_SECTION_NAMES[t.section[i]] ?? '',
      ].join(','),
    );
  }
  return `${lines.join('\n')}\n`;
}

function buildSummaryExtraJson(summary: NativeAnalysisSummary) {
  const d = summary.dynamic;
  return {
    soname: d.soname,
    buildId: d.buildId || null,
    ndk: d.android
      ? {
          version: d.android.ndkVersion,
          build: d.android.ndkBuild,
          apiLevel: d.android.apiLevel,
        }
      : null,
    abi: d.abi,
    parseSource: d.source,
    needed: d.needed,
    relocations: {
      total: d.relocCount,
      bySection: d.relocBySection,
      androidPacked: d.usedApackedRelocs,
    },
    imports: d.imports.length,
    exports: d.exports.length,
    pltStubs: d.pltStubCount,
    importsWithCallSites: d.imports.filter((i) => i.callSites > 0).length,
    warnings: d.warnings,
  };
}

function buildDisasmMarkdown(
  summary: NativeAnalysisSummary,
  disasms: DisasmFunctionResult[],
): string {
  const d = summary.dynamic;
  const lines: string[] = [
    `# Disassembly Native Teranotasi — ${summary.fileName}`,
    '',
    `- **Arsitektur**: ${summary.header.eMachineName} (${summary.header.eTypeName})`,
    `- **SHA-256**: \`${summary.header.sha256}\``,
    `- **SONAME**: ${d.soname || '-'}`,
    `- **Build-ID**: ${d.buildId || '-'}`,
    `- **ABI**: ${d.abi}`,
    `- **Impor / Ekspor**: ${d.imports.length} / ${d.exports.length}`,
    `- **Relokasi**: ${d.relocCount}`,
    `- **Fungsi Disassembly**: ${disasms.length}`,
    '',
  ];

  for (const fn of disasms) {
    lines.push(
      `## \`${fn.symbolName}\``,
      '',
      `- Rentang: \`${formatHex(fn.symbolAddress)}\` – \`${formatHex(fn.endAddress)}\` (${fn.size} byte, ${fn.insnCount} instruksi, engine: \`${fn.engine}\`)`,
      '',
      '```asm',
    );
    for (const insn of fn.instructions) {
      const note = insn.annotation ? ` ; ${insn.annotation}` : '';
      lines.push(
        `${formatHex(insn.address)}  ${insn.bytesHex.padEnd(11, ' ')}  ${insn.mnemonic.padEnd(8, ' ')} ${insn.opStr}${note}`,
      );
    }
    lines.push('```', '');
  }

  return lines.join('\n');
}

function buildDisasmText(
  summary: NativeAnalysisSummary,
  disasms: DisasmFunctionResult[],
): string {
  const d = summary.dynamic;
  const lines: string[] = [
    `ELF ARM64 Analyzer (Native Mode) — Disassembly Teranotasi`,
    `File     : ${summary.fileName}`,
    `SHA-256  : ${summary.header.sha256}`,
    `SONAME   : ${d.soname || '-'}`,
    `ABI      : ${d.abi}`,
    `Imp/Exp  : ${d.imports.length} / ${d.exports.length}`,
    `Relocs   : ${d.relocCount}`,
    `Functions: ${disasms.length} / ${summary.symbols.length}`,
    '='.repeat(72),
    '',
  ];

  for (const fn of disasms) {
    lines.push(
      `<${fn.symbolName}> ${formatHex(fn.symbolAddress)}-${formatHex(fn.endAddress)} (${fn.size}B, ${fn.insnCount} insn, ${fn.engine})`,
    );
    for (const insn of fn.instructions) {
      const note = insn.annotation ? `  // ${insn.annotation}` : '';
      lines.push(
        `  ${formatHex(insn.address)}:  ${insn.bytesHex.padEnd(11, ' ')}  ${insn.mnemonic.padEnd(8, ' ')} ${insn.opStr}${note}`,
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

function buildRawStringsJson(summary: NativeAnalysisSummary) {
  const list = summary.rawStrings;
  return list.map((s, idx) => {
    const before = [];
    for (let i = Math.max(0, idx - 3); i < idx; i++) {
      before.push({
        addr: list[i].addr ? formatHex(list[i].addr) : null,
        offset: formatHex(list[i].offset),
        text: list[i].text,
      });
    }
    const after = [];
    for (let i = idx + 1; i <= Math.min(list.length - 1, idx + 3); i++) {
      after.push({
        addr: list[i].addr ? formatHex(list[i].addr) : null,
        offset: formatHex(list[i].offset),
        text: list[i].text,
      });
    }
    return {
      addr: s.addr ? formatHex(s.addr) : null,
      offset: formatHex(s.offset),
      length: s.length,
      section: s.section,
      count: s.count,
      text: s.text,
      before,
      after,
    };
  });
}

function buildFileIdentityMd(analysis: MappedAnalysisJson): string {
  const f = analysis.file;
  const ndkText = f.ndk
    ? `${f.ndk.version || 'NDK ?'} (build ${f.ndk.build || '-'}, API ${f.ndk.apiLevel})`
    : 'null';
  return [
    '# File Identity',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| name | \`${escMdCell(f.name ?? 'null')}\` |`,
    `| size | ${f.size} byte |`,
    `| sha256 | \`${f.sha256 ?? 'null'}\` |`,
    `| soname | \`${escMdCell(f.soname ?? 'null')}\` |`,
    `| buildId | \`${f.buildId ?? 'null'}\` |`,
    `| ndk | ${escMdCell(ndkText)} |`,
    `| abi | \`${escMdCell(f.abi ?? 'null')}\` |`,
    `| eMachine | \`${escMdCell(f.eMachine ?? 'null')}\` |`,
    `| type | \`${escMdCell(f.type ?? 'null')}\` |`,
    '',
    '_Field kosong dicatat sebagai `null` dan dilaporkan di `09_warnings.md`._',
    '',
  ].join('\n');
}

function buildAlgorithmsPayload(summary: NativeAnalysisSummary, analysis: MappedAnalysisJson) {
  const rawAlgos = detectAlgorithmKeywords(summary.rawStrings);
  const byAddr = new Map<string, string>();
  for (const a of analysis.algorithms.detected) {
    byAddr.set(`${a.name}|${a.stringAddr}`, a.stringText);
  }
  const detected = rawAlgos.map((a) => {
    const addr = a.sampleAddr > 0 ? formatHex(a.sampleAddr) : formatHex(a.sampleOffset);
    return {
      name: a.name,
      category: a.category,
      count: a.count,
      sampleOffset: formatHex(a.sampleOffset),
      sampleAddr: a.sampleAddr ? formatHex(a.sampleAddr) : null,
      addr,
      stringText: byAddr.get(`${a.name}|${addr}`) ?? '',
    };
  });
  return {
    totalRawStrings: summary.rawStrings.length,
    detected,
    byCategory: analysis.algorithms.byCategory,
  };
}

function buildAlgorithmsMd(payload: ReturnType<typeof buildAlgorithmsPayload>): string {
  const lines: string[] = ['# Algorithms Detected', ''];
  if (payload.detected.length === 0) {
    lines.push('_Tidak ada keyword algoritma yang terdeteksi dari raw strings._', '');
    return lines.join('\n');
  }

  const catLabels: Array<[keyof typeof payload.byCategory, string]> = [
    ['cipher', 'Cipher'],
    ['kdf', 'KDF'],
    ['hash', 'Hash-MAC'],
    ['asym', 'Asym'],
  ];

  for (const [key, label] of catLabels) {
    const items = payload.detected.filter((a) => a.category.toLowerCase() === key);
    if (items.length === 0) continue;
    lines.push(`## ${label} (${items.length})`, '');
    lines.push('| Algoritma | String Sumber | Addr | Count |', '| --- | --- | --- | --- |');
    for (const a of items) {
      lines.push(
        `| **${escMdCell(a.name)}** | \`${escMdCell(a.stringText.slice(0, 80))}\` | \`${a.addr}\` | ${a.count} |`,
      );
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildHeadersVersionsPayload(summary: NativeAnalysisSummary) {
  return detectHeaderVersionStrings(summary.rawStrings, 100).map((h) => ({
    addr: h.addr > 0 ? formatHex(h.addr) : formatHex(h.offset),
    offset: formatHex(h.offset),
    text: h.text,
  }));
}

function buildHeadersVersionsMd(items: ReturnType<typeof buildHeadersVersionsPayload>): string {
  const lines: string[] = ['# Headers / Versions', ''];
  if (items.length === 0) {
    lines.push('_Tidak ada pola header/versi terdeteksi._', '');
    return lines.join('\n');
  }
  lines.push('| Addr | Offset | Text |', '| --- | --- | --- |');
  for (const h of items) {
    lines.push(`| \`${h.addr}\` | \`${h.offset}\` | \`${escMdCell(h.text.slice(0, 120))}\` |`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildImportsMd(analysis: MappedAnalysisJson): string {
  const lines: string[] = ['# Imports by Category', ''];
  const cats: Array<keyof MappedAnalysisJson['imports']['byCategory']> = [
    'crypto',
    'json',
    'file_io',
    'memory',
    'other',
  ];
  let total = 0;
  for (const c of cats) total += analysis.imports.byCategory[c].length;
  lines.push(`Total impor: **${total}** (daftar CSV penuh ada di \`04_imports.csv\`).`, '');

  for (const cat of cats) {
    const list = analysis.imports.byCategory[cat];
    if (list.length === 0) continue;
    lines.push(`## ${cat} (${list.length})`, '');
    const cap = cat === 'other' ? 120 : 200;
    lines.push('| Name | Library | GOT | PLT | Call Sites |', '| --- | --- | --- | --- | --- |');
    for (const imp of list.slice(0, cap)) {
      const cs = imp.callSites.length > 0 ? imp.callSites.join(', ') : '0';
      lines.push(
        `| \`${escMdCell(imp.name)}\` | \`${escMdCell(imp.library || '-')}\` | \`${imp.gotAddr || '-'}\` | \`${imp.pltAddr || '-'}\` | ${cs} |`,
      );
    }
    if (list.length > cap) {
      lines.push('', `_... ${list.length - cap} impor lainnya ada di \`04_imports.json\` / \`04_imports.csv\`._`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildExportsMd(analysis: MappedAnalysisJson): string {
  const lines: string[] = ['# Exports', ''];
  const list = analysis.exports;
  if (list.length === 0) {
    lines.push('_Tidak ada ekspor._', '');
    return lines.join('\n');
  }
  lines.push(`Total ekspor: **${list.length}** (daftar CSV penuh ada di \`05_exports.csv\`).`, '');
  lines.push('| Name | Addr | Size | Binding | Visibility | Type |', '| --- | --- | --- | --- | --- | --- |');
  const cap = 400;
  for (const e of list.slice(0, cap)) {
    lines.push(
      `| \`${escMdCell(e.name)}\` | \`${e.addr || '-'}\` | ${e.size} | ${escMdCell(e.binding)} | ${escMdCell(e.visibility)} | ${escMdCell(e.type)} |`,
    );
  }
  if (list.length > cap) {
    lines.push('', `_... ${list.length - cap} ekspor lainnya ada di \`05_exports.json\` / \`05_exports.csv\`._`);
  }
  lines.push('');
  return lines.join('\n');
}

function formatStringBlock(s: MappedStringItem): string[] {
  const lines: string[] = [
    `## \`${s.addr || s.offset}\` — \`${escMdInline(s.text.slice(0, 100))}\``,
    '',
    `- **Addr**: \`${s.addr || '-'}\``,
    `- **Offset**: \`${s.offset}\``,
    `- **Length**: ${s.length}`,
    `- **Text**: \`${escMdInline(s.text)}\``,
    `- **XrefFunction**: ${s.xrefFunction ? escMdInline(s.xrefFunction) : '(tidak direferensi instruksi)'}`,
    `- **BytesBefore (16B)**: \`${s.bytesBeforeHex || '-'}\``,
    `- **BytesFromAddr (64B)**: \`${s.bytesFromAddrHex || '-'}\``,
    `- **BytesAfter (32B)**: \`${s.bytesAfterHex || '-'}\``,
    '',
  ];
  return lines;
}

function buildSplitStringsMarkdownFiles(
  baseName: string, // e.g. 'strings_crypto'
  prefixNum: string, // '06'
  title: string,
  items: MappedStringItem[],
): Array<{ fileName: string; content: string }> {
  const headerLines = [
    `# ${title} (${items.length})`,
    '',
    '_Byte window: BytesBefore = 16 byte sebelum addr, BytesFromAddr = 64 byte mulai dari addr, BytesAfter = 32 byte setelah terminator._',
    '',
  ];
  if (items.length === 0) {
    return [
      {
        fileName: `${prefixNum}_${baseName}.md`,
        content: [...headerLines, '_Tidak ada string pada kategori ini._', ''].join('\n'),
      },
    ];
  }

  const allBlocks = items.map(formatStringBlock);
  const totalLines = headerLines.length + allBlocks.reduce((acc, b) => acc + b.length, 0);

  if (totalLines <= MAX_MD_LINES_PER_SPLIT) {
    return [
      {
        fileName: `${prefixNum}_${baseName}.md`,
        content: [...headerLines, ...allBlocks.flat()].join('\n'),
      },
    ];
  }

  // Split into 06a_..., 06b_..., etc.
  const chunks: string[][] = [];
  let current: string[] = [];
  const chunkHeaderReserve = 4;
  for (const block of allBlocks) {
    if (current.length > 0 && current.length + block.length + chunkHeaderReserve > MAX_MD_LINES_PER_SPLIT) {
      chunks.push(current);
      current = [];
    }
    current.push(...block);
  }
  if (current.length > 0) chunks.push(current);

  const letters = 'abcdefghijklmnopqrstuvwxyz';
  return chunks.map((chunkLines, idx) => {
    const suffix = idx < letters.length ? letters[idx] : `p${idx + 1}`;
    const fileName = `${prefixNum}${suffix}_${baseName}.md`;
    const partHeader = [
      `# ${title} — Bagian ${idx + 1}/${chunks.length} (total ${items.length})`,
      '',
      '_Byte window: BytesBefore (16B), BytesFromAddr (64B), BytesAfter (32B)._',
      '',
    ];
    return {
      fileName,
      content: [...partHeader, ...chunkLines].join('\n'),
    };
  });
}

function buildStringsOtherMd(items: MappedStringItem[]): string {
  const lines: string[] = [
    `# Other Strings Sample (${items.length})`,
    '',
    '_Sampel hingga 500 string non-crypto/non-header (tanpa byte context). Daftar penuh ada di `99_raw_strings.json`._',
    '',
    '| Addr | Text | Length | Xref |',
    '| --- | --- | --- | --- |',
  ];
  if (items.length === 0) {
    lines.push('| - | _(kosong)_ | 0 | - |');
  } else {
    for (const s of items) {
      lines.push(
        `| \`${s.addr || s.offset}\` | \`${escMdCell(s.text.slice(0, 90))}\` | ${s.length} | ${escMdCell(s.xrefFunction.slice(0, 60) || '-')} |`,
      );
    }
  }
  lines.push('');
  return lines.join('\n');
}

function buildFunctionsPriorityMd(analysis: MappedAnalysisJson): string {
  const ranked = [...analysis.functions].sort((a, b) => {
    const sa = a.refStrings.length + a.callees.length + a.callers.length;
    const sb = b.refStrings.length + b.callees.length + b.callers.length;
    return sb - sa || b.size - a.size;
  });
  const top = ranked.slice(0, TOP_PRIORITY_FUNCTIONS);
  const lines: string[] = [
    `# Priority Functions (Top ${top.length})`,
    '',
    '_Diurutkan berdasarkan `refStrings + callees + callers` count._',
    '',
    '| Addr | Name | Size | Ref Count | Callees (ringkas) |',
    '| --- | --- | --- | --- | --- |',
  ];
  if (top.length === 0) {
    lines.push('| - | _(tidak ada fungsi terindeks)_ | 0 | 0 | - |');
  } else {
    for (const fn of top) {
      const refCount = fn.refStrings.length + fn.callees.length + fn.callers.length;
      const calleeShort = fn.callees.slice(0, 4).join(', ') + (fn.callees.length > 4 ? ` (+${fn.callees.length - 4})` : '');
      lines.push(
        `| \`${fn.addr}\` | \`${escMdCell(fn.name)}\` | ${fn.size} | ${refCount} | ${escMdCell(calleeShort || '-')} |`,
      );
    }
  }
  lines.push('');
  return lines.join('\n');
}

function buildFunctionsCryptoMd(analysis: MappedAnalysisJson): { md: string; count: number } {
  const cryptoAddrSet = new Set(analysis.strings.crypto.map((s) => s.addr).filter(Boolean));
  const matched = analysis.functions
    .map((fn) => {
      const cryptoRefs = fn.refStrings.filter(
        (r) => cryptoAddrSet.has(r.addr) || CRYPTO_STRING_RE.test(r.text),
      );
      return { fn, cryptoRefs };
    })
    .filter((item) => item.cryptoRefs.length > 0)
    .sort((a, b) => b.cryptoRefs.length - a.cryptoRefs.length || b.fn.size - a.fn.size);

  const lines: string[] = [
    `# Crypto-Referencing Functions (${matched.length})`,
    '',
    '_Fungsi yang mereferensi minimal satu string kategori crypto._',
    '',
    '| Addr | Name | Crypto Ref Strings |',
    '| --- | --- | --- |',
  ];
  if (matched.length === 0) {
    lines.push('| - | _(tidak ada fungsi yang terdeteksi mereferensi string crypto)_ | - |');
  } else {
    for (const { fn, cryptoRefs } of matched) {
      const refText = cryptoRefs
        .slice(0, 6)
        .map((r) => `${r.addr}:${r.text.slice(0, 32)}`)
        .join('; ') + (cryptoRefs.length > 6 ? ` (+${cryptoRefs.length - 6})` : '');
      lines.push(
        `| \`${fn.addr}\` | \`${escMdCell(fn.name)}\` | \`${escMdCell(refText)}\` |`,
      );
    }
  }
  lines.push('');
  return { md: lines.join('\n'), count: matched.length };
}

function buildFunctionsImportsMd(
  summary: NativeAnalysisSummary,
  analysis: MappedAnalysisJson,
): { md: string; count: number } {
  const targetCats = new Set(['crypto', 'json', 'file_io', 'memory']);
  const importByAddr = new Map<string, string>();
  const importByName = new Map<string, string>();
  for (const imp of summary.dynamic.imports) {
    const cat = classifyImportCategory(imp.name);
    if (!targetCats.has(cat)) continue;
    const tag = `${imp.name} [${cat}]`;
    importByName.set(imp.name, tag);
    importByName.set(`${imp.name}@plt`, tag);
    if (imp.pltAddr > 0) importByAddr.set(formatHex(imp.pltAddr).toLowerCase(), tag);
    if (imp.gotAddr > 0) importByAddr.set(formatHex(imp.gotAddr).toLowerCase(), tag);
  }

  const matched: Array<{ addr: string; name: string; imports: string[] }> = [];
  for (const fn of analysis.functions) {
    const used = new Set<string>();
    for (const callee of fn.callees) {
      const byName = importByName.get(callee);
      if (byName) used.add(byName);
      const byAddr = importByAddr.get(callee.toLowerCase());
      if (byAddr) used.add(byAddr);
      const cleanName = callee.replace(/@plt$/i, '');
      const byClean = importByName.get(cleanName);
      if (byClean) used.add(byClean);
    }
    if (used.size > 0) {
      matched.push({ addr: fn.addr, name: fn.name, imports: Array.from(used) });
    }
  }
  matched.sort((a, b) => b.imports.length - a.imports.length);

  const lines: string[] = [
    `# Import-Referencing Functions (${matched.length})`,
    '',
    '_Fungsi yang memanggil import kategori `crypto`, `json`, `file_io`, atau `memory`._',
    '',
    '| Addr | Name | Imports Dipakai |',
    '| --- | --- | --- |',
  ];
  if (matched.length === 0) {
    lines.push('| - | _(tidak ada xref fungsi ke import kategori tersebut)_ | - |');
  } else {
    for (const m of matched) {
      lines.push(
        `| \`${m.addr}\` | \`${escMdCell(m.name)}\` | \`${escMdCell(m.imports.join(', '))}\` |`,
      );
    }
  }
  lines.push('');
  return { md: lines.join('\n'), count: matched.length };
}

function buildRelocationsJson(summary: NativeAnalysisSummary, analysis: MappedAnalysisJson) {
  return {
    total: analysis.relocations.total,
    bySection: summary.dynamic.relocBySection,
    androidPacked: summary.dynamic.usedApackedRelocs,
    byType: analysis.relocations.byType,
  };
}

function buildRelocationsMd(relJson: ReturnType<typeof buildRelocationsJson>): string {
  const lines: string[] = [
    '# Relocations Summary',
    '',
    `- **Total**: ${relJson.total}`,
    `- **Android Packed (APS2)**: ${relJson.androidPacked ? 'ya' : 'tidak'}`,
    '',
    '## Per Tipe',
    '',
    '| Tipe Relokasi | Jumlah |',
    '| --- | --- |',
  ];
  const entries = Object.entries(relJson.byType).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) {
    lines.push('| - | 0 |');
  } else {
    for (const [k, v] of entries) {
      lines.push(`| \`${escMdCell(k)}\` | ${v} |`);
    }
  }
  const secEntries = Object.entries(relJson.bySection);
  if (secEntries.length > 0) {
    lines.push('', '## Per Section', '', '| Section | Jumlah |', '| --- | --- |');
    for (const [k, v] of secEntries) {
      lines.push(`| \`${escMdCell(k)}\` | ${v} |`);
    }
  }
  lines.push('', '_Daftar baris relokasi lengkap ada di `08_relocations.csv`._', '');
  return lines.join('\n');
}

function buildWarningsMd(warnings: string[]): string {
  const lines: string[] = [`# Warnings & Diagnostics (${warnings.length})`, ''];
  if (warnings.length === 0) {
    lines.push('- (tidak ada peringatan)', '');
    return lines.join('\n');
  }
  for (const w of warnings) {
    lines.push(`- ${w.replace(/[\r\n]+/g, ' ')}`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildSplitDataSymbolsMdFiles(
  dataSymbols: NonNullable<MappedAnalysisJson['dataSymbols']>,
): Array<{ fileName: string; content: string }> {
  const header = [
    `# Data Symbols (${dataSymbols.length})`,
    '',
    '_Simbol DATA non-fungsi (STT_OBJECT, C++ typeinfo/vtable/metadata, dll). Tidak di-disasm._',
    '',
    '| Addr | Offset | Size | ELF Type | Section | Name | Demangled Hint | Preview |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ];
  if (dataSymbols.length === 0) {
    return [
      {
        fileName: '10_data_symbols.md',
        content: [...header, '| - | - | 0 | - | - | _(tidak ada simbol DATA)_ | - | - |', ''].join('\n'),
      },
    ];
  }

  const rows = dataSymbols.map(
    (d) =>
      `| \`${d.addr}\` | \`${d.offset ?? '-'}\` | ${d.size} | \`${escMdCell(d.elfType)}\` | \`${escMdCell(d.section)}\` | \`${escMdCell(d.name.slice(0, 64))}\` | ${escMdCell((d.demangledHint ?? '-').slice(0, 48))} | \`${escMdCell(d.preview.slice(0, 40))}\` |`,
  );

  const maxRowsPerFile = Math.max(100, MAX_MD_LINES_PER_SPLIT - header.length - 4);
  if (rows.length <= maxRowsPerFile) {
    return [
      {
        fileName: '10_data_symbols.md',
        content: [...header, ...rows, ''].join('\n'),
      },
    ];
  }

  const letters = 'abcdefghijklmnopqrstuvwxyz';
  const out: Array<{ fileName: string; content: string }> = [];
  for (let i = 0, part = 0; i < rows.length; i += maxRowsPerFile, part++) {
    const suffix = part < letters.length ? letters[part] : `p${part + 1}`;
    const slice = rows.slice(i, i + maxRowsPerFile);
    out.push({
      fileName: `10${suffix}_data_symbols.md`,
      content: [
        `# Data Symbols — Bagian ${part + 1} (total ${dataSymbols.length})`,
        '',
        '| Addr | Offset | Size | ELF Type | Section | Name | Demangled Hint | Preview |',
        '| --- | --- | --- | --- | --- | --- | --- | --- |',
        ...slice,
        '',
      ].join('\n'),
    });
  }
  return out;
}

function buildStartHereMd(
  analysis: MappedAnalysisJson,
  algoPayload: ReturnType<typeof buildAlgorithmsPayload>,
  headerItems: ReturnType<typeof buildHeadersVersionsPayload>,
  tocEntries: Array<{ file: string; desc: string }>,
  cryptoMdFiles: string[],
  headerMdFiles: string[],
  dataMdFiles: string[],
  flowMdFiles: string[],
  specMdFiles: string[],
  flowSummary?: { cryptoImportCalls: number; cryptoJniCalls: number; helperFunctions: number; constantsCount: number },
): string {
  const f = analysis.file;
  const topAlgos = algoPayload.detected.slice(0, 10);
  const topHeaders = headerItems.slice(0, 5);
  const topFuncs = [...analysis.functions]
    .sort((a, b) => {
      const sa = a.refStrings.length + a.callees.length + a.callers.length;
      const sb = b.refStrings.length + b.callees.length + b.callers.length;
      return sb - sa || b.size - a.size;
    })
    .slice(0, 10);

  const cryptoMdRef = cryptoMdFiles.length > 0 ? cryptoMdFiles.join(', ') : '06_strings_crypto.md';
  const headerMdRef = headerMdFiles.length > 0 ? headerMdFiles.join(', ') : '06_strings_header.md';
  const dataMdListLines = (dataMdFiles.length > 0 ? dataMdFiles : ['10_data_symbols.md']).map(
    (fn, i) => `  ${i + 1}. \`${fn}\``,
  );
  const dataJsonIdx = (dataMdFiles.length > 0 ? dataMdFiles.length : 1) + 1;
  const flowMdRef = (flowMdFiles.length > 0 ? flowMdFiles : ['11_crypto_flow.md']).join(', ');
  const specMdRef = (specMdFiles.length > 0 ? specMdFiles : ['12_format_spec.md']).join(', ');
  const mapRow = (left: string, desc: string): string => {
    const padded = left.length >= 34 ? `${left} ` : left.padEnd(34, ' ');
    return `${padded}-> ${desc}`;
  };

  const lines: string[] = [
    `# START HERE — ${f.name ?? 'ELF Native Analysis'}`,
    '',
    '## 1. File Identity Singkat',
    `- **Nama / Ukuran**: \`${f.name ?? 'null'}\` (${f.size} byte)`,
    `- **SHA-256**: \`${f.sha256 ?? 'null'}\``,
    `- **Arch / Type**: ${f.eMachine ?? 'null'} / ${f.type ?? 'null'} (${f.abi ?? 'null'})`,
    `- **SONAME**: \`${f.soname ?? 'null'}\``,
    `- **Build-ID**: \`${f.buildId ?? 'null'}\``,
    '',
    '## 2. Quick Findings',
    `- **Top 10 Algorithms**: ${topAlgos.length > 0 ? topAlgos.map((a) => `${a.name} (${a.category})`).join(', ') : '(tidak terdeteksi)'}`,
    `- **Top 5 Headers/Versions**: ${topHeaders.length > 0 ? topHeaders.map((h) => `\`${escMdInline(h.text.slice(0, 40))}\``).join(', ') : '(tidak terdeteksi)'}`,
    `- **Top 10 Functions (by ref count)**:`,
  ];

  if (topFuncs.length === 0) {
    lines.push('  - (tidak ada fungsi terindeks)');
  } else {
    for (const fn of topFuncs) {
      const rc = fn.refStrings.length + fn.callees.length + fn.callers.length;
      lines.push(`  - \`${fn.addr}\` \`${escMdInline(fn.name)}\` (ref: ${rc})`);
    }
  }
  if (flowSummary) {
    lines.push(
      `- **Kripto**: impor native ${flowSummary.cryptoImportCalls}, via JNI/JCE (cryptoJniCalls) ${flowSummary.cryptoJniCalls}, helper ${flowSummary.helperFunctions}, konstanta ${flowSummary.constantsCount} (lihat \`11_crypto_flow.md\`)`,
    );
  }
  lines.push(
    `- **Warnings**: ${analysis.warnings.length} diagnostic (lihat \`09_warnings.md\`)`,
    '',
    '## Urutan Baca (sesuai tujuan)',
    '',
    'Tujuan: **MENYUSUN SCRIPT (`encoder.py` / `decoder.py`) dari binary:**',
    '  1. `09_warnings.md`              (cek diagnostic dulu)',
    '  2. `03_headers_versions.md/.json` (kerangka format & versi)',
    '  3. `02_algorithms.md/.json`       (kategori cipher/kdf/hash/asym)',
    `  4. \`${headerMdRef}\` / \`06_strings_header.json\` (konteks byte window di sekitar header)`,
    `  5. \`${cryptoMdRef}\` / \`06_strings_crypto.json\` (konteks byte window di sekitar string crypto)`,
    '  6. `07_functions_crypto.md`       (fungsi mana yang memakai crypto)',
    '  7. `99_disasm_resolved.md`        (buka hanya fungsi dari langkah 6)',
    '',
    'Tujuan: **MEMAHAMI ALUR & DRAF SPESIFIKASI (otomatis):**',
    `  1. \`${flowMdRef}\` / \`11_crypto_flow.json\` (klaster famili, urutan fungsi, impor, konstanta, offset, peran hipotesis)`,
    `  2. \`${specMdRef}\` / \`12_format_spec.json\` (draf spesifikasi format & urutan langkah kriptografi)`,
    '',
    'Tujuan: **MEMAHAMI ALGORITMA SAJA (cepat):**',
    '  1. `02_algorithms.md`',
    '  2. `03_headers_versions.md`',
    `  3. \`${cryptoMdRef}\``,
    '',
    'Tujuan: **AUDIT KUALITAS PARSER / DIAGNOSTIC:**',
    '  1. `09_warnings.md`',
    '  2. `_meta.json` (counts + howToFind)',
    '',
    'Tujuan: **MENCARI SIMBOL DATA (typeinfo/vtable/konstanta C++):**',
    ...dataMdListLines,
    `  ${dataJsonIdx}. \`10_data_symbols.json\``,
    '',
    '## Peta Struktur ZIP',
    '',
    '```text',
    '00_START_HERE.md, _meta.json      -> orientasi (baca dulu)',
    '01_file_identity.*                -> identitas file',
    '02_algorithms.*                   -> algoritma terdeteksi',
    '03_headers_versions.*             -> header/versi/format',
    '04_imports.*                      -> impor per kategori',
    '05_exports.*                      -> ekspor library',
    mapRow(`${cryptoMdRef}, 06_strings_crypto.json`, 'string crypto + byte window'),
    mapRow(`${headerMdRef}, 06_strings_header.json`, 'string header + byte window'),
    '06_strings_other.md               -> sampel string lain',
    '07_functions_priority.md          -> top fungsi (ref terbanyak)',
    '07_functions_crypto.md            -> fungsi memakai crypto',
    '07_functions_imports.md           -> fungsi memanggil impor',
    '07_functions.json                 -> data fungsi lengkap (cap 2000)',
    '08_relocations.*                  -> relokasi',
    '09_warnings.md                    -> semua diagnostic',
    mapRow(`${(dataMdFiles.length > 0 ? dataMdFiles : ['10_data_symbols.md']).join(', ')}, 10_data_symbols.json`, 'simbol DATA non-fungsi'),
    mapRow(`${flowMdRef}, 11_crypto_flow.json`, 'rekonstruksi alur data/kripto & offset'),
    mapRow(`${specMdRef}, 12_format_spec.json`, 'draf spesifikasi format otomatis'),
    '99_disasm_resolved.*              -> disasm lengkap (big file, selektif)',
    '99_raw_strings.json               -> semua raw string (big file)',
    '99_analysis_master.json           -> master legacy (big file)',
    '99_summary_extra.json             -> metadata dinamis/relokasi (legacy)',
    '```',
    '',
    '## 3. Cara Baca ZIP Ini (TOC)',
    '',
    '| File | Deskripsi |',
    '| --- | --- |',
  );

  for (const entry of tocEntries) {
    lines.push(`| \`${entry.file}\` | ${escMdCell(entry.desc)} |`);
  }

  lines.push(
    '',
    '## 4. Lookup Cepat ("cari X di file Y")',
    '',
    '| Yang Dicari | Buka File |',
    '| --- | --- |',
    '| Algoritma cipher / KDF / hash / asym | `02_algorithms.md` / `02_algorithms.json` |',
    '| Header / versi / format | `03_headers_versions.md` / `03_headers_versions.json` |',
    '| Impor (crypto, json, file_io, memory) | `04_imports.md` / `04_imports.json` / `04_imports.csv` |',
    '| Ekspor library | `05_exports.md` / `05_exports.json` / `05_exports.csv` |',
    `| Byte context string crypto (16B/64B/32B) | \`${cryptoMdRef}\` / \`06_strings_crypto.json\` |`,
    '| Fungsi yang memakai crypto | `07_functions_crypto.md` |',
    '| Fungsi prioritas (top 200) | `07_functions_priority.md` |',
    '| Fungsi yang memanggil import penting | `07_functions_imports.md` |',
    '| Relokasi | `08_relocations.md` / `08_relocations.json` / `08_relocations.csv` |',
    '| Peringatan .dynstr / DATA skip / INVALID_FUNC | `09_warnings.md` |',
    `| Simbol DATA (typeinfo/vtable/konstanta) | \`${(dataMdFiles.length > 0 ? dataMdFiles : ['10_data_symbols.md']).join(', ')}\` / \`10_data_symbols.json\` |`,
    `| Alur kripto/data, offset, peran hipotesis | \`${flowMdRef}\` / \`11_crypto_flow.json\` |`,
    `| Draf spesifikasi format otomatis | \`${specMdRef}\` / \`12_format_spec.json\` |`,
    '| Disasm lengkap (big file) | `99_disasm_resolved.md` / `99_disasm_resolved.txt` |',
    '| Semua string mentah (big file) | `99_raw_strings.json` |',
    '',
  );

  return lines.join('\n');
}

export async function generateNativeExportZip(
  summary: NativeAnalysisSummary,
  disasms: DisasmFunctionResult[],
  rawBytes: Uint8Array | null = null,
  extraWarnings: string[] = [],
): Promise<Blob> {
  const zip = new ZipWriter();
  const generatedAt = new Date().toISOString();

  const validFuncAddrSet = new Set(
    summary.symbols.filter((s) => !s.kind || s.kind === 'FUNC').map((s) => s.address),
  );
  const validDisasms = disasms.filter((d) => validFuncAddrSet.has(d.symbolAddress));
  const disasmByAddr = new Map<number, DisasmFunctionResult>();
  for (const d of validDisasms) disasmByAddr.set(d.symbolAddress, d);

  const analysis = buildMappedAnalysis(summary, rawBytes, disasmByAddr);
  if (extraWarnings.length > 0) {
    for (const w of extraWarnings) {
      if (w && !analysis.warnings.includes(w)) analysis.warnings.push(w);
    }
  }
  for (const w of buildTruncationWarnings(summary, validDisasms)) {
    if (!analysis.warnings.includes(w)) analysis.warnings.push(w);
  }
  const flow = buildCryptoFlowAnalysis(summary, analysis, validDisasms, rawBytes);
  for (const w of flow.warnings) {
    if (!analysis.warnings.includes(w)) analysis.warnings.push(w);
  }
  const spec = buildFormatSpecAnalysis(flow);
  const flowMdFiles = buildSplitCryptoFlowMdFiles(flow);
  const specMdFiles = buildSplitFormatSpecMdFiles(spec);
  const dataSymbolsList = analysis.dataSymbols ?? [];
  const dataMdFiles = buildSplitDataSymbolsMdFiles(dataSymbolsList);
  const algoPayload = buildAlgorithmsPayload(summary, analysis);
  const headerItems = buildHeadersVersionsPayload(summary);
  const relJson = buildRelocationsJson(summary, analysis);
  const fnCrypto = buildFunctionsCryptoMd(analysis);
  const fnImports = buildFunctionsImportsMd(summary, analysis);

  const cryptoMdFiles = buildSplitStringsMarkdownFiles(
    'strings_crypto',
    '06',
    'Crypto Strings + Byte Context',
    analysis.strings.crypto,
  );
  const headerMdFiles = buildSplitStringsMarkdownFiles(
    'strings_header',
    '06',
    'Header / Version Strings + Byte Context',
    analysis.strings.header,
  );

  const structure: Record<string, string> = {};
  const tocEntries: Array<{ file: string; desc: string }> = [];
  const addEntry = (file: string, desc: string, content: string) => {
    zip.file(file, content);
    structure[file] = desc;
    tocEntries.push({ file, desc });
  };

  // Reserve 00 & _meta in TOC order first
  tocEntries.push({ file: '00_START_HERE.md', desc: 'Entry point: ringkasan, quick findings, TOC, dan lookup cepat.' });
  tocEntries.push({ file: '_meta.json', desc: 'Metadata machine-readable untuk AI (structure, counts, quickFacts, howToFind, agentHints).' });
  structure['00_START_HERE.md'] = 'Entry point: ringkasan, quick findings, TOC, dan lookup cepat.';
  structure['_meta.json'] = 'Metadata machine-readable untuk AI (structure, counts, quickFacts, howToFind, agentHints).';

  // 01 Identity
  addEntry('01_file_identity.md', 'Identitas file ELF (nama, ukuran, sha256, soname, build-id, ndk, abi).', buildFileIdentityMd(analysis));
  addEntry('01_file_identity.json', 'Identitas file ELF dalam format JSON (field kosong = null).', JSON.stringify(analysis.file, null, 2));

  // 02 Algorithms
  addEntry('02_algorithms.md', 'Tabel algoritma terdeteksi per kategori (Cipher/KDF/Hash-MAC/Asym).', buildAlgorithmsMd(algoPayload));
  addEntry('02_algorithms.json', 'Algoritma terdeteksi + offset/addr/string sumber (JSON).', JSON.stringify(algoPayload, null, 2));

  // 03 Headers / Versions
  addEntry('03_headers_versions.md', 'Daftar string header/versi/format terdeteksi + addr.', buildHeadersVersionsMd(headerItems));
  addEntry('03_headers_versions.json', 'String header/versi/format dalam format JSON.', JSON.stringify(headerItems, null, 2));

  // 04 Imports
  addEntry('04_imports.md', 'Impor dikelompokkan per kategori (crypto, json, file_io, memory, other).', buildImportsMd(analysis));
  addEntry('04_imports.json', 'Impor per kategori dengan GOT/PLT/callSites (JSON).', JSON.stringify(analysis.imports, null, 2));
  addEntry('04_imports.csv', 'Daftar impor lengkap (CSV).', buildImportsCsv(summary));

  // 05 Exports
  addEntry('05_exports.md', 'Tabel simbol ekspor library.', buildExportsMd(analysis));
  addEntry('05_exports.json', 'Daftar simbol ekspor (JSON).', JSON.stringify(analysis.exports, null, 2));
  addEntry('05_exports.csv', 'Daftar simbol ekspor lengkap (CSV).', buildExportsCsv(summary));

  // 06 Strings + byte context
  for (const part of cryptoMdFiles) {
    addEntry(part.fileName, 'String kategori crypto + byte window (16B before, 64B from addr, 32B after).', part.content);
  }
  addEntry('06_strings_crypto.json', 'Array lengkap string kategori crypto + byte context & neighbors (JSON).', JSON.stringify(analysis.strings.crypto, null, 2));

  for (const part of headerMdFiles) {
    addEntry(part.fileName, 'String kategori header/versi + byte window (16B/64B/32B).', part.content);
  }
  addEntry('06_strings_header.json', 'Array lengkap string kategori header/versi + byte context & neighbors (JSON).', JSON.stringify(analysis.strings.header, null, 2));

  addEntry('06_strings_other.md', '500 sampel string kategori other (addr, text, length, xref; tanpa byte context).', buildStringsOtherMd(analysis.strings.other));

  // 07 Functions
  addEntry('07_functions_priority.md', `Top ${TOP_PRIORITY_FUNCTIONS} fungsi berdasarkan refStrings + callees + callers.`, buildFunctionsPriorityMd(analysis));
  addEntry('07_functions_crypto.md', 'Fungsi yang mereferensi minimal satu string kategori crypto.', fnCrypto.md);
  addEntry('07_functions_imports.md', 'Fungsi yang memanggil import kategori crypto/json/file_io/memory.', fnImports.md);
  addEntry('07_functions.json', 'Data lengkap fungsi prioritas (cap 2000) dengan refStrings, callees, callers.', JSON.stringify(analysis.functions, null, 2));

  // 08 Relocations
  addEntry('08_relocations.md', 'Ringkasan relokasi per tipe dan per section.', buildRelocationsMd(relJson));
  addEntry('08_relocations.json', 'Ringkasan relokasi dalam format JSON.', JSON.stringify(relJson, null, 2));
  addEntry('08_relocations.csv', 'Daftar baris relokasi lengkap (CSV).', buildRelocationsCsv(summary));

  // 09 Warnings
  addEntry('09_warnings.md', 'Semua diagnostic (.dynstr, field kosong, byte clamp, cap fungsi/string).', buildWarningsMd(analysis.warnings));

  // 10 Data Symbols
  for (const part of dataMdFiles) {
    addEntry(part.fileName, 'Daftar simbol DATA non-fungsi + demangled hint + preview (tanpa disasm).', part.content);
  }
  addEntry('10_data_symbols.json', 'Daftar simbol DATA lengkap (name, demangledHint, elfType, section, addr, offset, size, preview).', JSON.stringify(dataSymbolsList, null, 2));

  // 11 Crypto / Data Flow Reconstruction
  for (const part of flowMdFiles) {
    addEntry(part.fileName, 'Rekonstruksi alur data/kripto: famili, fungsi, helper, impor native, JNI/JCE, konstanta, offset, peran hipotesis.', part.content);
  }
  addEntry('11_crypto_flow.json', 'Struktur JSON alur data/kripto (families, functions, helpers, imports, cryptoJniCalls, constants, offsetAccesses+context, inferredRoles).', JSON.stringify(flow, null, 2));

  // 12 Draft Format Specification
  for (const part of specMdFiles) {
    addEntry(part.fileName, 'Draf spesifikasi format otomatis (perlu verifikasi): langkah, field, parameter.', part.content);
  }
  addEntry('12_format_spec.json', 'Struktur JSON draf spesifikasi format otomatis.', JSON.stringify(spec, null, 2));

  // 99 Big / legacy files
  addEntry('99_disasm_resolved.md', 'Disassembly ARM64 native teranotasi lengkap — hanya FUNC valid (big file).', buildDisasmMarkdown(summary, validDisasms));
  addEntry('99_disasm_resolved.txt', 'Disassembly ARM64 native plain text — hanya FUNC valid (big file).', buildDisasmText(summary, validDisasms));
  addEntry('99_raw_strings.json', 'Semua raw strings GNU strings -n 4 + 3 tetangga (big file).', JSON.stringify(buildRawStringsJson(summary), null, 2));
  addEntry('99_analysis_master.json', 'Master analysis.json legacy untuk kompatibilitas penuh (big file).', JSON.stringify(analysis, null, 2));
  addEntry('99_summary_extra.json', 'Ringkasan tambahan metadata dinamis & relokasi (legacy).', JSON.stringify(buildSummaryExtraJson(summary), null, 2));

  // Now build 00_START_HERE.md & _meta.json
  const cryptoMdNames = cryptoMdFiles.map((f) => f.fileName);
  const headerMdNames = headerMdFiles.map((f) => f.fileName);
  const dataMdNames = dataMdFiles.map((f) => f.fileName);
  const flowMdNames = flowMdFiles.map((f) => f.fileName);
  const specMdNames = specMdFiles.map((f) => f.fileName);
  const startHereMd = buildStartHereMd(
    analysis,
    algoPayload,
    headerItems,
    tocEntries,
    cryptoMdNames,
    headerMdNames,
    dataMdNames,
    flowMdNames,
    specMdNames,
    flow.summary,
  );
  zip.file('00_START_HERE.md', startHereMd);

  const meta = {
    version: '2.0',
    mode: 'native',
    generatedAt,
    fileName: summary.fileName,
    fileSha256: summary.header.sha256 || null,
    structure,
    counts: {
      algorithms: algoPayload.detected.length,
      headers: headerItems.length,
      imports: summary.dynamic.imports.length,
      exports: summary.dynamic.exports.length,
      stringsCrypto: analysis.strings.crypto.length,
      stringsHeader: analysis.strings.header.length,
      stringsOtherSample: analysis.strings.other.length,
      functionsAll: analysis.functions.length,
      functionsValid: summary.classificationCounts?.func ?? validFuncAddrSet.size,
      dataSymbols: summary.classificationCounts?.data ?? dataSymbolsList.length,
      invalidFuncs: summary.classificationCounts?.invalidFunc ?? 0,
      fallbackRejected: summary.classificationCounts?.fallbackRejected ?? 0,
      functionsCrypto: fnCrypto.count,
      functionsPriority: Math.min(TOP_PRIORITY_FUNCTIONS, analysis.functions.length),
      relocations: summary.dynamic.relocCount,
      flowFamilies: flow.summary.familyCount,
      flowRelevantFunctions: flow.summary.relevantFunctions,
      flowDisassembledRelevant: flow.summary.disassembledRelevant,
      flowConstants: flow.summary.constantsCount,
      cryptoJniCalls: flow.summary.cryptoJniCalls,
      cryptoImportCalls: flow.summary.cryptoImportCalls,
      flowHelperFunctions: flow.summary.helperFunctions,
      flowOffsetAccesses: flow.summary.offsetAccessCount,
      flowTruncatedFunctions: flow.summary.truncatedFunctions,
      warnings: analysis.warnings.length,
    },
    quickFacts: {
      topAlgorithms: algoPayload.detected.slice(0, 10).map((a) => `${a.name} (${a.category})`),
      topHeaders: headerItems.slice(0, 5).map((h) => h.text),
      topCryptoImports: analysis.imports.byCategory.crypto.slice(0, 10).map((i) => i.name),
    },
    howToFind: {
      fileIdentity: '01_file_identity.md',
      algorithm: '02_algorithms.md',
      headers: '03_headers_versions.md',
      imports: '04_imports.md',
      exports: '05_exports.md',
      byteContext: cryptoMdNames.length > 0 ? cryptoMdNames[0] : '06_strings_crypto.md',
      byteContextAll: cryptoMdNames,
      byteContextJson: '06_strings_crypto.json',
      byteContextHeader: headerMdFiles.length > 0 ? headerMdFiles[0].fileName : '06_strings_header.md',
      otherStrings: '06_strings_other.md',
      functionPriority: '07_functions_priority.md',
      functionXref: '07_functions_crypto.md',
      functionImports: '07_functions_imports.md',
      functionsAll: '07_functions.json',
      relocations: '08_relocations.md',
      warnings: '09_warnings.md',
      dataSymbols: dataMdFiles[0]?.fileName ?? '10_data_symbols.md',
      dataSymbolsJson: '10_data_symbols.json',
      cryptoFlow: flowMdNames[0] ?? '11_crypto_flow.md',
      cryptoFlowJson: '11_crypto_flow.json',
      formatSpec: specMdNames[0] ?? '12_format_spec.md',
      formatSpecJson: '12_format_spec.json',
      disasm: '99_disasm_resolved.md',
      rawStrings: '99_raw_strings.json',
      masterAnalysis: '99_analysis_master.json',
    },
    readingOrder: {
      buildEncoder: [
        '09_warnings.md',
        '03_headers_versions.md',
        '02_algorithms.md',
        ...(headerMdNames.length > 0 ? headerMdNames : ['06_strings_header.md']),
        ...(cryptoMdNames.length > 0 ? cryptoMdNames : ['06_strings_crypto.md']),
        '07_functions_crypto.md',
        '99_disasm_resolved.md',
      ],
      quickAlgo: [
        '02_algorithms.md',
        '03_headers_versions.md',
        ...(cryptoMdNames.length > 0 ? cryptoMdNames : ['06_strings_crypto.md']),
      ],
      auditParser: ['09_warnings.md', '_meta.json'],
      dataSymbols: [
        ...(dataMdNames.length > 0 ? dataMdNames : ['10_data_symbols.md']),
        '10_data_symbols.json',
      ],
      understandFlow: [
        ...(flowMdNames.length > 0 ? flowMdNames : ['11_crypto_flow.md']),
        '11_crypto_flow.json',
        ...(specMdNames.length > 0 ? specMdNames : ['12_format_spec.md']),
        '12_format_spec.json',
      ],
    },
    agentHints:
      'Mulai dari 00_START_HERE.md lalu cek 02_algorithms.md dan 07_functions_crypto.md untuk memetakan algoritma & fungsi inti. Gunakan 06_strings_crypto.md/.json untuk byte context sekitar string (16B before, 64B from addr, 32B after) dan 09_warnings.md untuk diagnostic .dynstr/clamp. Hindari membaca file 99_* penuh kecuali memang butuh disassembly atau seluruh raw strings.',
    renamedFrom: {
      'REPORT.md': '00_START_HERE.md (+ dipecah ke 01_* s/d 09_*)',
      'report.json': '_meta.json',
      'analysis.json': '99_analysis_master.json (compat, juga dipecah ke 01_* s/d 09_*)',
      'algorithms.json': '02_algorithms.json (+ 03_headers_versions.json)',
      'imports.csv': '04_imports.csv',
      'exports.csv': '05_exports.csv',
      'relocations.csv': '08_relocations.csv',
      'disasm_resolved.md': '99_disasm_resolved.md',
      'disasm_resolved.txt': '99_disasm_resolved.txt',
      'raw_strings.json': '99_raw_strings.json',
      'summary_extra.json': '99_summary_extra.json',
    },
  };
  zip.file('_meta.json', JSON.stringify(meta, null, 2));

  return zip.generateBlob();
}
