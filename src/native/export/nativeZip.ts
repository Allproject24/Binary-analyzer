import type { DisasmFunctionResult } from '../../core/types/elf';
import { formatHex } from '../../core/ui/format';
import { ZipWriter, csvEscape } from '../../core/zip/writer';
import { RELOC_SECTION_NAMES, relocTypeName } from '../parsers/dynamicInfo';
import { detectAlgorithmKeywords, detectHeaderVersionStrings } from '../parsers/rawStrings';
import { buildMappedAnalysis, buildReportMarkdown } from './mappedReport';
import type { NativeAnalysisSummary } from '../types';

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

function buildAlgorithmsJson(summary: NativeAnalysisSummary) {
  const algorithms = detectAlgorithmKeywords(summary.rawStrings).map((a) => ({
    name: a.name,
    category: a.category,
    count: a.count,
    sampleOffset: formatHex(a.sampleOffset),
    sampleAddr: a.sampleAddr ? formatHex(a.sampleAddr) : null,
  }));
  const headersAndVersions = detectHeaderVersionStrings(summary.rawStrings, 100).map((h) => ({
    addr: h.addr ? formatHex(h.addr) : null,
    offset: formatHex(h.offset),
    text: h.text,
  }));
  return {
    totalRawStrings: summary.rawStrings.length,
    algorithms,
    headersAndVersions,
  };
}

export async function generateNativeExportZip(
  summary: NativeAnalysisSummary,
  disasms: DisasmFunctionResult[],
  rawBytes: Uint8Array | null = null,
): Promise<Blob> {
  const zip = new ZipWriter();

  const report = {
    mode: 'native',
    generatedAt: new Date().toISOString(),
    fileName: summary.fileName,
    fileSize: summary.fileSize,
    header: summary.header,
    soname: summary.dynamic.soname,
    buildId: summary.dynamic.buildId || null,
    abi: summary.dynamic.abi,
    android: summary.dynamic.android,
    needed: summary.dynamic.needed,
    sourceCounts: summary.sourceCounts,
    importsCount: summary.dynamic.imports.length,
    exportsCount: summary.dynamic.exports.length,
    relocCount: summary.dynamic.relocCount,
    pltStubCount: summary.dynamic.pltStubCount,
    callGraph: {
      nodes: summary.callGraph.nodeCount,
      edges: summary.callGraph.edgeCount,
    },
    warnings: summary.warnings,
    disassembledFunctions: disasms.length,
  };

  const mappedAnalysis = buildMappedAnalysis(summary, rawBytes);
  zip.file('REPORT.md', buildReportMarkdown(mappedAnalysis));
  zip.file('analysis.json', JSON.stringify(mappedAnalysis, null, 2));
  zip.file('report.json', JSON.stringify(report, null, 2));
  zip.file('imports.csv', buildImportsCsv(summary));
  zip.file('exports.csv', buildExportsCsv(summary));
  zip.file('relocations.csv', buildRelocationsCsv(summary));
  zip.file('summary_extra.json', JSON.stringify(buildSummaryExtraJson(summary), null, 2));
  zip.file('disasm_resolved.md', buildDisasmMarkdown(summary, disasms));
  zip.file('raw_strings.json', JSON.stringify(buildRawStringsJson(summary), null, 2));
  zip.file('algorithms.json', JSON.stringify(buildAlgorithmsJson(summary), null, 2));
  zip.file('disasm_resolved.txt', buildDisasmText(summary, disasms));

  return zip.generateBlob();
}
