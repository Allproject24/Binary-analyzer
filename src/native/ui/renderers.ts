import type { IndexedStringHit, UnifiedSymbol } from '../../core/types/elf';
import {
  escapeHtml,
  formatBytes,
  formatHex,
  formatNumber,
} from '../../core/ui/format';
import {
  formatStringDisplay,
  renderSearchInput,
  renderSymbolsFooter,
} from '../../core/ui/components';
import type { ImportEntry, NativeActiveFileState } from '../types';
import { bytesToHexPreview } from '../parsers/symbolClassifier';
import type { NativeConstantEntry } from '../disasm/nativeConstants';
import { summarizeFlowOverview } from '../export/flowAnalyzer';
import { detectAlgorithmKeywords, detectHeaderVersionStrings } from '../parsers/rawStrings';


export type ImportCategoryId = 'crypto' | 'json' | 'file_io' | 'memory';

export const IMPORT_CATEGORIES: ReadonlyArray<{
  id: ImportCategoryId;
  label: string;
  regex: RegExp;
}> = [
  {
    id: 'crypto',
    label: 'crypto',
    regex: /^(EVP_|argon2|chacha|aes|sodium_|mbedtls_|crypto_|SHA|MD5|HMAC|RAND_)/i,
  },
  {
    id: 'json',
    label: 'json',
    regex: /(json|cJSON)/i,
  },
  {
    id: 'file_io',
    label: 'file_io',
    regex: /^(fopen|open|read|write|mmap|fread|fwrite|fclose)$/i,
  },
  {
    id: 'memory',
    label: 'memory',
    regex: /^(malloc|free|calloc|realloc|mmap|munmap)$/i,
  },
];

export interface DetectedImportCategory {
  id: ImportCategoryId;
  label: string;
  count: number;
  regex: RegExp;
}

export function detectImportCategories(
  imports: ReadonlyArray<{ name: string }>,
): DetectedImportCategory[] {
  const out: DetectedImportCategory[] = [];
  for (const cat of IMPORT_CATEGORIES) {
    let count = 0;
    for (const imp of imports) {
      if (cat.regex.test(imp.name)) count++;
    }
    if (count > 0) out.push({ id: cat.id, label: cat.label, count, regex: cat.regex });
  }
  return out;
}

export function symbolMatchesCategory(name: string, categoryId: string): boolean {
  if (!categoryId) return true;
  const cat = IMPORT_CATEGORIES.find((c) => c.id === categoryId);
  return cat ? cat.regex.test(name) : true;
}

const DYN_ROWS = 400;

export function buildNativeModeBadge(file: NativeActiveFileState): string {
  const d = file.summary.dynamic;
  const abi = d.abi || 'arm64-v8a';
  if (d.android) {
    const ndk = d.android.ndkVersion ? `NDK ${d.android.ndkVersion}` : 'NDK ?';
    return `NATIVE · ${ndk} · API ${d.android.apiLevel} · ${abi}`;
  }
  const hasSymtab = file.summary.sourceCounts.symtab > 0;
  return `NATIVE · ${hasSymtab ? 'Symbols' : 'Stripped'} · ${abi}`;
}

export function renderNativeOverview(file: NativeActiveFileState): string {
  const { summary } = file;
  const { header, dynamic: d, sourceCounts, callGraph } = summary;

  const warningsHtml =
    summary.warnings.length > 0
      ? `<div class="alert alert-warn">
          <div class="alert-title">Catatan (${summary.warnings.length})</div>
          <ul class="alert-list">${summary.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul>
        </div>`
      : '';

  const neededHtml =
    d.needed.length > 0
      ? `<div class="chip-wrap">${d.needed
          .map((lib) => `<span class="meta-pill mono">${escapeHtml(lib)}</span>`)
          .join('')}</div>`
      : d.neededTagCount > 0 && !d.dynstrResolved
        ? '<span class="muted">DT_NEEDED: tidak dapat dibaca (.dynstr tidak ter-resolve)</span>'
        : '<span class="muted">Statis (tanpa DT_NEEDED)</span>';

  const detectedCats = detectImportCategories(d.imports);
  const libSummaryParts: string[] = [];
  if (d.needed.length > 0) libSummaryParts.push(`Library: ${d.needed.join(', ')}`);
  else if (d.neededTagCount > 0 && !d.dynstrResolved) libSummaryParts.push('Library: tidak dapat dibaca (.dynstr gagal resolve)');
  if (detectedCats.length > 0) libSummaryParts.push(`kategori import: ${detectedCats.map((c) => c.label).join(', ')}`);
  const libSummaryText = libSummaryParts.join('; ');
  const detectedAlgos = detectAlgorithmKeywords(summary.rawStrings);
  const detectedAlgosText = detectedAlgos.map((a) => `${a.name} (${a.category})`).join(', ');
  const detectedHeaders = detectHeaderVersionStrings(summary.rawStrings, 15);
  const detectedHeadersText = detectedHeaders.map((h) => h.text).join(' · ');
  const flowOverview = summarizeFlowOverview(summary);

  const sourceItems = [
    { key: 'dynsym', label: 'dynsym', count: sourceCounts.dynsym, cls: 'badge-dyn' },
    { key: 'symtab', label: 'symtab', count: sourceCounts.symtab, cls: 'badge-dyn' },
    { key: 'plt', label: 'plt', count: sourceCounts.plt, cls: 'badge-plt' },
    { key: 'unwind', label: 'unwind', count: sourceCounts.unwind, cls: 'badge-unwind' },
    { key: 'bl-target', label: 'bl-target', count: sourceCounts['bl-target'], cls: 'badge-bl' },
  ];

  const relocEntries = Object.entries(d.relocBySection);
  const relocDetailHtml =
    relocEntries.length > 0
      ? relocEntries
          .map(
            ([sec, cnt]) =>
              `<div class="kv-row"><span class="kv-k mono">${escapeHtml(sec)}</span><span class="kv-v mono">${formatNumber(cnt)}</span></div>`,
          )
          .join('')
      : '<div class="kv-empty muted tiny">Tidak ada relokasi.</div>';

  return `
    <div class="view-enter stack-12">
      ${
        summary.classificationCounts && summary.classificationCounts.sttFuncCount === 0
          ? `<div class="alert alert-info">
              <span>Tidak ada simbol STT_FUNC terdeteksi; kode internal mungkin hanya dapat dijangkau lewat callgraph/PLT/unwind/bl-target.</span>
            </div>`
          : ''
      }
      ${warningsHtml}

      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">Impor / Ekspor</div>
          <div class="stat-value">${formatNumber(d.imports.length)} / ${formatNumber(d.exports.length)}</div>
          <div class="stat-sub">${formatNumber(d.pltStubCount)} stub PLT</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Relokasi</div>
          <div class="stat-value">${formatNumber(d.relocCount)}</div>
          <div class="stat-sub">${d.usedApackedRelocs ? 'APS2 packed' : 'standar'}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Fungsi Valid</div>
          <div class="stat-value">${formatNumber(summary.classificationCounts?.func ?? sourceCounts.dynsym + sourceCounts.symtab)}</div>
          <div class="stat-sub">${formatNumber(summary.classificationCounts?.data ?? 0)} data · ${formatNumber(summary.classificationCounts?.invalidFunc ?? 0)} invalid</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Ukuran File</div>
          <div class="stat-value">${formatBytes(header.fileSize)}</div>
          <div class="stat-sub">${summary.elapsedMs} ms parse · ${formatNumber(callGraph.edgeCount)} edge</div>
        </div>
      </div>

      <div class="card card-pad-sm">
        <div class="muted tiny">Alur terdeteksi: <strong class="mono">${formatNumber(flowOverview.familyCount)}</strong> famili, <strong class="mono">${formatNumber(flowOverview.relevantFuncCount)}</strong> fungsi relevan</div>
      </div>

      <section class="section">
        <div class="section-heading">Sumber Simbol Native</div>
        <div class="card card-pad-sm">
          <div class="source-grid">
            ${sourceItems
              .map(
                (item) => `<button class="source-pill" data-action="filter-jump" data-source="${item.key}" type="button">
                  <span class="badge ${item.cls}">${item.label}</span>
                  <span class="source-num">${formatNumber(item.count)}</span>
                </button>`,
              )
              .join('')}
          </div>
        </div>
      </section>

      <section class="section">
        <div class="section-heading">Identitas Library Native</div>
        <div class="card kv-card">
          <div class="kv-row">
            <span class="kv-k">SONAME</span>
            <span class="kv-v mono truncate">${escapeHtml(d.soname || '-')}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Target</span>
            <span class="kv-v mono">${escapeHtml(header.eMachineName)} (${escapeHtml(header.eiClass)} · ${escapeHtml(header.eTypeName)})</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">NDK / ABI</span>
            <span class="kv-v mono truncate">${escapeHtml(
              d.android
                ? `${d.android.ndkVersion || 'NDK ?'} · API ${d.android.apiLevel} · ${d.abi}`
                : `- · ${d.abi}`,
            )}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Program / Section</span>
            <span class="kv-v mono">${header.ePhnum} / ${header.eShnum}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Entry Point</span>
            <span class="kv-v mono">${formatHex(header.eEntry)}</span>
          </div>
          <div class="kv-row kv-row-col">
            <span class="kv-k">Build-ID</span>
            <span class="kv-v mono break-word tiny">${escapeHtml(d.buildId || '-')}</span>
          </div>
          <div class="kv-row kv-row-col">
            <span class="kv-k">SHA-256</span>
            <span class="kv-v mono break-word tiny">${escapeHtml(header.sha256)}</span>
          </div>
          <div class="kv-row kv-row-col">
            <span class="kv-k">DT_NEEDED</span>
            <div class="kv-v">${neededHtml}</div>
          </div>
          ${
            libSummaryText
              ? `<div class="kv-row kv-row-col">
                  <span class="kv-k">Ringkasan Library &amp; Kategori</span>
                  <span class="kv-v mono break-word tiny">${escapeHtml(libSummaryText)}</span>
                </div>`
              : ''
          }
          ${
            detectedAlgosText
              ? `<div class="kv-row kv-row-col">
                  <span class="kv-k">String algoritma terdeteksi</span>
                  <span class="kv-v mono break-word tiny">${escapeHtml(detectedAlgosText)}</span>
                </div>`
              : ''
          }
          ${
            detectedHeadersText
              ? `<div class="kv-row kv-row-col">
                  <span class="kv-k">Header / versi terdeteksi</span>
                  <span class="kv-v mono break-word tiny">${escapeHtml(detectedHeadersText)}</span>
                </div>`
              : ''
          }
        </div>
      </section>

      <section class="section">
        <div class="section-heading">Relokasi per Sumber (${formatNumber(d.relocCount)})</div>
        <div class="card kv-card">${relocDetailHtml}</div>
      </section>
    </div>
  `;
}

export function renderNativeImpExpView(file: NativeActiveFileState, selectedCategory = ''): string {
  const d = file.summary.dynamic;
  const detectedCats = detectImportCategories(d.imports);
  const filteredImports = selectedCategory
    ? d.imports.filter((i) => symbolMatchesCategory(i.name, selectedCategory))
    : d.imports;
  const imps = filteredImports.slice(0, DYN_ROWS);
  const catChipsHtml =
    detectedCats.length > 0
      ? `<div class="chip-row" aria-label="Filter kategori import">
          <button type="button" class="filter-chip${!selectedCategory ? ' active' : ''}" data-action="chip-category" data-category="">Semua</button>
          ${detectedCats
            .map(
              (c) => `<button type="button" class="filter-chip${selectedCategory === c.id ? ' active' : ''}" data-action="chip-category" data-category="${c.id}">${escapeHtml(c.label)}<span class="chip-count">${c.count}</span></button>`,
            )
            .join('')}
        </div>`
      : '';
  const exps = d.exports.slice(0, DYN_ROWS);

  const note = (total: number): string =>
    total > DYN_ROWS
      ? `<p class="muted tiny">Menampilkan ${DYN_ROWS} dari ${formatNumber(total)}; daftar lengkap ada di nativeZip.</p>`
      : '';

  const impRows = imps
    .map(
      (i) => `<tr>
        <td class="mono">${escapeHtml(i.name)}</td>
        <td class="mono">${escapeHtml(i.version || '-')}</td>
        <td class="mono">${escapeHtml(i.library || '-')}</td>
        <td class="mono">${i.gotAddr ? formatHex(i.gotAddr) : '-'}</td>
        <td class="mono">${i.pltAddr ? formatHex(i.pltAddr) : '-'}</td>
        <td class="mono">${formatNumber(i.callSites)}</td>
        <td>${escapeHtml(i.libSource)}</td>
      </tr>`,
    )
    .join('');

  const expRows = exps
    .map(
      (e) => `<tr>
        <td class="mono">${escapeHtml(e.name)}</td>
        <td class="mono">${e.address > 0 ? `<button type="button" class="btn-link mono" data-action="open-disasm" data-addr="${e.address}">${formatHex(e.address)}</button>` : '-'}</td>
        <td class="mono">${formatNumber(e.size)}</td>
        <td>${escapeHtml(e.binding)}</td>
        <td>${escapeHtml(e.visibility)}</td>
        <td>${escapeHtml(e.type)}</td>
      </tr>`,
    )
    .join('');

  return `
    <div class="view-enter stack-12">
      <section class="section">
        <div class="section-heading">Impor (${formatNumber(filteredImports.length)}${selectedCategory ? ` · ${escapeHtml(selectedCategory)}` : ''})</div>
        <div class="card card-pad-sm stack-8">
          ${catChipsHtml}
          ${note(filteredImports.length)}
          <div class="dyn-scroll"><table class="dyn-table">
            <thead><tr><th>Nama</th><th>Versi</th><th>Library</th><th>GOT</th><th>PLT</th><th>Call site</th><th>Sumber Lib</th></tr></thead>
            <tbody>${impRows || '<tr><td colspan="7" class="muted">Tidak ada impor.</td></tr>'}</tbody>
          </table></div>
        </div>
      </section>

      <section class="section">
        <div class="section-heading">Ekspor (${formatNumber(d.exports.length)})</div>
        <div class="card card-pad-sm">
          ${note(d.exports.length)}
          <div class="dyn-scroll"><table class="dyn-table">
            <thead><tr><th>Nama</th><th>Alamat</th><th>Ukuran</th><th>Binding</th><th>Visibility</th><th>Type</th></tr></thead>
            <tbody>${expRows || '<tr><td colspan="6" class="muted">Tidak ada ekspor.</td></tr>'}</tbody>
          </table></div>
        </div>
      </section>
    </div>
  `;
}

export function renderNativeSymbolsShell(
  file: NativeActiveFileState,
  totalCount: number,
  shownCount: number,
  multiFileCount: number,
  selectedCategory = '',
  selectedKind = '',
): string {
  const { filter } = file;
  const sourceChips = [
    { id: '', label: 'Semua' },
    { id: 'dynsym', label: 'dynsym' },
    { id: 'symtab', label: 'symtab' },
    { id: 'plt', label: 'plt' },
    { id: 'unwind', label: 'unwind' },
    { id: 'bl-target', label: 'bl-target' },
  ];

  const detectedCats = detectImportCategories(file.summary.dynamic.imports);
  const nativePlaceholder =
    detectedCats.length > 0
      ? `Cari simbol atau kategori — ${detectedCats.map((c) => c.label).join(' · ')}...`
      : 'Cari simbol...';
  const catChipsHtml =
    detectedCats.length > 0
      ? `<div class="chip-row" aria-label="Kategori import">
          <button type="button" class="filter-chip${!selectedCategory ? ' active' : ''}" data-action="chip-category" data-category="">Semua Kategori</button>
          ${detectedCats
            .map(
              (c) => `<button type="button" class="filter-chip${selectedCategory === c.id ? ' active' : ''}" data-action="chip-category" data-category="${c.id}">${escapeHtml(c.label)}<span class="chip-count">${c.count}</span></button>`,
            )
            .join('')}
        </div>`
      : '';
  const kindChips = [
    { id: '', label: 'Semua' },
    { id: 'FUNC', label: 'Fungsi' },
    { id: 'DATA', label: 'Data' },
    { id: 'IMPOR', label: 'Impor' },
  ];
  const cls = file.summary.classificationCounts;
  const funcCnt = cls?.func ?? file.summary.symbols.filter((s) => s.kind === 'FUNC').length;
  const dataCnt = cls?.data ?? file.summary.symbols.filter((s) => s.kind === 'DATA').length;
  const imporCnt = file.summary.dynamic.imports.length + file.summary.symbols.filter((s) => s.kind === 'IMPOR').length;
  const metaCnt = cls?.meta ?? file.summary.symbols.filter((s) => s.kind === 'META').length;
  const showNoSttFuncBanner = cls !== undefined && cls.sttFuncCount === 0;
  const showCross = filter.crossFile && filter.query.trim().length > 0;

  return `
    <div class="view-enter">
      <div class="sticky-controls">
        ${renderSearchInput({
          id: 'search-input',
          value: filter.query,
          placeholder: nativePlaceholder,
          clearAction: 'clear-search',
        })}

        <div class="chip-row" aria-label="Filter sumber native">
          ${sourceChips
            .map(
              (c) =>
                `<button type="button" class="filter-chip${filter.source === c.id ? ' active' : ''}" data-action="chip-source" data-source="${c.id}">${c.label}</button>`,
            )
            .join('')}
          ${
            multiFileCount > 1
              ? `<button type="button" class="filter-chip${filter.crossFile ? ' active-cross' : ''}" data-action="toggle-cross">Lintas file</button>`
              : ''
          }
        </div>
      </div>

      <div class="list-filters">
        <div class="chip-row" aria-label="Filter tipe simbol">
          ${kindChips
            .map(
              (c) => `<button type="button" class="filter-chip${selectedKind === c.id ? ' active' : ''}" data-action="chip-kind" data-kind="${c.id}">${c.label}</button>`,
            )
            .join('')}
        </div>
        ${catChipsHtml}
        ${
          showNoSttFuncBanner
            ? `<div class="alert alert-info" style="margin:4px 0">
                <span class="tiny">Tidak ada simbol STT_FUNC terdeteksi; kode internal mungkin hanya dapat dijangkau lewat callgraph/PLT/unwind/bl-target.</span>
              </div>`
            : ''
        }
        <div class="list-status">
          <span class="mono tiny"><strong>${formatNumber(funcCnt)}</strong> fungsi, <strong>${formatNumber(dataCnt)}</strong> data, <strong>${formatNumber(imporCnt)}</strong> impor, <strong>${formatNumber(metaCnt)}</strong> meta</span>
          ${
            filter.source || filter.query || selectedCategory || selectedKind
              ? `<button type="button" class="btn-link" data-action="reset-filters">Reset</button>`
              : `<span>${formatNumber(totalCount)} tampil</span>`
          }
        </div>
      </div>

      <div id="symbols-list" class="sym-list"></div>

      ${renderSymbolsFooter(shownCount, totalCount)}
    </div>
  `;
}

export function renderNativeStringsView(
  hits: IndexedStringHit[],
  query: string,
  loading: boolean,
): string {
  const rowsHtml = hits
    .map((h) => {
      const refCount = h.xref?.functions.length ?? 0;
      const refsHtml =
        h.xref && refCount > 0
          ? `<div class="xref-refs">
              ${h.xref.functions
                .map((fn) => {
                  const inst = h.xref?.instructions.find((ins) => ins.func === fn.name);
                  return `<button type="button" class="xref-fn-btn" data-action="open-disasm" data-addr="${fn.addr}">
                    <span class="mono truncate">${escapeHtml(fn.name)}</span>
                    <span class="mono muted tiny">${inst ? formatHex(inst.pc) : formatHex(fn.addr)}</span>
                  </button>`;
                })
                .join('')}
            </div>`
          : `<div class="xref-refs muted tiny">Tidak ada xref instruksi langsung terindeks.</div>`;

      return `<details class="str-row">
        <summary class="str-summary">
          <div class="str-row-top">
            <span class="sym-addr mono">${formatHex(h.address)}</span>
            <span class="meta-pill mono">${refCount > 0 ? `${refCount} fn` : escapeHtml(h.section)}</span>
          </div>
          <div class="str-val mono truncate">${formatStringDisplay(h.value, h.xref?.truncated, h.xref?.raw)}</div>
        </summary>
        ${refsHtml}
      </details>`;
    })
    .join('');

  return `
    <div class="view-enter">
      <div class="sticky-controls">
        <div class="search-row">
          <div class="flex-1">
            ${renderSearchInput({
              id: 'strings-search-input',
              value: query,
              placeholder: 'Cari C-string / raw .rodata…',
            })}
          </div>
          <button type="button" class="btn btn-primary btn-h40" data-action="search-strings" ${loading ? 'disabled' : ''}>
            ${loading ? '…' : 'Cari'}
          </button>
        </div>
        <div class="list-status">
          <span><strong>${hits.length}</strong> string native</span>
          <span>Tap string untuk lihat fungsi perujuk</span>
        </div>
      </div>

      <div class="str-list">
        ${
          loading
            ? `<div class="center-state"><div class="spinner"></div><p>Memindai raw .rodata…</p></div>`
            : hits.length > 0
              ? rowsHtml
              : `<div class="center-state">Tekan <strong>Cari</strong> untuk memuat C-string &amp; raw <code>.rodata</code> XREF.</div>`
        }
      </div>
    </div>
  `;
}

export function renderNativeExportView(
  file: NativeActiveFileState,
  isBusy: boolean,
  progressText: string,
  progressPct: number,
): string {
  const { summary } = file;
  const validFuncSet = new Set(summary.symbols.filter((s) => !s.kind || s.kind === 'FUNC').map((s) => s.address));
  const validFuncCount = summary.classificationCounts?.func ?? validFuncSet.size;
  let cachedCount = 0;
  for (const addr of file.disasmCache.keys()) {
    if (validFuncSet.has(addr)) cachedCount++;
  }
  const impCount = summary.dynamic.imports.length;
  const expCount = summary.dynamic.exports.length;
  const relCount = summary.dynamic.relocCount;
  const rawCount = summary.rawStrings.length;
  const symCount = summary.symbols.length;

  const groups: Array<{
    title: string;
    items: Array<{ name: string; desc: string; size: string }>;
  }> = [
    {
      title: 'BACA DULU',
      items: [
        { name: '00_START_HERE.md', desc: 'Ringkasan, quick findings, TOC, dan lookup cepat', size: '~3–8 KB' },
        { name: '_meta.json', desc: 'Metadata machine-readable untuk AI + mapping file lama', size: '~3–6 KB' },
      ],
    },
    {
      title: 'RINGKAS',
      items: [
        { name: '01_file_identity.md / .json', desc: 'Nama, ukuran, SHA-256, SONAME, Build-ID, NDK, ABI', size: '~1–2 KB' },
        { name: '02_algorithms.md / .json', desc: 'Algoritma terdeteksi (Cipher / KDF / Hash-MAC / Asym)', size: '~2–12 KB' },
        { name: '03_headers_versions.md / .json', desc: 'String versi/format header + alamat', size: '~1–8 KB' },
        { name: '04_imports.md / .json / .csv', desc: `${formatNumber(impCount)} impor per kategori (GOT/PLT/callSites)`, size: `~${formatBytes(Math.max(2048, impCount * 140))}` },
        { name: '05_exports.md / .json / .csv', desc: `${formatNumber(expCount)} simbol ekspor library`, size: `~${formatBytes(Math.max(1024, expCount * 110))}` },
      ],
    },
    {
      title: 'STRING + KONTEKS',
      items: [
        { name: '06_strings_crypto.md / .json', desc: 'String crypto + byte window (16B before, 64B from, 32B after)', size: '~8–80 KB' },
        { name: '06_strings_header.md / .json', desc: 'String header/versi + byte window (auto-split > 500 baris)', size: '~4–40 KB' },
        { name: '06_strings_other.md', desc: 'Hingga 500 sampel string lain (tanpa byte context)', size: '~16–48 KB' },
      ],
    },
    {
      title: 'FUNGSI',
      items: [
        { name: '07_functions_priority.md', desc: 'Top 200 fungsi berdasarkan refStrings + callees + callers', size: '~12–36 KB' },
        { name: '07_functions_crypto.md', desc: 'Fungsi yang mereferensi minimal satu string crypto', size: '~2–24 KB' },
        { name: '07_functions_imports.md', desc: 'Fungsi pemanggil impor crypto / json / file_io / memory', size: '~2–24 KB' },
        { name: '07_functions.json', desc: `Hingga 2.000 fungsi prioritas dari ${formatNumber(symCount)} simbol`, size: `~${formatBytes(Math.max(4096, Math.min(2000, symCount) * 260))}` },
      ],
    },
    {
      title: 'DETAIL',
      items: [
        { name: '08_relocations.md / .json / .csv', desc: `${formatNumber(relCount)} relokasi (ringkasan tipe + CSV penuh)`, size: `~${formatBytes(Math.max(2048, relCount * 60))}` },
        { name: '09_warnings.md', desc: `Diagnostic .dynstr, DATA skip, INVALID_FUNC, fallback ditolak (${summary.warnings.length}+)`, size: '~1–4 KB' },
        { name: '10_data_symbols.md / .json', desc: `${formatNumber(summary.classificationCounts?.data ?? 0)} simbol DATA (demangled hint, ELF type, preview)`, size: '~4–48 KB' },
      ],
    },
    {
      title: 'ALUR & DRAF SPESIFIKASI',
      items: [
        { name: '11_crypto_flow.md / .json', desc: 'Rekonstruksi alur data/kripto, urutan fungsi, impor, konstanta, offset, peran hipotesis', size: '~8–64 KB' },
        { name: '12_format_spec.md / .json', desc: 'Draf spesifikasi format otomatis (perlu verifikasi): langkah, field, parameter', size: '~4–24 KB' },
      ],
    },
    {
      title: 'BESAR / RAW',
      items: [
        { name: '99_disasm_resolved.md / .txt', desc: 'Disassembly ARM64 native teranotasi lengkap', size: `~${formatBytes(Math.max(4096, Math.max(1, cachedCount) * 1500))}` },
        { name: '99_raw_strings.json', desc: `${formatNumber(rawCount)} raw string (GNU strings -n 4) + 3 tetangga`, size: `~${formatBytes(Math.max(2048, rawCount * 180))}` },
        { name: '99_analysis_master.json', desc: 'Master analysis.json legacy untuk kompatibilitas', size: `~${formatBytes(Math.max(16384, rawCount * 120 + symCount * 80))}` },
        { name: '99_summary_extra.json', desc: 'Metadata dinamis & relokasi tambahan (legacy)', size: '~2–6 KB' },
      ],
    },
  ];

  const groupsHtml = groups
    .map(
      (g) => `
        <div class="export-group">
          <div class="export-group-title">${escapeHtml(g.title)}</div>
          <div class="export-group-list">
            ${g.items
              .map(
                (item) => `<div class="export-item">
                  <span class="check-dot">✓</span>
                  <div class="export-item-body">
                    <div class="export-item-top">
                      <span class="check-name mono">${escapeHtml(item.name)}</span>
                      <span class="export-item-size mono muted tiny">${escapeHtml(item.size)}</span>
                    </div>
                    <div class="muted tiny">${escapeHtml(item.desc)}</div>
                  </div>
                </div>`,
              )
              .join('')}
          </div>
        </div>`,
    )
    .join('');

  return `
    <div class="view-enter stack-12">
      <section class="section">
        <div class="section-heading">Ekspor Native ZIP (v2.0 Terstruktur)</div>
        <div class="card card-pad-sm stack-12">
          <div class="export-head">
            <div class="export-file mono truncate">${escapeHtml(file.fileName)}</div>
            <div class="muted tiny">${formatBytes(summary.fileSize)} · ${formatNumber(validFuncCount)} fungsi valid · ${formatNumber(cachedCount)} ter-cache · ${formatNumber(relCount)} relokasi</div>
          </div>

          <div class="export-groups">
            ${groupsHtml}
          </div>

          ${
            isBusy
              ? `<div class="progress-inline">
                  <div class="progress-meta"><span>${escapeHtml(progressText)}</span><span>${progressPct}%</span></div>
                  <div class="progress-track"><div class="progress-fill" style="width:${progressPct}%"></div></div>
                </div>`
              : ''
          }

          <button type="button" class="btn btn-primary btn-export" data-action="export-zip" ${isBusy ? 'disabled' : ''}>
            ${isBusy ? 'Memproses ZIP…' : 'Ekspor ZIP'}
          </button>
        </div>
      </section>
    </div>
  `;
}

export function renderNativeDataDetail(
  sym: UnifiedSymbol,
  rawBytes: Uint8Array | null,
  xrefCount: number,
  isInvalidFunc = false,
): string {
  const isZts = sym.fullName.startsWith('_ZTS');
  const off = sym.fileOffset ?? -1;
  let asciiPreview = '';
  let hexDump = '';
  const neighbors: string[] = [];

  if (rawBytes && off >= 0 && off < rawBytes.length) {
    const readLen = Math.min(Math.max(sym.size > 0 ? sym.size : 64, 16), 64, rawBytes.length - off);
    hexDump = bytesToHexPreview(rawBytes, off, readLen);

    let run = '';
    for (let i = 0; i < Math.min(160, rawBytes.length - off); i++) {
      const b = rawBytes[off + i];
      if (b === 0) break;
      if (b < 0x20 || b > 0x7e) {
        run = '';
        break;
      }
      run += String.fromCharCode(b);
    }
    if (run.length >= (isZts ? 2 : 4)) {
      asciiPreview = run;
      let pos = off + run.length + 1;
      let guard = 0;
      while (pos < rawBytes.length && neighbors.length < 3 && guard < 256) {
        guard++;
        while (pos < rawBytes.length && rawBytes[pos] === 0) pos++;
        if (pos >= rawBytes.length) break;
        let nb = '';
        for (let j = 0; j < 96 && pos + j < rawBytes.length; j++) {
          const ch = rawBytes[pos + j];
          if (ch === 0) break;
          if (ch < 0x20 || ch > 0x7e) {
            nb = '';
            break;
          }
          nb += String.fromCharCode(ch);
        }
        if (nb.length >= 3) {
          neighbors.push(nb);
          pos += nb.length + 1;
        } else {
          break;
        }
      }
    }
  }

  const badgeCls = isInvalidFunc
    ? 'badge badge-kind-invalid'
    : sym.kind === 'META'
      ? 'badge badge-kind-meta'
      : sym.kind === 'IMPOR'
        ? 'badge badge-kind-impor'
        : 'badge badge-kind-data';

  return `
    <div class="detail-overlay">
      <div class="detail-header">
        <div class="detail-title-wrap">
          <div class="detail-title-row">
            <span class="${badgeCls}">${escapeHtml(sym.kind || 'DATA')}</span>
            <span class="mono tiny muted">${formatHex(sym.address)}</span>
          </div>
          <div class="detail-name mono truncate">${escapeHtml(sym.fullName)}</div>
        </div>
        <button type="button" class="btn btn-secondary btn-h40" data-action="close-detail">Tutup</button>
      </div>

      <div class="detail-body stack-12">
        ${
          isInvalidFunc
            ? `<div class="alert alert-error">
                <span>Disassembly ditolak: ${escapeHtml(sym.kindReason || 'alamat di luar segmen PF_X atau tidak 4-byte aligned')}. Decoder fallback tidak dipanggil.</span>
              </div>`
            : `<div class="alert alert-info">
                <span class="tiny">Simbol non-fungsi (${escapeHtml(sym.kind || 'DATA')}) tidak di-disasm. Menampilkan panel Data View.</span>
              </div>`
        }

        <div class="card kv-card">
          <div class="kv-row kv-row-col">
            <span class="kv-k">Nama / Demangled Hint</span>
            <span class="kv-v mono break-word tiny">${escapeHtml(sym.demangledHint || '-')}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Tipe ELF</span>
            <span class="kv-v mono">${escapeHtml(sym.elfTypeName || '-')} · ${escapeHtml(sym.elfBind || '-')} · ${escapeHtml(sym.elfVisibility || '-')}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Section / Segmen</span>
            <span class="kv-v mono">${escapeHtml(sym.sectionName || '-')} (${escapeHtml(sym.sectionFlags || '-')})</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">VA / File Offset</span>
            <span class="kv-v mono">${formatHex(sym.address)} / ${off >= 0 ? formatHex(off) : '-'}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Ukuran</span>
            <span class="kv-v mono">${formatNumber(sym.size)} byte</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Xref Kode</span>
            <span class="kv-v mono">${xrefCount > 0 ? `${formatNumber(xrefCount)} referensi` : '(tidak ada xref kode)'}</span>
          </div>
        </div>

        <section class="section">
          <div class="section-heading">${isZts ? 'String Typeinfo (_ZTS*)' : asciiPreview ? 'Preview ASCII String' : 'Preview Hex Dump'}</div>
          <div class="card card-pad-sm stack-8">
            ${
              asciiPreview
                ? `<div class="mono break-word">${escapeHtml(asciiPreview)}</div>
                   ${
                     neighbors.length > 0
                       ? `<div class="muted tiny">Tetangga: ${neighbors.map((n) => `<code class="mono">${escapeHtml(n)}</code>`).join(' · ')}</div>`
                       : ''
                   }`
                : `<div class="mono tiny break-word">${escapeHtml(hexDump || '(tidak ada byte pada offset ini)')}</div>`
            }
          </div>
        </section>

        ${
          asciiPreview && hexDump
            ? `<section class="section">
                <div class="section-heading">Hex Dump (maks 64 byte)</div>
                <div class="card card-pad-sm"><div class="mono tiny break-word">${escapeHtml(hexDump)}</div></div>
              </section>`
            : ''
        }
      </div>
    </div>
  `;
}

export function renderNativeImportDetail(imp: ImportEntry): string {
  return `
    <div class="detail-overlay">
      <div class="detail-header">
        <div class="detail-title-wrap">
          <div class="detail-title-row">
            <span class="badge badge-kind-impor">IMPOR</span>
            <span class="mono tiny muted">${imp.gotAddr ? `GOT ${formatHex(imp.gotAddr)}` : imp.pltAddr ? `PLT ${formatHex(imp.pltAddr)}` : 'SHN_UNDEF'}</span>
          </div>
          <div class="detail-name mono truncate">${escapeHtml(imp.name)}</div>
        </div>
        <button type="button" class="btn btn-secondary btn-h40" data-action="close-detail">Tutup</button>
      </div>

      <div class="detail-body stack-12">
        <div class="alert alert-info">
          <span class="tiny">Simbol impor eksternal (UND/GOT) tidak di-disasm. Menampilkan detail ringkas impor.</span>
        </div>

        <div class="card kv-card">
          <div class="kv-row kv-row-col">
            <span class="kv-k">Label</span>
            <span class="kv-v mono break-word tiny">${escapeHtml(imp.label || imp.name)}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Library</span>
            <span class="kv-v mono">${escapeHtml(imp.library || '-')} <span class="muted tiny">(${escapeHtml(imp.libSource)})</span></span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Versi</span>
            <span class="kv-v mono">${escapeHtml(imp.version || '-')}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">GOT Address</span>
            <span class="kv-v mono">${imp.gotAddr ? formatHex(imp.gotAddr) : '-'}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">PLT Address</span>
            <span class="kv-v mono">${imp.pltAddr ? formatHex(imp.pltAddr) : '-'}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Call Sites</span>
            <span class="kv-v mono">${formatNumber(imp.callSites)}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Binding / Type</span>
            <span class="kv-v mono">${escapeHtml(imp.binding || '-')} · ${escapeHtml(imp.type || '-')}</span>
          </div>
          <div class="kv-row">
            <span class="kv-k">Symbol Index</span>
            <span class="kv-v mono">${formatNumber(imp.symbolIndex)}</span>
          </div>
        </div>
      </div>
    </div>
  `;
}

export function renderNativeConstantsPanel(constants: NativeConstantEntry[]): string {
  if (constants.length === 0) return '';
  const rows = constants
    .slice(0, 60)
    .map(
      (c) => `<tr>
        <td class="mono">${formatHex(c.pc)}</td>
        <td class="mono">${escapeHtml(c.reg)}</td>
        <td class="mono">${escapeHtml(c.hex)}</td>
        <td class="mono">${escapeHtml(c.value)}</td>
      </tr>`,
    )
    .join('');
  return `
    <div class="native-const-panel card card-pad-sm stack-8">
      <div class="section-heading">Konstanta 64-bit (MOVZ/MOVK) <span class="badge-green-sm">${constants.length}</span></div>
      <div class="dyn-scroll">
        <table class="dyn-table">
          <thead><tr><th>PC</th><th>Reg</th><th>Hex</th><th>Desimal</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}
