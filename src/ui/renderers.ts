import type {
  CrossFileSearchResult,
  DisasmFunctionResult,
  UnifiedSymbol,
} from '../types/elf';
import type { ActiveFileState, IndexedStringHit } from '../types/worker';
import {
  escapeHtml,
  formatBytes,
  formatHex,
  formatNumber,
  shortPkgName,
  sourceBadgeClass,
} from './format';

export interface SymbolizeHit {
  address: number;
  symbol: UnifiedSymbol | null;
  offset: number;
}

function formatSourceFileLine(
  sourceFile: string,
  lineStart: number,
  lineEnd: number,
): string {
  if (!sourceFile) return '';
  if (lineStart > 0 && lineEnd > lineStart) {
    return `${sourceFile}:${lineStart}-${lineEnd}`;
  }
  if (lineStart > 0) {
    return `${sourceFile}:${lineStart}`;
  }
  return sourceFile;
}

function shortFileName(path: string): string {
  if (!path) return '';
  const idx = path.lastIndexOf('/');
  return idx >= 0 ? path.slice(idx + 1) : path;
}

const MAX_STRING_DISPLAY = 120;

function formatStringDisplay(value: string, truncated?: boolean, raw?: boolean): string {
  const needsCut = value.length > MAX_STRING_DISPLAY;
  const shown = needsCut ? value.slice(0, MAX_STRING_DISPLAY) : value;
  if (raw) {
    return `<span class="str-raw">${escapeHtml(shown)}</span> <span class="str-raw-tag">(raw .rodata)</span>`;
  }
  const suffix = needsCut || truncated ? ' <span class="muted tiny">(terpotong)</span>' : '';
  return `${escapeHtml(shown)}${suffix}`;
}

export const DEPS_PAGE = 60;

export function renderDepRows(
  deps: Array<{ path: string; version?: string }>,
  from: number,
  to: number,
): string {
  return deps
    .slice(from, to)
    .map(
      (m) => `<div class="mod-row">
        <div class="mod-path mono">${escapeHtml(m.path)}</div>
        <div class="mod-ver mono">${escapeHtml(m.version || '-')}</div>
      </div>`,
    )
    .join('');
}

export function renderDepsFooter(shown: number, total: number): string {
  const rest = total - shown;
  return `<div class="deps-footer" id="deps-footer">
    <p class="muted tiny deps-count">Menampilkan ${shown} dari ${total} modul</p>
    ${
      rest > 0
        ? `<div class="deps-actions">
            <button type="button" class="btn btn-secondary" data-action="more-deps">Selanjutnya (+${Math.min(DEPS_PAGE, rest)})</button>
            ${rest > DEPS_PAGE ? `<button type="button" class="btn btn-ghost" data-action="all-deps">Tampilkan semua</button>` : ''}
          </div>`
        : ''
    }
  </div>`;
}

const DYN_ROWS = 300;

function renderImportExportPanel(summary: ActiveFileState['summary']): string {
  const d = summary.dynamic;
  if (!d || (!d.found && d.imports.length === 0 && d.exports.length === 0)) return '';
  const imps = d.imports.slice(0, DYN_ROWS);
  const exps = d.exports.slice(0, DYN_ROWS);
  const note = (total: number): string =>
    total > DYN_ROWS
      ? `<p class="muted tiny">Menampilkan ${DYN_ROWS} dari ${formatNumber(total)}; daftar lengkap ada di ZIP ekspor.</p>`
      : '';
  const impRows = imps
    .map(
      (i) => `<tr>
        <td class="mono">${escapeHtml(i.name)}</td>
        <td class="mono">${escapeHtml(i.library || '-')}${i.libSource === 'heuristic' ? ' ~' : ''}</td>
        <td class="mono">${escapeHtml(i.version || '-')}</td>
        <td class="mono">${i.gotAddr ? formatHex(i.gotAddr) : '-'}</td>
        <td class="mono">${i.pltAddr ? formatHex(i.pltAddr) : '-'}</td>
        <td class="mono">${formatNumber(i.callSites)}</td>
      </tr>`,
    )
    .join('');
  const expRows = exps
    .map(
      (e) => `<tr>
        <td class="mono">${escapeHtml(e.name)}</td>
        <td class="mono">${formatHex(e.address)}</td>
        <td class="mono">${formatNumber(e.size)}</td>
        <td>${escapeHtml(e.binding)}</td>
        <td>${escapeHtml(e.visibility)}</td>
        <td>${escapeHtml(e.type)}</td>
      </tr>`,
    )
    .join('');
  return `
      <section class="section">
        <details class="card card-pad-sm dyn-panel">
          <summary>Impor/Ekspor (${formatNumber(d.imports.length)} / ${formatNumber(d.exports.length)})</summary>
          <div class="dyn-block">
            <div class="section-heading">Impor (${formatNumber(d.imports.length)})</div>
            ${note(d.imports.length)}
            <div class="dyn-scroll"><table class="dyn-table">
              <thead><tr><th>Nama</th><th>Library</th><th>Versi</th><th>GOT</th><th>PLT</th><th>Call site</th></tr></thead>
              <tbody>${impRows || '<tr><td colspan="6" class="muted">Tidak ada impor.</td></tr>'}</tbody>
            </table></div>
            <p class="muted tiny">Tanda ~ = library diperkirakan dari DT_NEEDED (tanpa versi simbol).</p>
          </div>
          <div class="dyn-block">
            <div class="section-heading">Ekspor (${formatNumber(d.exports.length)})</div>
            ${note(d.exports.length)}
            <div class="dyn-scroll"><table class="dyn-table">
              <thead><tr><th>Nama</th><th>Alamat</th><th>Ukuran</th><th>Binding</th><th>Visibility</th><th>Type</th></tr></thead>
              <tbody>${expRows || '<tr><td colspan="6" class="muted">Tidak ada ekspor.</td></tr>'}</tbody>
            </table></div>
          </div>
        </details>
      </section>`;
}

export function renderOverview(file: ActiveFileState): string {
  const { summary } = file;
  const { header, buildInfo, gopclntab, sourceCounts, callGraph } = summary;
  const deps = buildInfo.modules.filter((m) => m.kind === 'dep');

  const warningsHtml =
    summary.warnings.length > 0
      ? `<div class="alert alert-warn">
          <div class="alert-title">Catatan (${summary.warnings.length})</div>
          <ul class="alert-list">${summary.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul>
        </div>`
      : '';

  const neededHtml =
    header.dtNeeded.length > 0
      ? `<div class="chip-wrap">${header.dtNeeded
          .map((lib) => `<span class="meta-pill mono">${escapeHtml(lib)}</span>`)
          .join('')}</div>`
      : '<span class="muted">Statis (tanpa DT_NEEDED)</span>';

  const sourceItems = [
    { key: 'gopclntab', label: 'gopclntab', count: sourceCounts.gopclntab, cls: 'badge-go' },
    { key: 'dynsym', label: 'dynsym', count: sourceCounts.dynsym, cls: 'badge-dyn' },
    { key: 'plt', label: 'plt', count: sourceCounts.plt, cls: 'badge-plt' },
    { key: 'unwind', label: 'unwind', count: sourceCounts.unwind, cls: 'badge-unwind' },
    { key: 'bl-target', label: 'bl-target', count: sourceCounts['bl-target'], cls: 'badge-bl' },
  ];

  const depsShown = Math.min(deps.length, Math.max(DEPS_PAGE, file.depsShown ?? DEPS_PAGE));
  const depsHtml =
    deps.length > 0
      ? `<div class="mod-list" id="deps-list">${renderDepRows(deps, 0, depsShown)}</div>
        ${renderDepsFooter(depsShown, deps.length)}`
      : '<p class="muted tiny">Tidak ada daftar modul dependensi.</p>';

  return `
    <div class="view-enter stack-12">
      ${warningsHtml}

      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">Simbol</div>
          <div class="stat-value">${formatNumber(summary.symbols.length)}</div>
          <div class="stat-sub">terindeks</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Paket Go</div>
          <div class="stat-value">${formatNumber(summary.packages.length)}</div>
          <div class="stat-sub">${gopclntab.found ? escapeHtml(gopclntab.goFormat) : 'non-pclntab'}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Ukuran File</div>
          <div class="stat-value">${formatBytes(header.fileSize)}</div>
          <div class="stat-sub">${summary.elapsedMs} ms parse</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Call Graph</div>
          <div class="stat-value">${formatNumber(callGraph.edgeCount)}</div>
          <div class="stat-sub">${formatNumber(callGraph.nodeCount)} node edge</div>
        </div>
      </div>

      <section class="section">
        <div class="section-heading">Sumber Simbol</div>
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

      ${renderImportExportPanel(summary)}

      <div class="two-col">
        <section class="section">
          <div class="section-heading">Header ELF64</div>
          <div class="card kv-card">
            <div class="kv-row">
              <span class="kv-k">Target</span>
              <span class="kv-v mono">${escapeHtml(header.eMachineName)} (${escapeHtml(header.eiClass)} · ${escapeHtml(header.eTypeName)})</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">Entry Point</span>
              <span class="kv-v mono">${formatHex(header.eEntry)}</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">Endianness</span>
              <span class="kv-v">${header.littleEndian ? 'Little-Endian' : 'Big-Endian'}</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">Program / Section</span>
              <span class="kv-v mono">${header.ePhnum} / ${header.eShnum}</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">SONAME</span>
              <span class="kv-v mono truncate">${escapeHtml(header.soname || '-')}</span>
            </div>
            <div class="kv-row kv-row-col">
              <span class="kv-k">Build-ID</span>
              <span class="kv-v mono break-word tiny">${escapeHtml(summary.dynamic?.buildId || '-')}</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">NDK / ABI</span>
              <span class="kv-v mono truncate">${escapeHtml(
                summary.dynamic?.android
                  ? `${summary.dynamic.android.ndkVersion || 'NDK ?'} · API ${summary.dynamic.android.apiLevel} · ${summary.dynamic.abi}`
                  : `- · ${summary.dynamic?.abi ?? '-'}`,
              )}</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">Relokasi / Impor / Ekspor</span>
              <span class="kv-v mono">${formatNumber(summary.dynamic?.relocCount ?? 0)} / ${formatNumber(summary.dynamic?.imports.length ?? 0)} / ${formatNumber(summary.dynamic?.exports.length ?? 0)}</span>
            </div>
            <div class="kv-row kv-row-col">
              <span class="kv-k">SHA-256</span>
              <span class="kv-v mono break-word tiny">${escapeHtml(header.sha256)}</span>
            </div>
            <div class="kv-row kv-row-col">
              <span class="kv-k">DT_NEEDED</span>
              <div class="kv-v">${neededHtml}</div>
            </div>
          </div>
        </section>

        <section class="section">
          <div class="section-heading">Build Info Go</div>
          <div class="card kv-card">
            ${
              buildInfo.found
                ? `<div class="kv-row">
                    <span class="kv-k">Versi Go</span>
                    <span class="kv-v mono accent-text">${escapeHtml(buildInfo.goVersion || '-')}</span>
                  </div>
                  <div class="kv-row">
                    <span class="kv-k">GOOS / GOARCH</span>
                    <span class="kv-v mono">${escapeHtml(buildInfo.goos || '-')} / ${escapeHtml(buildInfo.goarch || '-')}</span>
                  </div>
                  <div class="kv-row">
                    <span class="kv-k">GOARM64</span>
                    <span class="kv-v mono">${escapeHtml(buildInfo.goarm64 || '-')}</span>
                  </div>
                  <div class="kv-row">
                    <span class="kv-k">Build Mode / CGO</span>
                    <span class="kv-v mono">${escapeHtml(buildInfo.buildMode || '-')} · ${escapeHtml(buildInfo.cgoEnabled || '-')}</span>
                  </div>
                  <div class="kv-row">
                    <span class="kv-k">Tags</span>
                    <span class="kv-v mono truncate">${escapeHtml(buildInfo.tags || '-')}</span>
                  </div>
                  <div class="kv-row kv-row-col">
                    <span class="kv-k">Main Path</span>
                    <span class="kv-v mono break-word tiny">${escapeHtml(buildInfo.mainPath || '-')}${buildInfo.mainVersion ? ` (${escapeHtml(buildInfo.mainVersion)})` : ''}</span>
                  </div>`
                : '<div class="kv-empty muted tiny">Section <code>.go.buildinfo</code> tidak ditemukan.</div>'
            }
          </div>
        </section>
      </div>

      ${
        gopclntab.found
          ? `<section class="section">
              <div class="section-heading">Header .gopclntab</div>
              <div class="card kv-card">
                <div class="kv-row"><span class="kv-k">Magic / Format</span><span class="kv-v mono">${escapeHtml(gopclntab.magic)} (${escapeHtml(gopclntab.goFormat)})</span></div>
                <div class="kv-row"><span class="kv-k">Lokasi</span><span class="kv-v mono">${escapeHtml(gopclntab.source)} @ ${formatHex(gopclntab.offset)}</span></div>
                <div class="kv-row"><span class="kv-k">Fungsi / File</span><span class="kv-v mono">${formatNumber(gopclntab.nfunc)} / ${formatNumber(gopclntab.nfiles)}</span></div>
                <div class="kv-row"><span class="kv-k">Info file:line</span><span class="kv-v mono">${formatNumber(gopclntab.functionsWithSourceInfo)} fungsi</span></div>
                <div class="kv-row"><span class="kv-k">String XREF</span><span class="kv-v mono">${formatNumber(summary.stringXrefGroups.length)} string</span></div>
                <div class="kv-row"><span class="kv-k">textStart</span><span class="kv-v mono">${formatHex(gopclntab.textStart)}</span></div>
              </div>
            </section>`
          : ''
      }

      <section class="section">
        <div class="section-heading">Modul Dependensi (${deps.length})</div>
        <div class="card card-pad-sm">${depsHtml}</div>
      </section>
    </div>
  `;
}

export function createSymbolRowElement(
  sym: UnifiedSymbol,
  isSelected: boolean,
  fileId?: string,
  fileName?: string,
): HTMLButtonElement {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `sym-row${isSelected ? ' is-selected' : ''}`;
  if (fileId) {
    btn.dataset.action = 'jump-file';
    btn.dataset.fileId = fileId;
    btn.dataset.addr = String(sym.address);
  } else {
    btn.dataset.action = 'open-disasm';
    btn.dataset.addr = String(sym.address);
  }

  const realPkg =
    sym.pkgName && sym.pkgName.toLowerCase() !== String(sym.source).toLowerCase()
      ? sym.pkgName
      : 'tanpa paket';
  const pkgText = fileName ? `${fileName} · ${realPkg}` : realPkg;
  const fileLabel = sym.sourceFile
    ? ` · ${shortFileName(sym.sourceFile)}${sym.lineStart > 0 ? `:${sym.lineStart}` : ''}`
    : '';
  btn.innerHTML = `
    <div class="sym-line1">
      <span class="sym-addr mono">${formatHex(sym.address)}</span>
      <span class="${sourceBadgeClass(sym.source)}">${escapeHtml(sym.source)}</span>
    </div>
    <div class="sym-line2">${escapeHtml(sym.funcName)}</div>
    <div class="sym-line3">
      <span class="sym-pkg mono">${escapeHtml(pkgText)}${escapeHtml(fileLabel)}</span>
      <span class="sym-meta mono">${sym.size}B · ${sym.insnCount}i</span>
    </div>
  `;
  return btn;
}

export function renderSymbolsShell(
  file: ActiveFileState,
  totalCount: number,
  shownCount: number,
  multiFileCount: number,
): string {
  const { summary, filter } = file;
  const sourceChips = [
    { id: '', label: 'Semua' },
    { id: 'gopclntab', label: 'gopclntab' },
    { id: 'dynsym', label: 'dynsym' },
    { id: 'plt', label: 'plt' },
    { id: 'unwind', label: 'unwind' },
    { id: 'bl-target', label: 'bl-target' },
  ];

  const topPkgs = summary.packages.slice(0, 24);
  const pkgChips = [
    `<button type="button" class="filter-chip${!filter.pkg ? ' active' : ''}" data-action="chip-pkg" data-pkg="">Semua Paket</button>`,
    ...topPkgs.map(
      (p) =>
        `<button type="button" class="filter-chip${filter.pkg === p.name ? ' active' : ''}" data-action="chip-pkg" data-pkg="${escapeHtml(p.name)}" title="${escapeHtml(p.name)}">${escapeHtml(shortPkgName(p.name))}<span class="chip-count">${p.funcCount}</span></button>`,
    ),
  ].join('');

  const selectedPkgObj = filter.pkg
    ? summary.packages.find((p) => p.name === filter.pkg)
    : null;
  const pkgFilesPanel =
    selectedPkgObj && selectedPkgObj.files.length > 0
      ? `<details class="card pkg-files-panel" open>
          <summary class="pkg-files-summary">
            <span class="mono truncate">${escapeHtml(selectedPkgObj.name)}</span>
            <span class="meta-pill">${selectedPkgObj.files.length} file .go</span>
          </summary>
          <div class="pkg-files-body">
            ${selectedPkgObj.files
              .map(
                (f) => `<div class="mod-row">
                  <span class="mod-path mono" title="${escapeHtml(f.path)}">${escapeHtml(f.path)}</span>
                  <span class="mod-ver mono">${f.functions} fn</span>
                </div>`,
              )
              .join('')}
          </div>
        </details>`
      : '';

  const showCross = filter.crossFile && filter.query.trim().length > 0;
  const hasMore = shownCount < totalCount;

  return `
    <div class="view-enter">
      <div class="sticky-controls">
        <div class="search-wrap">
          <svg class="search-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.5-3.5" />
          </svg>
          <input
            id="search-input"
            type="search"
            class="search-input"
            placeholder="Cari fungsi, paket, 0x…, file.go…"
            value="${escapeHtml(filter.query)}"
            autocomplete="off"
            autocapitalize="none"
          />
          ${
            filter.query
              ? `<button type="button" class="search-clear" data-action="clear-search" aria-label="Hapus">×</button>`
              : ''
          }
        </div>

        <div class="chip-row" aria-label="Filter sumber">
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
        <div class="chip-row" aria-label="Filter paket">${pkgChips}</div>

        <div class="list-status">
          <span><strong>${formatNumber(totalCount)}</strong> ${showCross ? 'hasil lintas file' : 'simbol cocok'}</span>
          ${
            filter.pkg || filter.source || filter.query
              ? `<button type="button" class="btn-link" data-action="reset-filters">Reset</button>`
              : `<span>Tap untuk detail</span>`
          }
        </div>
      </div>

      ${pkgFilesPanel}

      <div id="symbols-list" class="sym-list"></div>

      <div id="symbols-footer" class="list-footer">
        <div id="symbols-footer-text" class="list-footer-text">Menampilkan ${formatNumber(shownCount)} dari ${formatNumber(totalCount)} simbol</div>
        ${
          hasMore
            ? `<button type="button" id="load-more-btn" class="btn btn-secondary btn-block" data-action="load-more">Muat lebih banyak (+60)</button>`
            : ''
        }
      </div>
    </div>
  `;
}

export function renderStringsView(
  hits: IndexedStringHit[],
  query: string,
  loading: boolean,
): string {
  const grouped = new Map<string, IndexedStringHit[]>();
  for (const h of hits) {
    const grp = h.pkgGroup || 'data/raw';
    let list = grouped.get(grp);
    if (!list) {
      list = [];
      grouped.set(grp, list);
    }
    list.push(h);
  }

  const groupsHtml = Array.from(grouped.entries())
    .map(
      ([grp, items]) => `
      <div class="xref-group-head mono">${escapeHtml(grp)} <span class="muted">(${items.length})</span></div>
      ${items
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
        .join('')}`,
    )
    .join('');

  return `
    <div class="view-enter">
      <div class="sticky-controls">
        <div class="search-row">
          <div class="search-wrap flex-1">
            <svg class="search-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="11" cy="11" r="7" />
              <path d="M20 20l-3.5-3.5" />
            </svg>
            <input
              id="strings-search-input"
              type="search"
              class="search-input"
              placeholder="Cari teks atau prefix paket…"
              value="${escapeHtml(query)}"
              autocomplete="off"
            />
          </div>
          <button type="button" class="btn btn-primary btn-h40" data-action="search-strings" ${loading ? 'disabled' : ''}>
            ${loading ? '…' : 'Cari'}
          </button>
        </div>
        <div class="list-status">
          <span><strong>${hits.length}</strong> string</span>
          <span>Tap string untuk lihat fungsi perujuk</span>
        </div>
      </div>

      <div class="str-list">
        ${
          loading
            ? `<div class="center-state"><div class="spinner"></div><p>Memindai section data…</p></div>`
            : hits.length > 0
              ? groupsHtml
              : `<div class="center-state">Tekan <strong>Cari</strong> untuk memuat string &amp; XREF (dikelompokkan per module path).</div>`
        }
      </div>
    </div>
  `;
}

export function renderLogView(
  rawInput: string,
  hits: SymbolizeHit[],
  hasSearched: boolean,
): string {
  const resultsHtml = !hasSearched
    ? ''
    : hits.length === 0
      ? `<div class="center-state">Tidak ditemukan alamat hex (<code>0x…</code>) pada input.</div>`
      : `
        <div class="section-heading">Hasil (${hits.length})</div>
        <div class="stack-8">
          ${hits
            .map((hit) => {
              if (!hit.symbol) {
                return `<div class="card log-card">
                  <div class="sym-line1">
                    <span class="sym-addr mono">${formatHex(hit.address)}</span>
                    <span class="badge badge-bl">tidak cocok</span>
                  </div>
                  <div class="muted tiny">Alamat berada di luar rentang fungsi terindeks.</div>
                </div>`;
              }
              return `<div class="card log-card">
                <div class="sym-line1">
                  <span class="sym-addr mono">${formatHex(hit.address)}</span>
                  <span class="${sourceBadgeClass(hit.symbol.source)}">${escapeHtml(hit.symbol.source)}</span>
                </div>
                <div class="sym-line2">${escapeHtml(hit.symbol.funcName)} <span class="offset-tag mono">+0x${hit.offset.toString(16)}</span></div>
                <div class="sym-line3">
                  <span class="sym-pkg mono">${escapeHtml(hit.symbol.pkgName)}</span>
                  <button type="button" class="btn-inline" data-action="open-disasm" data-addr="${hit.symbol.address}">Buka detail</button>
                </div>
              </div>`;
            })
            .join('')}
        </div>
      `;

  return `
    <div class="view-enter stack-12">
      <section class="section">
        <div class="section-heading">Simbolisasi Log / Stack Trace</div>
        <div class="card card-pad-sm stack-8">
          <textarea
            id="symbolize-input"
            class="textarea mono"
            rows="5"
            placeholder="pc=0x00401a2c&#10;main.handleRequest+0x44 (0x00402104)&#10;0x00450f10"
          >${escapeHtml(rawInput)}</textarea>
          <div class="btn-row">
            <button type="button" class="btn btn-primary flex-1" data-action="run-symbolize">Simbolisasi</button>
            <button type="button" class="btn btn-secondary" data-action="clear-symbolize">Bersihkan</button>
          </div>
        </div>
      </section>
      ${resultsHtml}
    </div>
  `;
}

export function renderExportView(
  file: ActiveFileState,
  isBusy: boolean,
  progressText: string,
  progressPct: number,
): string {
  const { summary } = file;
  const cachedCount = file.disasmCache.size;

  return `
    <div class="view-enter stack-12">
      <section class="section">
        <div class="section-heading">Paket Ekspor ZIP</div>
        <div class="card card-pad-sm stack-12">
          <div class="export-head">
            <div class="export-file mono truncate">${escapeHtml(file.fileName)}</div>
            <div class="muted tiny">${formatBytes(summary.fileSize)} · ${cachedCount} fungsi ter-cache · ${formatNumber(summary.callGraph.edgeCount)} edge call graph</div>
          </div>

          <div class="check-list">
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">report.json</div>
                <div class="muted tiny">Header ELF64, SHA-256, buildinfo, statistik &amp; call graph</div>
              </div>
            </div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">symbols.csv</div>
                <div class="muted tiny">${formatNumber(summary.symbols.length)} simbol + kolom file, line_start, line_end</div>
              </div>
            </div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">strings_xref.json</div>
                <div class="muted tiny">Skema lengkap: string, addr, functions, instructions</div>
              </div>
            </div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">callgraph.json</div>
                <div class="muted tiny">Adjacency list nodes &amp; edges caller → callee</div>
              </div>
            </div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">packages.json</div>
                <div class="muted tiny">Daftar paket Go, file sumber .go &amp; jumlah fungsi</div>
              </div>
            </div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">disasm_resolved.md / .txt &amp; skeleton/</div>
                <div class="muted tiny">Disassembly ARM64 teranotasi, <code>go.mod</code>, <code>.go</code>, <code>_arm64.s</code></div>
              </div>
            </div>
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

export function renderDetailView(
  disasm: DisasmFunctionResult | null,
  loading: boolean,
  symbolHint: UnifiedSymbol | null,
): string {
  const titleText = symbolHint?.funcName || disasm?.symbolName || 'Detail Fungsi';
  const badgeSource = symbolHint?.source || 'gopclntab';

  const bodyHtml = loading
    ? `<div class="center-state"><div class="spinner"></div><p>Disassembly ARM64 di Web Worker…</p></div>`
    : !disasm
      ? `<div class="center-state">Tidak ada data disassembly.</div>`
      : `
        ${
          disasm.warnings.length > 0
            ? `<div class="alert alert-info tiny">${disasm.warnings.map((w) => escapeHtml(w)).join('<br/>')}</div>`
            : ''
        }
        <div class="card card-pad-sm detail-meta">
          <div class="detail-pkg mono truncate">${escapeHtml(disasm.pkgName)}</div>
          <div class="chip-wrap detail-pills">
            ${
              (() => {
                const sf = typeof disasm.sourceFile === 'string' ? disasm.sourceFile.trim() : '';
                if (!sf) return '';
                const label = formatSourceFileLine(
                  shortFileName(sf) || sf,
                  Number(disasm.lineStart) || 0,
                  Number(disasm.lineEnd) || 0,
                );
                return `<span class="meta-pill mono accent-text" title="${escapeHtml(sf)}">${escapeHtml(label)}</span>`;
              })()
            }
            ${disasm.symbolAddress > 0 ? `<span class="meta-pill mono">${formatHex(disasm.symbolAddress)}</span>` : ''}
            ${disasm.endAddress > disasm.symbolAddress ? `<span class="meta-pill mono">${formatHex(disasm.endAddress)}</span>` : ''}
            ${disasm.size > 0 ? `<span class="meta-pill">${disasm.size} B</span>` : ''}
            ${disasm.insnCount > 0 ? `<span class="meta-pill">${disasm.insnCount} insn</span>` : ''}
            <span class="badge ${disasm.engine === 'capstone' ? 'badge-go' : 'badge-unwind'}">${escapeHtml(disasm.engine)}</span>
          </div>
        </div>

        <div class="call-blocks">
          <details class="card call-block">
            <summary class="call-block-summary">
              <span>Caller (${disasm.callers.length})</span>
            </summary>
            <div class="call-block-body">
              ${
                disasm.callers.length > 0
                  ? disasm.callers
                      .map(
                        (c) => `<button type="button" class="xref-fn-btn" data-action="open-disasm" data-addr="${c.addr}">
                          <span class="xref-fn-name mono">${escapeHtml(c.name)}</span>
                          <span class="mono muted tiny">${formatHex(c.addr)}</span>
                        </button>`,
                      )
                      .join('')
                  : '<div class="muted tiny call-empty">Tidak ada caller terindeks.</div>'
              }
            </div>
          </details>

          <details class="card call-block">
            <summary class="call-block-summary">
              <span>Callee (${disasm.callees.length})</span>
            </summary>
            <div class="call-block-body">
              ${
                disasm.callees.length > 0
                  ? disasm.callees
                      .map(
                        (c) => `<button type="button" class="xref-fn-btn" data-action="open-disasm" data-addr="${c.addr}">
                          <span class="xref-fn-name mono">${escapeHtml(c.name)}</span>
                          <span class="mono muted tiny">${formatHex(c.addr)}</span>
                        </button>`,
                      )
                      .join('')
                  : '<div class="muted tiny call-empty">Tidak ada callee ter-resolve.</div>'
              }
            </div>
          </details>
        </div>

        <div class="code-viewer" role="region" aria-label="Disassembly ARM64">
          <div class="code-scroll">
            ${disasm.instructions
              .map((insn) => {
                const isResolved = Boolean(insn.refString);
                const isBranch = Boolean(
                  insn.targetAddr && insn.targetSymbol && !/^0x[0-9a-f]+$/i.test(insn.targetSymbol.trim()),
                );
                let pill = '';
                if (isBranch && insn.targetAddr && insn.targetSymbol) {
                  pill = `<button type="button" class="ann-pill ann-branch mono" data-action="open-disasm" data-addr="${insn.targetAddr}">→ ${escapeHtml(insn.targetSymbol)}</button>`;
                } else if (insn.refString) {
                  pill = `<span class="ann-pill ann-str mono">"${escapeHtml(insn.refString)}"</span>`;
                } else if (insn.annotation) {
                  pill = `<span class="ann-pill ann-data mono">${escapeHtml(insn.annotation)}</span>`;
                }
                return `<div class="code-line${isResolved ? ' is-resolved' : ''}">
                  <span class="code-addr mono">${formatHex(insn.address)}</span>
                  <span class="code-mnem mono">${escapeHtml(insn.mnemonic)}</span>
                  <span class="code-rest">
                    ${insn.opStr ? `<span class="code-ops mono">${escapeHtml(insn.opStr)}</span>` : ''}
                    ${pill}
                  </span>
                </div>`;
              })
              .join('')}
          </div>
        </div>

        ${
          disasm.stringsXref.length > 0
            ? `<section class="section">
                <div class="section-heading">Referensi String (${disasm.stringsXref.length})</div>
                <div class="str-list str-list-card">
                  ${disasm.stringsXref
                    .map(
                      (sx) => `<div class="str-row">
                        <div class="str-row-top">
                          <span class="sym-addr mono">${formatHex(sx.address)}</span>
                          <span class="meta-pill mono">${escapeHtml(sx.section)}</span>
                        </div>
                        <div class="str-val mono break-word${sx.encoding === 'hex' ? ' is-hex' : ''}">${formatStringDisplay(sx.value, sx.truncated, sx.raw)}</div>
                      </div>`,
                    )
                    .join('')}
                </div>
              </section>`
            : ''
        }
      `;

  return `
    <div class="detail-view" role="dialog" aria-modal="true" aria-label="Detail Fungsi">
      <header class="detail-topbar">
        <button type="button" class="back-btn" data-action="close-detail" aria-label="Kembali">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M15 18l-6-6 6-6" />
          </svg>
        </button>
        <div class="detail-title mono truncate">${escapeHtml(titleText)}</div>
        <span class="${sourceBadgeClass(badgeSource)}">${escapeHtml(badgeSource)}</span>
      </header>
      <div class="detail-scroll">${bodyHtml}</div>
    </div>
  `;
}

export function getSymbolDisplayData(
  item: UnifiedSymbol | CrossFileSearchResult,
): { sym: UnifiedSymbol; fileId?: string; fileName?: string } {
  if ('symbol' in item) {
    return { sym: item.symbol, fileId: item.fileId, fileName: item.fileName };
  }
  return { sym: item };
}
