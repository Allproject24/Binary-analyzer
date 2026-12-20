import type { IndexedStringHit } from '../../core/types/elf';
import {
  escapeHtml,
  formatBytes,
  formatHex,
  formatNumber,
  shortPkgName,
} from '../../core/ui/format';
import {
  formatStringDisplay,
  renderSearchInput,
  renderSymbolsFooter,
} from '../../core/ui/components';
import type { GoActiveFileState } from '../types';

export const DEPS_PAGE = 60;

export function renderGoDepRows(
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

export function renderGoDepsFooter(shown: number, total: number): string {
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

export function buildGoModeBadge(file: GoActiveFileState): string {
  const bi = file.summary.buildInfo;
  const ver = bi.goVersion ? bi.goVersion.replace(/^go/, 'Go ') : 'Go';
  const osArch =
    bi.goos || bi.goarch ? `${bi.goos || '?'}/${bi.goarch || 'arm64'}` : 'arm64';
  const arm = bi.goarm64 ? ` · GOARM64 ${bi.goarm64}` : '';
  return `GO · ${ver} · ${osArch}${arm}`;
}

export function renderGoOverview(file: GoActiveFileState): string {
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

  const sourceItems = [
    { key: 'gopclntab', label: 'gopclntab', count: sourceCounts.gopclntab, cls: 'badge-go' },
    ...(summary.isHybrid
      ? [{ key: 'dynsym', label: 'dynsym', count: sourceCounts.dynsym, cls: 'badge-dyn' }]
      : []),
    { key: 'unwind', label: 'unwind', count: sourceCounts.unwind, cls: 'badge-unwind' },
    { key: 'bl-target', label: 'bl-target', count: sourceCounts['bl-target'], cls: 'badge-bl' },
  ];

  const depsShown = Math.min(deps.length, Math.max(DEPS_PAGE, file.depsShown ?? DEPS_PAGE));
  const depsHtml =
    deps.length > 0
      ? `<div class="mod-list" id="deps-list">${renderGoDepRows(deps, 0, depsShown)}</div>
        ${renderGoDepsFooter(depsShown, deps.length)}`
      : '<p class="muted tiny">Tidak ada daftar modul dependensi Go.</p>';

  return `
    <div class="view-enter stack-12">
      ${warningsHtml}

      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">Paket Go</div>
          <div class="stat-value">${formatNumber(summary.packages.length)}</div>
          <div class="stat-sub">${escapeHtml(gopclntab.goFormat)}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Fungsi</div>
          <div class="stat-value">${formatNumber(gopclntab.nfunc || summary.symbols.length)}</div>
          <div class="stat-sub">${formatNumber(gopclntab.functionsWithSourceInfo)} dengan file:line</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Call Graph</div>
          <div class="stat-value">${formatNumber(callGraph.edgeCount)}</div>
          <div class="stat-sub">${formatNumber(callGraph.nodeCount)} node edge</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Ukuran File</div>
          <div class="stat-value">${formatBytes(header.fileSize)}</div>
          <div class="stat-sub">${summary.elapsedMs} ms parse</div>
        </div>
      </div>

      <section class="section">
        <div class="section-heading">Build Info Go</div>
        <div class="card kv-card">
          ${
            buildInfo.found
              ? `<div class="kv-row kv-row-col">
                  <span class="kv-k">Main Path</span>
                  <span class="kv-v mono break-word tiny">${escapeHtml(buildInfo.mainPath || '-')}${buildInfo.mainVersion ? ` (${escapeHtml(buildInfo.mainVersion)})` : ''}</span>
                </div>
                ${
                  summary.packages.length > 0
                    ? `<div class="kv-row kv-row-col">
                        <span class="kv-k">Paket teratas</span>
                        <span class="kv-v mono break-word tiny">${escapeHtml(
                          summary.packages
                            .slice(0, 3)
                            .map((pkg) => pkg.name)
                            .join(', '),
                        )}</span>
                      </div>`
                    : ''
                }
                <div class="kv-row">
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
                ${
                  buildInfo.vcsRevision
                    ? `<div class="kv-row kv-row-col">
                        <span class="kv-k">VCS Revision</span>
                        <span class="kv-v mono break-word tiny">${escapeHtml(buildInfo.vcs || 'vcs')} @ ${escapeHtml(buildInfo.vcsRevision)}</span>
                      </div>`
                    : ''
                }
                <div class="kv-row kv-row-col">
                  <span class="kv-k">SHA-256</span>
                  <span class="kv-v mono break-word tiny">${escapeHtml(header.sha256)}</span>
                </div>`
              : '<div class="kv-empty muted tiny">Section <code>.go.buildinfo</code> tidak ditemukan.</div>'
          }
        </div>
      </section>

      <section class="section">
        <div class="section-heading">Sumber Simbol Go</div>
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

      ${
        gopclntab.found
          ? `<section class="section">
              <div class="section-heading">Header .gopclntab</div>
              <div class="card kv-card">
                <div class="kv-row"><span class="kv-k">Magic / Format</span><span class="kv-v mono">${escapeHtml(gopclntab.magic)} (${escapeHtml(gopclntab.goFormat)})</span></div>
                <div class="kv-row"><span class="kv-k">Lokasi</span><span class="kv-v mono">${escapeHtml(gopclntab.source)} @ ${formatHex(gopclntab.offset)}</span></div>
                <div class="kv-row"><span class="kv-k">Fungsi / File</span><span class="kv-v mono">${formatNumber(gopclntab.nfunc)} / ${formatNumber(gopclntab.nfiles)}</span></div>
                <div class="kv-row"><span class="kv-k">Info file:line</span><span class="kv-v mono">${formatNumber(gopclntab.functionsWithSourceInfo)} fungsi</span></div>
                <div class="kv-row"><span class="kv-k">String XREF Go</span><span class="kv-v mono">${formatNumber(summary.stringXrefGroups.length)} string</span></div>
                <div class="kv-row"><span class="kv-k">textStart</span><span class="kv-v mono">${formatHex(gopclntab.textStart)}</span></div>
              </div>
            </section>`
          : ''
      }

      <section class="section">
        <div class="section-heading">Modul Dependensi Go (${deps.length})</div>
        <div class="card card-pad-sm">${depsHtml}</div>
      </section>
    </div>
  `;
}

export function renderGoPackagesView(file: GoActiveFileState, pkgFilter = ''): string {
  const q = pkgFilter.trim().toLowerCase();
  const list = file.summary.packages.filter(
    (p) => !q || p.name.toLowerCase().includes(q) || p.files.some((f) => f.path.toLowerCase().includes(q)),
  );

  const cardsHtml = list.slice(0, 120).map((pkg) => {
    const filesHtml =
      pkg.files.length > 0
        ? `<div class="pkg-files-body">
            ${pkg.files
              .map(
                (f) => `<div class="mod-row">
                  <span class="mod-path mono" title="${escapeHtml(f.path)}">${escapeHtml(f.path)}</span>
                  <span class="mod-ver mono">${f.functions} fn</span>
                </div>`,
              )
              .join('')}
          </div>`
        : '';

    const funcsPreview = pkg.symbols.slice(0, 40).map(
      (s) => `<button type="button" class="xref-fn-btn" data-action="open-disasm" data-addr="${s.address}">
        <span class="mono truncate">${escapeHtml(s.funcName)}</span>
        <span class="mono muted tiny">${formatHex(s.address)} · ${s.size}B</span>
      </button>`,
    ).join('');

    const moreNote =
      pkg.symbols.length > 40
        ? `<button type="button" class="btn-link tiny" data-action="jump-pkg-symbols" data-pkg="${escapeHtml(pkg.name)}">Lihat semua ${pkg.funcCount} fungsi di tab Simbol →</button>`
        : '';

    return `<details class="card pkg-files-panel">
      <summary class="pkg-files-summary">
        <span class="mono truncate" title="${escapeHtml(pkg.name)}">${escapeHtml(pkg.name)}</span>
        <span class="meta-pill">${pkg.funcCount} fn · ${pkg.files.length} .go</span>
      </summary>
      ${filesHtml}
      <div class="xref-refs">${funcsPreview}${moreNote}</div>
    </details>`;
  }).join('');

  return `
    <div class="view-enter stack-12">
      <div class="sticky-controls">
        ${renderSearchInput({
          id: 'pkg-search-input',
          value: pkgFilter,
          placeholder: 'Filter paket Go atau file .go…',
          clearAction: 'clear-pkg-search',
        })}
        <div class="list-status">
          <span><strong>${formatNumber(list.length)}</strong> paket Go</span>
          <span>Tap paket untuk melihat file .go &amp; fungsi</span>
        </div>
      </div>
      <div class="stack-8">
        ${cardsHtml || '<div class="center-state">Tidak ada paket Go yang cocok.</div>'}
        ${
          list.length > 120
            ? `<p class="muted tiny center-state">Menampilkan 120 dari ${formatNumber(list.length)} paket. Gunakan filter untuk mempersempit.</p>`
            : ''
        }
      </div>
    </div>
  `;
}

export function renderGoSymbolsShell(
  file: GoActiveFileState,
  totalCount: number,
  shownCount: number,
  multiFileCount: number,
): string {
  const { summary, filter } = file;
  const sourceChips = [
    { id: '', label: 'Semua' },
    { id: 'gopclntab', label: 'gopclntab' },
    ...(summary.isHybrid ? [{ id: 'dynsym', label: 'dynsym' }] : []),
    { id: 'unwind', label: 'unwind' },
    { id: 'bl-target', label: 'bl-target' },
  ];

  const topPkgs = summary.packages.slice(0, 5);
  const pkgChips =
    topPkgs.length > 0
      ? [
          `<button type="button" class="filter-chip${!filter.pkg ? ' active' : ''}" data-action="chip-pkg" data-pkg="">Semua Paket</button>`,
          ...topPkgs.map(
            (p) =>
              `<button type="button" class="filter-chip${filter.pkg === p.name ? ' active' : ''}" data-action="chip-pkg" data-pkg="${escapeHtml(p.name)}" title="${escapeHtml(p.name)}">${escapeHtml(shortPkgName(p.name))}<span class="chip-count">${p.funcCount}</span></button>`,
          ),
        ].join('')
      : '';
  const top3Placeholder = summary.packages
    .slice(0, 3)
    .map((p) => p.name)
    .filter(Boolean)
    .join(', ');
  const goSearchPlaceholder = top3Placeholder
    ? `Cari fungsi Go — ${top3Placeholder}...`
    : 'Cari simbol...';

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

  return `
    <div class="view-enter">
      <div class="sticky-controls">
        ${renderSearchInput({
          id: 'search-input',
          value: filter.query,
          placeholder: goSearchPlaceholder,
          clearAction: 'clear-search',
        })}

        <div class="chip-row" aria-label="Filter sumber Go">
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
        ${pkgChips ? `<div class="chip-row" aria-label="Filter paket Go">${pkgChips}</div>` : ''}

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

      ${renderSymbolsFooter(shownCount, totalCount)}
    </div>
  `;
}

export function renderGoTypesView(): string {
  return `
    <div class="view-enter stack-12">
      <section class="section">
        <div class="section-heading">Go Types (Stage 3A)</div>
        <div class="card card-pad-sm">
          <div class="center-state">
            <p class="mono"><strong>Belum diindeks</strong></p>
            <p class="muted small">Tab ini disiapkan untuk parser Go runtime type descriptors (<code>typelink</code>, struct, interface, method set) pada Stage 3A.</p>
          </div>
        </div>
      </section>
    </div>
  `;
}

export function renderGoStringsView(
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
          <div class="flex-1">
            ${renderSearchInput({
              id: 'strings-search-input',
              value: query,
              placeholder: 'Cari Go StringHeader atau prefix paket…',
            })}
          </div>
          <button type="button" class="btn btn-primary btn-h40" data-action="search-strings" ${loading ? 'disabled' : ''}>
            ${loading ? '…' : 'Cari'}
          </button>
        </div>
        <div class="list-status">
          <span><strong>${hits.length}</strong> string Go</span>
          <span>Tap string untuk lihat fungsi perujuk</span>
        </div>
      </div>

      <div class="str-list">
        ${
          loading
            ? `<div class="center-state"><div class="spinner"></div><p>Memindai Go StringHeader…</p></div>`
            : hits.length > 0
              ? groupsHtml
              : `<div class="center-state">Tekan <strong>Cari</strong> untuk memuat string Go &amp; XREF (StringHeader <code>{data, len}</code>).</div>`
        }
      </div>
    </div>
  `;
}

export function renderGoExportView(
  file: GoActiveFileState,
  isBusy: boolean,
  progressText: string,
  progressPct: number,
): string {
  const { summary } = file;
  const cachedCount = file.disasmCache.size;

  return `
    <div class="view-enter stack-12">
      <section class="section">
        <div class="section-heading">Ekspor Go ZIP (goZip)</div>
        <div class="card card-pad-sm stack-12">
          <div class="export-head">
            <div class="export-file mono truncate">${escapeHtml(file.fileName)}</div>
            <div class="muted tiny">${formatBytes(summary.fileSize)} · ${cachedCount} fungsi ter-cache · ${formatNumber(summary.callGraph.edgeCount)} edge call graph</div>
          </div>

          <div class="check-list">
            <div class="muted tiny"><strong>BACA DULU</strong></div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">00_START_HERE.md &amp; _meta.json</div>
                <div class="muted tiny">Entry point, TOC, counts &amp; status JNI/CGO</div>
              </div>
            </div>
            <div class="muted tiny"><strong>RINGKAS</strong></div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">report.json, packages.json, callgraph.json</div>
                <div class="muted tiny">${formatNumber(summary.packages.length)} paket, buildInfo, gopclntab &amp; call graph</div>
              </div>
            </div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">symbols.csv</div>
                <div class="muted tiny">${formatNumber(summary.symbols.length)} simbol dedupe (${summary.dedupedDuplicates} duplikat) + penanda file sumber</div>
              </div>
            </div>
            <div class="muted tiny"><strong>TYPES</strong></div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">types.json${summary.itabExtras.itabAvailable ? ', 06_itab.md/.json' : ''}${summary.itabExtras.nonStructTypes.length > 0 ? ', 06_types_*.md' : ''}</div>
                <div class="muted tiny">${formatNumber(summary.goTypes.structs.length)} struct · ${formatNumber(summary.itabExtras.nonStructTypes.length)} non-struct · ${formatNumber(summary.itabExtras.itabs.length)} itab</div>
              </div>
            </div>
            <div class="muted tiny"><strong>SIGNATURES</strong></div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">signatures.json</div>
                <div class="muted tiny">${formatNumber(summary.goSignatures.length)} signature (_func.argsSize + receiver / null+reason)</div>
              </div>
            </div>
            <div class="muted tiny"><strong>CONSTANTS</strong></div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">constants.json</div>
                <div class="muted tiny">MOVZ/MOVK, imm, CMP imm, ADRP+ADD, literal pool (fungsi prioritas)</div>
              </div>
            </div>
            <div class="muted tiny"><strong>DATA</strong></div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">09_data_sections.md/.json &amp; strings_xref.json</div>
                <div class="muted tiny">${summary.staticData.sections.length} section, ${summary.staticData.symbolWindows.length} symbolWindows (window 256B), string batas 4096B</div>
              </div>
            </div>
            <div class="muted tiny"><strong>BESAR-RAW</strong></div>
            <div class="check-item">
              <span class="check-dot">✓</span>
              <div>
                <div class="check-name mono">disasm_resolved.md / .txt &amp; skeleton/</div>
                <div class="muted tiny">Auto-disasm prioritas (hingga 2000 fn / 80.000 insn), <code>go.mod</code>, <code>.go</code>, <code>_arm64.s</code></div>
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
            ${isBusy ? 'Memproses goZip…' : 'Ekspor goZip'}
          </button>
        </div>
      </section>
    </div>
  `;
}
