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
  stringsPreview: string;
}

export function renderOverview(file: ActiveFileState): string {
  const { summary } = file;
  const { header, buildInfo, gopclntab, sourceCounts } = summary;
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
          .map((lib) => `<span class="meta-chip mono">${escapeHtml(lib)}</span>`)
          .join('')}</div>`
      : '<span class="muted">Statis (tanpa DT_NEEDED)</span>';

  const sourceItems = [
    { key: 'gopclntab', label: 'gopclntab', count: sourceCounts.gopclntab, cls: 'badge-go' },
    { key: 'dynsym', label: 'dynsym', count: sourceCounts.dynsym, cls: 'badge-dyn' },
    { key: 'plt', label: 'plt', count: sourceCounts.plt, cls: 'badge-plt' },
    { key: 'unwind', label: 'unwind', count: sourceCounts.unwind, cls: 'badge-unwind' },
    { key: 'bl-target', label: 'bl-target', count: sourceCounts['bl-target'], cls: 'badge-bl' },
  ];

  const depsHtml =
    deps.length > 0
      ? `<div class="mod-list">
          ${deps
            .slice(0, 60)
            .map(
              (m) => `<div class="mod-row">
                <div class="mod-path mono truncate">${escapeHtml(m.path)}</div>
                <div class="mod-ver mono">${escapeHtml(m.version || '-')}</div>
              </div>`,
            )
            .join('')}
        </div>
        ${deps.length > 60 ? `<p class="muted tiny pad-top">Menampilkan 60 dari ${deps.length} modul (lengkap di ekspor ZIP).</p>` : ''}`
      : '<p class="muted tiny">Tidak ada daftar modul dependensi.</p>';

  return `
    <div class="view-enter">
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
          <div class="stat-label">Ukuran</div>
          <div class="stat-value">${formatBytes(header.fileSize)}</div>
          <div class="stat-sub">${summary.elapsedMs} ms</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Target</div>
          <div class="stat-value mono stat-value-sm">${escapeHtml(header.eMachineName.replace(/^EM_/, ''))}</div>
          <div class="stat-sub">${escapeHtml(header.eiClass)} · ${escapeHtml(header.eTypeName)}</div>
        </div>
      </div>

      <section class="section-card">
        <div class="section-title">Sumber Simbol</div>
        <div class="source-pills">
          ${sourceItems
            .map(
              (item) => `<button class="source-stat" data-filter-jump="${item.key}">
                <span class="badge ${item.cls}">${item.label}</span>
                <span class="source-count">${formatNumber(item.count)}</span>
              </button>`,
            )
            .join('')}
        </div>
      </section>

      <div class="info-grid">
        <section class="section-card">
          <div class="section-title">Header ELF64</div>
          <div class="info-rows">
            <div class="info-row">
              <span class="info-k">Entry</span>
              <span class="info-v mono">${formatHex(header.eEntry)}</span>
            </div>
            <div class="info-row">
              <span class="info-k">Endian</span>
              <span class="info-v">${header.littleEndian ? 'Little-Endian' : 'Big-Endian'}</span>
            </div>
            <div class="info-row">
              <span class="info-k">PH / SH</span>
              <span class="info-v mono">${header.ePhnum} / ${header.eShnum}</span>
            </div>
            <div class="info-row">
              <span class="info-k">SONAME</span>
              <span class="info-v mono truncate">${escapeHtml(header.soname || '-')}</span>
            </div>
            <div class="info-row info-row-stack">
              <span class="info-k">SHA-256</span>
              <span class="info-v mono break-word tiny">${escapeHtml(header.sha256)}</span>
            </div>
            <div class="info-row info-row-stack">
              <span class="info-k">DT_NEEDED</span>
              <div class="info-v">${neededHtml}</div>
            </div>
          </div>
        </section>

        <section class="section-card">
          <div class="section-title">Build Info Go</div>
          ${
            buildInfo.found
              ? `<div class="info-rows">
                  <div class="info-row">
                    <span class="info-k">Go</span>
                    <span class="info-v mono accent-text">${escapeHtml(buildInfo.goVersion || '-')}</span>
                  </div>
                  <div class="info-row">
                    <span class="info-k">OS / Arch</span>
                    <span class="info-v mono">${escapeHtml(buildInfo.goos || '-')}/${escapeHtml(buildInfo.goarch || '-')}</span>
                  </div>
                  <div class="info-row">
                    <span class="info-k">GOARM64</span>
                    <span class="info-v mono">${escapeHtml(buildInfo.goarm64 || '-')}</span>
                  </div>
                  <div class="info-row">
                    <span class="info-k">Mode / CGO</span>
                    <span class="info-v mono">${escapeHtml(buildInfo.buildMode || '-')} · ${escapeHtml(buildInfo.cgoEnabled || '-')}</span>
                  </div>
                  <div class="info-row">
                    <span class="info-k">Tags</span>
                    <span class="info-v mono truncate">${escapeHtml(buildInfo.tags || '-')}</span>
                  </div>
                  <div class="info-row info-row-stack">
                    <span class="info-k">Main Path</span>
                    <span class="info-v mono break-word tiny">${escapeHtml(buildInfo.mainPath || '-')} ${buildInfo.mainVersion ? `(${escapeHtml(buildInfo.mainVersion)})` : ''}</span>
                  </div>
                </div>`
              : '<p class="muted tiny">Section <code>.go.buildinfo</code> tidak ditemukan.</p>'
          }
        </section>
      </div>

      ${
        gopclntab.found
          ? `<section class="section-card">
              <div class="section-title">.gopclntab</div>
              <div class="info-rows">
                <div class="info-row"><span class="info-k">Magic</span><span class="info-v mono">${escapeHtml(gopclntab.magic)} (${escapeHtml(gopclntab.goFormat)})</span></div>
                <div class="info-row"><span class="info-k">Sumber</span><span class="info-v mono">${escapeHtml(gopclntab.source)} @ ${formatHex(gopclntab.offset)}</span></div>
                <div class="info-row"><span class="info-k">Fungsi / File</span><span class="info-v mono">${formatNumber(gopclntab.nfunc)} / ${formatNumber(gopclntab.nfiles)}</span></div>
                <div class="info-row"><span class="info-k">textStart</span><span class="info-v mono">${formatHex(gopclntab.textStart)}</span></div>
              </div>
            </section>`
          : ''
      }

      <section class="section-card">
        <div class="section-title">Modul Dependensi (${deps.length})</div>
        ${depsHtml}
      </section>
    </div>
  `;
}

export function renderSymbolsView(
  file: ActiveFileState,
  filteredSymbols: UnifiedSymbol[],
  crossFileResults: CrossFileSearchResult[],
  renderLimit: number,
  multiFileCount: number,
): string {
  const { summary, filter } = file;
  const showCross = filter.crossFile && filter.query.trim().length > 0;
  const activeSource = filter.source;
  const activePkg = filter.pkg;

  const sourceChips = [
    { id: '', label: 'Semua' },
    { id: 'gopclntab', label: 'gopclntab' },
    { id: 'dynsym', label: 'dynsym' },
    { id: 'plt', label: 'plt' },
    { id: 'unwind', label: 'unwind' },
    { id: 'bl-target', label: 'bl-target' },
  ];

  const topPkgs = summary.packages.slice(0, 24);
  const pkgChipRows = [
    `<button class="filter-chip ${!activePkg ? 'active' : ''}" data-chip-pkg="">Semua Paket</button>`,
    ...topPkgs.map(
      (p) =>
        `<button class="filter-chip ${activePkg === p.name ? 'active' : ''}" data-chip-pkg="${escapeHtml(p.name)}" title="${escapeHtml(p.name)}">${escapeHtml(shortPkgName(p.name))} <span class="chip-count">${p.funcCount}</span></button>`,
    ),
  ].join('');

  const totalCount = showCross ? crossFileResults.length : filteredSymbols.length;
  const shownSymbols = filteredSymbols.slice(0, renderLimit);
  const shownCross = crossFileResults.slice(0, renderLimit);
  const shownCount = showCross ? shownCross.length : shownSymbols.length;
  const hasMore = totalCount > shownCount;

  const mobileCardsHtml = showCross
    ? shownCross.length > 0
      ? shownCross
          .map(
            (r) => `
            <button class="sym-card" data-jump-file="${escapeHtml(r.fileId)}" data-jump-addr="${r.symbol.address}">
              <div class="sym-row-top">
                <span class="sym-addr mono">${formatHex(r.symbol.address)}</span>
                <span class="${sourceBadgeClass(r.symbol.source)}">${escapeHtml(r.symbol.source)}</span>
              </div>
              <div class="sym-func truncate">${escapeHtml(r.symbol.funcName)}</div>
              <div class="sym-row-bot">
                <span class="sym-pkg mono truncate">${escapeHtml(r.fileName)} · ${escapeHtml(r.symbol.pkgName)}</span>
                <span class="sym-size mono">${r.symbol.size}B · ${r.symbol.insnCount}i</span>
              </div>
            </button>`,
          )
          .join('')
      : `<div class="empty-state">Tidak ada hasil lintas file yang cocok.</div>`
    : shownSymbols.length > 0
      ? shownSymbols
          .map(
            (s) => `
            <button class="sym-card ${file.selectedSymbol?.address === s.address ? 'selected' : ''}" data-open-addr="${s.address}">
              <div class="sym-row-top">
                <span class="sym-addr mono">${formatHex(s.address)}</span>
                <span class="${sourceBadgeClass(s.source)}">${escapeHtml(s.source)}</span>
              </div>
              <div class="sym-func truncate">${escapeHtml(s.funcName)}</div>
              <div class="sym-row-bot">
                <span class="sym-pkg mono truncate">${escapeHtml(s.pkgName)}</span>
                <span class="sym-size mono">${s.size}B · ${s.insnCount}i</span>
              </div>
            </button>`,
          )
          .join('')
      : `<div class="empty-state">Tidak ada simbol yang cocok dengan filter.</div>`;

  const desktopTableHtml = showCross
    ? `<table class="desktop-table">
        <thead><tr><th>Berkas</th><th>Alamat</th><th>Fungsi</th><th>Paket</th><th>Ukuran</th><th>Sumber</th></tr></thead>
        <tbody>
          ${
            shownCross.length > 0
              ? shownCross
                  .map(
                    (r) => `<tr class="table-row" data-jump-file="${escapeHtml(r.fileId)}" data-jump-addr="${r.symbol.address}">
                      <td class="mono nowrap muted tiny">${escapeHtml(r.fileName)}</td>
                      <td class="mono nowrap addr-accent">${formatHex(r.symbol.address)}</td>
                      <td class="fn-cell">${escapeHtml(r.symbol.funcName)}</td>
                      <td class="mono pkg-cell muted tiny">${escapeHtml(r.symbol.pkgName)}</td>
                      <td class="mono nowrap">${r.symbol.size}B</td>
                      <td class="nowrap"><span class="${sourceBadgeClass(r.symbol.source)}">${escapeHtml(r.symbol.source)}</span></td>
                    </tr>`,
                  )
                  .join('')
              : `<tr><td colspan="6" class="empty-cell">Tidak ada hasil lintas file.</td></tr>`
          }
        </tbody>
      </table>`
    : `<table class="desktop-table">
        <thead><tr><th>Alamat</th><th>Fungsi</th><th>Paket</th><th>Ukuran</th><th>Insn</th><th>Sumber</th></tr></thead>
        <tbody>
          ${
            shownSymbols.length > 0
              ? shownSymbols
                  .map(
                    (s) => `<tr class="table-row ${file.selectedSymbol?.address === s.address ? 'row-active' : ''}" data-open-addr="${s.address}">
                      <td class="mono nowrap addr-accent">${formatHex(s.address)}</td>
                      <td class="fn-cell">${escapeHtml(s.funcName)}</td>
                      <td class="mono pkg-cell muted tiny">${escapeHtml(s.pkgName)}</td>
                      <td class="mono nowrap">${s.size}B</td>
                      <td class="mono nowrap">${s.insnCount}</td>
                      <td class="nowrap"><span class="${sourceBadgeClass(s.source)}">${escapeHtml(s.source)}</span></td>
                    </tr>`,
                  )
                  .join('')
              : `<tr><td colspan="6" class="empty-cell">Tidak ada simbol yang cocok.</td></tr>`
          }
        </tbody>
      </table>`;

  return `
    <div class="view-enter">
      <div class="sticky-search">
        <div class="search-box">
          <svg class="search-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.5-3.5" />
          </svg>
          <input
            id="search-input"
            type="search"
            class="search-input"
            placeholder="Cari fungsi, paket, 0x…, string…"
            value="${escapeHtml(filter.query)}"
            autocomplete="off"
            autocapitalize="none"
          />
          ${filter.query ? `<button id="clear-search-btn" class="search-clear" type="button" aria-label="Hapus pencarian">×</button>` : ''}
        </div>

        <div class="chip-scroll" aria-label="Filter sumber simbol">
          ${sourceChips
            .map(
              (c) =>
                `<button class="filter-chip ${activeSource === c.id ? 'active' : ''}" data-chip-source="${c.id}">${c.label}</button>`,
            )
            .join('')}
          ${
            multiFileCount > 1
              ? `<button class="filter-chip ${filter.crossFile ? 'active-accent' : ''}" id="toggle-cross-btn">Lintas file</button>`
              : ''
          }
        </div>

        <div class="chip-scroll" aria-label="Filter paket Go">
          ${pkgChipRows}
        </div>

        <div class="results-bar">
          <span>Menampilkan <strong>${formatNumber(shownCount)}</strong> dari <strong>${formatNumber(totalCount)}</strong> simbol</span>
          ${
            activePkg || activeSource || filter.query
              ? `<button class="btn-text" id="reset-filters-btn">Reset</button>`
              : ''
          }
        </div>
      </div>

      <div class="sym-card-list">${mobileCardsHtml}</div>
      <div class="desktop-table-wrap">${desktopTableHtml}</div>

      ${
        hasMore
          ? `<div class="load-more-wrap" id="load-more-sentinel">
              <button id="load-more-btn" class="btn btn-secondary btn-block">
                Tampilkan 100 lagi (${formatNumber(totalCount - shownCount)} tersisa)
              </button>
            </div>`
          : ''
      }
    </div>
  `;
}

export function renderDisasmSheet(
  disasm: DisasmFunctionResult | null,
  loading: boolean,
  symbolHint: UnifiedSymbol | null,
): string {
  const titleText = disasm?.symbolName || symbolHint?.fullName || 'Detail Disassembly';
  const pkgText = disasm?.pkgName || symbolHint?.pkgName || '';
  const addrRange = disasm
    ? `${formatHex(disasm.symbolAddress)} – ${formatHex(disasm.endAddress)}`
    : symbolHint
      ? `${formatHex(symbolHint.address)} – ${formatHex(symbolHint.endAddress)}`
      : '';

  const bodyHtml = loading
    ? `<div class="sheet-loading">
        <div class="spinner"></div>
        <p>Disassembly ARM64 di Web Worker…</p>
      </div>`
    : !disasm
      ? `<div class="empty-state">Tidak ada data disassembly.</div>`
      : `
        ${
          disasm.warnings.length > 0
            ? `<div class="alert alert-info tiny">${disasm.warnings.map((w) => escapeHtml(w)).join('<br/>')}</div>`
            : ''
        }
        <div class="fn-summary-card">
          <div class="fn-summary-name mono">${escapeHtml(disasm.symbolName)}</div>
          <div class="fn-summary-pkg mono">${escapeHtml(disasm.pkgName)}</div>
          <div class="chip-wrap">
            <span class="meta-chip mono">${formatHex(disasm.symbolAddress)} – ${formatHex(disasm.endAddress)}</span>
            <span class="meta-chip">${disasm.size}B</span>
            <span class="meta-chip">${disasm.insnCount} insn</span>
            <span class="badge ${disasm.engine === 'capstone' ? 'badge-go' : 'badge-unwind'}">${escapeHtml(disasm.engine)}</span>
          </div>
        </div>

        <div class="code-viewer" role="region" aria-label="Instruksi ARM64">
          <div class="code-scroll">
            ${disasm.instructions
              .map((insn) => {
                const isResolvedData = Boolean(insn.refString);
                const isBranchTarget = Boolean(insn.targetAddr && insn.targetSymbol);
                const rowCls = isResolvedData ? 'code-line insn-resolved' : 'code-line';

                let annPill = '';
                if (isBranchTarget && insn.targetAddr && insn.targetSymbol) {
                  annPill = `<button class="ann-pill ann-pill-branch mono" data-open-addr="${insn.targetAddr}">→ ${escapeHtml(insn.targetSymbol)}</button>`;
                } else if (insn.refString) {
                  annPill = `<span class="ann-pill ann-pill-str mono">"${escapeHtml(insn.refString)}"</span>`;
                } else if (insn.annotation) {
                  annPill = `<span class="ann-pill ann-pill-data mono">${escapeHtml(insn.annotation)}</span>`;
                }

                return `<div class="${rowCls}">
                  <span class="code-addr mono">${formatHex(insn.address)}</span>
                  <span class="code-mnem mono">${escapeHtml(insn.mnemonic)}</span>
                  <span class="code-ops mono">${escapeHtml(insn.opStr)}</span>
                  ${annPill}
                </div>`;
              })
              .join('')}
          </div>
        </div>

        ${
          disasm.stringsXref.length > 0
            ? `<section class="section-card">
                <div class="section-title">Referensi String (${disasm.stringsXref.length})</div>
                <div class="mod-list">
                  ${disasm.stringsXref
                    .map(
                      (sx) => `<div class="mod-card">
                        <div class="sym-row-top">
                          <span class="sym-addr mono">${formatHex(sx.address)}</span>
                          <span class="meta-chip mono">${escapeHtml(sx.section)}</span>
                        </div>
                        <div class="xref-val mono break-word">${escapeHtml(sx.value)}</div>
                      </div>`,
                    )
                    .join('')}
                </div>
              </section>`
            : ''
        }
      `;

  return `
    <div class="disasm-sheet" role="dialog" aria-modal="true" aria-label="Detail Fungsi">
      <header class="sheet-header">
        <button id="disasm-back-btn" class="back-btn" type="button" aria-label="Kembali">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M15 18l-6-6 6-6" />
          </svg>
          <span>Kembali</span>
        </button>
        <div class="sheet-title-wrap">
          <div class="sheet-title mono truncate">${escapeHtml(titleText)}</div>
          <div class="sheet-sub mono truncate">${escapeHtml(pkgText)}${addrRange ? ` · ${addrRange}` : ''}</div>
        </div>
      </header>
      <div class="sheet-body">${bodyHtml}</div>
    </div>
  `;
}

export function renderStringsView(
  hits: IndexedStringHit[],
  query: string,
  loading: boolean,
): string {
  return `
    <div class="view-enter">
      <div class="sticky-search">
        <div class="search-row">
          <div class="search-box search-box-flex">
            <svg class="search-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="11" cy="11" r="7" />
              <path d="M20 20l-3.5-3.5" />
            </svg>
            <input
              id="strings-search-input"
              type="search"
              class="search-input"
              placeholder="Cari teks di .rodata / .data…"
              value="${escapeHtml(query)}"
              autocomplete="off"
            />
          </div>
          <button id="strings-search-btn" class="btn btn-primary btn-compact" ${loading ? 'disabled' : ''}>
            ${loading ? '…' : 'Cari'}
          </button>
        </div>
        <div class="results-bar">
          <span><strong>${hits.length}</strong> string ditemukan</span>
          <span class="muted tiny">Maks. 400</span>
        </div>
      </div>

      <div class="mod-list">
        ${
          loading
            ? `<div class="sheet-loading"><div class="spinner"></div><p>Memindai section data…</p></div>`
            : hits.length > 0
              ? hits
                  .map(
                    (h) => `<div class="mod-card">
                      <div class="sym-row-top">
                        <span class="sym-addr mono">${formatHex(h.address)}</span>
                        <span class="meta-chip mono">${escapeHtml(h.section)}</span>
                      </div>
                      <div class="xref-val mono break-word">${escapeHtml(h.value)}</div>
                    </div>`,
                  )
                  .join('')
              : `<div class="empty-state">Tekan <strong>Cari</strong> untuk memindai string di <code>.rodata</code>/<code>.data</code>.</div>`
        }
      </div>
    </div>
  `;
}

export function renderSymbolizerView(
  rawInput: string,
  hits: SymbolizeHit[],
  hasSearched: boolean,
): string {
  let outputHtml = '';
  if (hasSearched) {
    if (hits.length === 0) {
      outputHtml = `<div class="empty-state">Tidak ditemukan alamat hex (<code>0x…</code>).</div>`;
    } else {
      outputHtml = `
        <div class="results-bar pad-top">
          <span><strong>${hits.length}</strong> alamat terdeteksi</span>
        </div>
        <div class="sym-card-list sym-card-list-always">
          ${hits
            .map((hit) => {
              if (!hit.symbol) {
                return `<div class="sym-card sym-card-static">
                  <div class="sym-row-top">
                    <span class="sym-addr mono">${formatHex(hit.address)}</span>
                    <span class="badge badge-bl">tidak cocok</span>
                  </div>
                  <div class="muted tiny">Di luar rentang fungsi terindeks.</div>
                </div>`;
              }
              return `<button class="sym-card" data-open-addr="${hit.symbol.address}">
                <div class="sym-row-top">
                  <span class="sym-addr mono">${formatHex(hit.address)}</span>
                  <span class="${sourceBadgeClass(hit.symbol.source)}">${escapeHtml(hit.symbol.source)}</span>
                </div>
                <div class="sym-func truncate">${escapeHtml(hit.symbol.funcName)} <span class="offset-tag mono">+0x${hit.offset.toString(16)}</span></div>
                <div class="sym-row-bot">
                  <span class="sym-pkg mono truncate">${escapeHtml(hit.symbol.pkgName)}</span>
                  <span class="sym-size">Detail →</span>
                </div>
              </button>`;
            })
            .join('')}
        </div>
      `;
    }
  }

  return `
    <div class="view-enter">
      <section class="section-card">
        <div class="section-title">Simbolisasi Log &amp; Stack Trace</div>
        <p class="muted tiny">Tempel alamat hex (<code>0x00401a2c</code>) atau log panic Go.</p>
        <textarea
          id="symbolize-input"
          class="textarea mono"
          rows="6"
          placeholder="pc=0x00401a2c&#10;main.handleRequest+0x44 (0x00402104)&#10;0x00450f10"
        >${escapeHtml(rawInput)}</textarea>
        <button id="symbolize-btn" class="btn btn-primary btn-block">Simbolisasi Alamat</button>
      </section>
      ${outputHtml}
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
    <div class="view-enter">
      <section class="section-card export-hero">
        <div class="export-badge">ZIP</div>
        <h2>Ekspor Dokumentasi</h2>
        <p class="muted tiny"><strong>${escapeHtml(file.fileName)}</strong> (${formatBytes(summary.fileSize)})</p>

        <div class="export-items">
          <div class="export-item">
            <span class="mono export-name">report.json</span>
            <span class="muted tiny">Header ELF64, SHA-256, buildinfo &amp; statistik</span>
          </div>
          <div class="export-item">
            <span class="mono export-name">symbols.csv</span>
            <span class="muted tiny">${formatNumber(summary.symbols.length)} simbol terdeduplikasi</span>
          </div>
          <div class="export-item">
            <span class="mono export-name">strings_xref.json</span>
            <span class="muted tiny">Referensi silang string &amp; konstanta</span>
          </div>
          <div class="export-item">
            <span class="mono export-name">disasm_resolved.md / .txt</span>
            <span class="muted tiny">Disassembly ARM64 teranotasi</span>
          </div>
          <div class="export-item">
            <span class="mono export-name">skeleton/</span>
            <span class="muted tiny"><code>go.mod</code>, <code>.go</code>, dan <code>_arm64.s</code> per paket</span>
          </div>
        </div>

        <div class="export-meta muted tiny">
          <strong>${cachedCount}</strong> fungsi ter-cache; ekspor memproses otomatis hingga 100 fungsi Go prioritas.
        </div>

        ${
          isBusy
            ? `<div class="progress-inline">
                <div class="progress-meta"><span>${escapeHtml(progressText)}</span><span>${progressPct}%</span></div>
                <div class="progress-track"><div class="progress-fill" style="width:${progressPct}%"></div></div>
              </div>`
            : ''
        }

        <button id="export-zip-btn" class="btn btn-primary btn-block" ${isBusy ? 'disabled' : ''}>
          ${isBusy ? 'Menyiapkan ZIP…' : 'Ekspor ZIP'}
        </button>
      </section>
    </div>
  `;
}
