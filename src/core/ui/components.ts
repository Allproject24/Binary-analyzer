import type {
  AnalysisMode,
  CrossFileSearchResult,
  DisasmFunctionResult,
  SymbolizeHit,
  UnifiedSymbol,
} from '../types/elf';
import {
  escapeHtml,
  formatHex,
  formatNumber,
  sourceBadgeClass,
} from './format';

export interface TabBarItem {
  id: string;
  label: string;
  icon: string;
}

export function renderTabBar(
  items: TabBarItem[],
  activeTab: string,
  hasFile: boolean,
): string {
  return `
    <nav class="bottom-nav${hasFile ? '' : ' is-idle'}" aria-label="Navigasi utama">
      ${items
        .map(
          (item) => `<button type="button" class="nav-item${activeTab === item.id ? ' active' : ''}" data-action="nav-tab" data-tab="${item.id}"${hasFile ? '' : ' disabled'}>
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${item.icon}</svg>
            <span>${escapeHtml(item.label)}</span>
          </button>`,
        )
        .join('')}
    </nav>
  `;
}

export function renderSearchInput(opts: {
  id: string;
  value: string;
  placeholder: string;
  clearAction?: string;
}): string {
  return `
    <div class="search-wrap">
      <svg class="search-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
        <circle cx="11" cy="11" r="7" />
        <path d="M20 20l-3.5-3.5" />
      </svg>
      <input
        id="${escapeHtml(opts.id)}"
        type="search"
        class="search-input"
        placeholder="${escapeHtml(opts.placeholder)}"
        value="${escapeHtml(opts.value)}"
        autocomplete="off"
        autocapitalize="none"
      />
      ${
        opts.value && opts.clearAction
          ? `<button type="button" class="search-clear" data-action="${escapeHtml(opts.clearAction)}" aria-label="Hapus">×</button>`
          : ''
      }
    </div>
  `;
}

export function renderHomeModePicker(): string {
  return `
    <div class="home-screen">
      <div class="home-header">
        <div class="hero-icon mono">ELF64</div>
        <h1>ELF ARM64 Analyzer</h1>
        <p class="muted small">Pilih mode analisis sebelum membuka berkas. 100% lokal di browser, tanpa upload.</p>
      </div>

      <div class="mode-card-grid">
        <button type="button" class="mode-card mode-card-go" data-action="choose-mode" data-mode="go">
          <div class="mode-card-tag mono">MODE GO</div>
          <div class="mode-card-title">Rekonstruksi Protokol Go</div>
          <p class="mode-card-desc">Untuk biner Go (dnstt/SlowDNS, dll). Baca .gopclntab, file:line, paket Go, string, call flow.</p>
          <div class="mode-card-cta">Pilih Mode Go →</div>
        </button>

        <button type="button" class="mode-card mode-card-native" data-action="choose-mode" data-mode="native">
          <div class="mode-card-tag mono">MODE NATIVE</div>
          <div class="mode-card-title">Analisis .so Native</div>
          <p class="mode-card-desc">Untuk library native C/C++ (NDK, .ast/.ehi handler, dll). Baca impor/ekspor, PLT/GOT, relokasi, symtab.</p>
          <div class="mode-card-cta">Pilih Mode Native →</div>
        </button>
      </div>

      <div class="hero-meta">
        <span class="meta-pill">Offline PWA</span>
        <span class="meta-pill">Mode terkunci per sesi</span>
        <span class="meta-pill">Multi-file</span>
      </div>
    </div>
  `;
}

export function renderModeBadgeReadOnly(mode: AnalysisMode, label?: string): string {
  const cls = mode === 'go' ? 'mode-badge-readonly mode-badge-go' : 'mode-badge-readonly mode-badge-native';
  const text = label ?? (mode === 'go' ? 'Mode Go' : 'Mode Native');
  return `<span class="${cls}" aria-label="Mode aktif: ${escapeHtml(text)}">${escapeHtml(text)}</span>`;
}

export function renderModeUploadView(mode: AnalysisMode): string {
  const isGo = mode === 'go';
  const title = isGo ? 'Rekonstruksi Protokol Go' : 'Analisis .so Native';
  const desc = isGo
    ? 'Unggah biner Go arm64-v8a (.so / ELF64) yang memiliki .gopclntab. File dapat dipilih lebih dari satu dalam mode ini.'
    : 'Unggah library native C/C++ arm64-v8a (.so / ELF64) untuk analisis dynsym, symtab, PLT/GOT, dan relokasi.';
  const btnCls = isGo ? 'btn btn-primary btn-h44 file-btn' : 'btn btn-native btn-h44 file-btn';

  return `
    <div class="empty-hero upload-screen">
      <div class="${isGo ? 'hero-icon hero-icon-go' : 'hero-icon hero-icon-native'} mono">${isGo ? 'GO' : 'NAT'}</div>
      <h1>${title}</h1>
      <p class="muted small">${desc}</p>
      <div class="upload-actions">
        <label class="${btnCls}">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>
          Pilih Berkas
          <input type="file" multiple hidden />
        </label>
        <button type="button" class="btn btn-secondary btn-h44" data-action="back-home">Kembali</button>
      </div>
      <div class="hero-meta">
        <span class="meta-pill">${isGo ? 'Memerlukan .gopclntab' : 'Mendukung .so stripped & unstripped'}</span>
        <span class="meta-pill">Drag &amp; drop didukung</span>
      </div>
    </div>
  `;
}

export interface ValidationBannerState {
  kind: 'error' | 'info';
  message: string;
  actionLabel?: string;
  actionId?: string;
}

export function renderValidationBanner(banner: ValidationBannerState): string {
  const cls = banner.kind === 'error' ? 'alert alert-error validation-banner' : 'alert alert-info validation-banner';
  const btnHtml =
    banner.actionLabel && banner.actionId
      ? `<button type="button" class="btn btn-sm ${banner.kind === 'error' ? 'btn-native' : 'btn-primary'}" data-action="${escapeHtml(banner.actionId)}">${escapeHtml(banner.actionLabel)}</button>`
      : '';
  return `<div class="${cls}">
    <div class="validation-banner-body">
      <span>${escapeHtml(banner.message)}</span>
      <div class="validation-banner-actions">
        ${btnHtml}
        <button type="button" class="btn-link" data-action="dismiss-validation">Tutup</button>
      </div>
    </div>
  </div>`;
}

export function renderProgressBanner(text: string, pct: number): string {
  return `<div class="progress-banner">
    <div class="progress-meta"><span id="progress-text">${escapeHtml(text)}</span><span id="progress-pct">${pct}%</span></div>
    <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
  </div>`;
}

export function renderErrorAlert(message: string): string {
  return `<div class="alert alert-error">
    <span>${escapeHtml(message)}</span>
    <button type="button" class="btn-link" data-action="dismiss-error">Tutup</button>
  </div>`;
}

export function formatSourceFileLine(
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

export function shortFileName(path: string): string {
  if (!path) return '';
  const idx = path.lastIndexOf('/');
  return idx >= 0 ? path.slice(idx + 1) : path;
}

const MAX_STRING_DISPLAY = 120;

export function formatStringDisplay(
  value: string,
  truncated?: boolean,
  raw?: boolean,
): string {
  const needsCut = value.length > MAX_STRING_DISPLAY;
  const shown = needsCut ? value.slice(0, MAX_STRING_DISPLAY) : value;
  if (raw) {
    return `<span class="str-raw">${escapeHtml(shown)}</span> <span class="str-raw-tag">(raw .rodata)</span>`;
  }
  const suffix = needsCut || truncated ? ' <span class="muted tiny">(terpotong)</span>' : '';
  return `${escapeHtml(shown)}${suffix}`;
}

export function getSymbolDisplayData(
  item: UnifiedSymbol | CrossFileSearchResult,
): { sym: UnifiedSymbol; fileId?: string; fileName?: string } {
  if ('symbol' in item) {
    return { sym: item.symbol, fileId: item.fileId, fileName: item.fileName };
  }
  return { sym: item };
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

export function renderLogView(
  rawInput: string,
  hits: SymbolizeHit[],
  hasSearched: boolean,
  placeholder = 'pc=0x00401a2c\nfunc+0x44 (0x00402104)\n0x00450f10',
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
            placeholder="${escapeHtml(placeholder)}"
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

export function renderDetailView(
  disasm: DisasmFunctionResult | null,
  loading: boolean,
  symbolHint: UnifiedSymbol | null,
  defaultSourceBadge = 'dynsym',
): string {
  const titleText = symbolHint?.funcName || disasm?.symbolName || 'Detail Fungsi';
  const badgeSource = symbolHint?.source || defaultSourceBadge;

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
                  const tagHtml = insn.targetTag
                    ? ` <span class="native-tag">${escapeHtml(insn.targetTag)}</span>`
                    : '';
                  pill = `<button type="button" class="ann-pill ann-branch mono" data-action="open-disasm" data-addr="${insn.targetAddr}">→ ${escapeHtml(insn.targetSymbol)}${tagHtml}</button>`;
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

export function symbolizeAddresses(
  symbols: UnifiedSymbol[],
  text: string,
): SymbolizeHit[] {
  const hexRegex = /0x([0-9a-f]{4,16})/gi;
  const foundAddrs: number[] = [];
  const seen = new Set<number>();
  let m: RegExpExecArray | null;
  while ((m = hexRegex.exec(text)) !== null) {
    const addr = Number.parseInt(m[1], 16);
    if (Number.isFinite(addr) && !seen.has(addr)) {
      seen.add(addr);
      foundAddrs.push(addr);
    }
  }

  return foundAddrs.map((addr) => {
    let lo = 0;
    let hi = symbols.length - 1;
    let match: UnifiedSymbol | null = null;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const s = symbols[mid];
      if (addr >= s.address && addr < s.endAddress) {
        match = s;
        break;
      }
      if (addr < s.address) hi = mid - 1;
      else lo = mid + 1;
    }
    return {
      address: addr,
      symbol: match,
      offset: match ? addr - match.address : 0,
    };
  });
}

export function renderSymbolsFooter(shown: number, total: number, batchSize = 60): string {
  const hasMore = shown < total;
  return `<div id="symbols-footer" class="list-footer">
    <div id="symbols-footer-text" class="list-footer-text">Menampilkan ${formatNumber(shown)} dari ${formatNumber(total)} simbol</div>
    ${
      hasMore
        ? `<button type="button" id="load-more-btn" class="btn btn-secondary btn-block" data-action="load-more">Muat lebih banyak (+${Math.min(batchSize, total - shown)})</button>`
        : ''
    }
  </div>`;
}
