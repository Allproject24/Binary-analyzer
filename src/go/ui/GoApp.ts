import type {
  CrossFileSearchResult,
  SymbolizeHit,
  UnifiedSymbol,
} from '../../core/types/elf';
import type { WorkerResponse } from '../../core/types/worker';
import { escapeHtml, formatHex, formatNumber } from '../../core/ui/format';
import {
  createSymbolRowElement,
  getSymbolDisplayData,
  renderDetailView,
  renderLogView,
  renderSymbolsFooter,
  renderTabBar,
  symbolizeAddresses,
  type TabBarItem,
} from '../../core/ui/components';
import { triggerDownloadBlob } from '../../core/zip/writer';
import type { GoActiveFileState, GoAnalysisSummary, GoDisasmTierStats, GoStructType, GoTab } from '../types';
import { extractGoConstants64 } from '../disasm/goConstants';
import { renderGoStructDetailView, renderGoTypesListView } from './typesView';
import { generateGoExportZip } from '../export/goZip';
import {
  DEFAULT_MAX_INSNS_PER_FUNC,
  DEFAULT_MAX_PRIORITY_FUNCS,
  DEFAULT_MAX_PRIORITY_INSNS,
  DEFAULT_MAX_TIER1_INSNS_PER_FUNC,
  MAX_TIER1_SAFE_INSNS,
  selectTieredGoFunctions,
} from '../export/goDisasmPriority';
import {
  buildGoModeBadge,
  DEPS_PAGE,
  renderGoDepRows,
  renderGoDepsFooter,
  renderGoExportView,
  renderGoOverview,
  renderGoPackagesView,
  renderGoStringsView,
  renderGoSymbolsShell,
} from './renderers';

const BATCH_SIZE = 60;

export interface GoAppHost {
  sendWorker: (
    req: import('../../core/types/worker').WorkerRequest,
    transfer?: Transferable[],
  ) => Promise<WorkerResponse>;
  nextReqId: () => string;
  renderAll: () => void;
  setBusy: (busy: boolean, text?: string, pct?: number) => void;
  updateProgress: (text: string, pct: number) => void;
  setError: (msg: string | null) => void;
  getCrossFileResults: (query: string) => CrossFileSearchResult[];
  getFileCount: () => number;
  jumpToFileSymbol: (fileId: string, addr: number) => void;
}

const GO_TABS: TabBarItem[] = [
  {
    id: 'overview',
    label: 'Ringkasan',
    icon: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  },
  {
    id: 'packages',
    label: 'Paket',
    icon: '<path d="M3 7l9-4 9 4-9 4-9-4z"/><path d="M3 12l9 4 9-4"/><path d="M3 17l9 4 9-4"/>',
  },
  {
    id: 'symbols',
    label: 'Simbol',
    icon: '<path d="M4 6h16M4 12h16M4 18h10"/>',
  },
  {
    id: 'types',
    label: 'Types',
    icon: '<path d="M4 7V4h16v3M9 20h6M12 4v16"/>',
  },
  {
    id: 'strings',
    label: 'String',
    icon: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
  },
  {
    id: 'log',
    label: 'Log',
    icon: '<path d="M4 7h10M4 12h16M4 17h12"/><circle cx="18" cy="7" r="2"/>',
  },
  {
    id: 'export',
    label: 'Ekspor',
    icon: '<path d="M12 3v12m0 0l-4-4m4 4l4-4"/><path d="M4 19h16"/>',
  },
];

export class GoApp {
  readonly mode = 'go' as const;
  readonly file: GoActiveFileState;
  private activeTab: GoTab = 'overview';
  private detailOpen = false;
  private detailHint: UnifiedSymbol | null = null;
  private loadedItems: Array<UnifiedSymbol | CrossFileSearchResult> = [];
  private renderedCount = 0;
  private isDisasmLoading = false;
  private isStringsLoading = false;
  private stringsQuery = '';
  private pkgFilter = '';
  private typeQuery = '';
  private typePkgFilter = '';
  private activeStructAddr: number | null = null;
  private readonly structsByAddr = new Map<number, GoStructType>();
  private readonly structsByName = new Map<string, GoStructType>();
  private symbolizeInput = '';
  private symbolizeHits: SymbolizeHit[] = [];
  private symbolizeSearched = false;
  private loadMoreObserver: IntersectionObserver | null = null;
  private searchTimer: number | undefined;
  private pkgTimer: number | undefined;
  private typeTimer: number | undefined;

  constructor(
    fileId: string,
    fileName: string,
    summary: GoAnalysisSummary,
    private readonly host: GoAppHost,
  ) {
    this.file = {
      fileId,
      fileName,
      summary,
      selectedPkg: null,
      selectedSymbol: summary.symbols[0] ?? null,
      lastDisasm: null,
      disasmCache: new Map(),
      stringHits: [],
      filter: { query: '', pkg: '', source: '', crossFile: false },
    };
    for (const st of summary.goTypes.structs) {
      this.structsByAddr.set(st.typeOffset, st);
      this.structsByName.set(st.fullName, st);
    }
  }

  getBadgeLabel(): string {
    return buildGoModeBadge(this.file);
  }

  getBadgeClass(): string {
    return 'mode-badge-readonly mode-badge-go';
  }

  renderBottomNav(): string {
    return renderTabBar(GO_TABS, this.activeTab, true);
  }

  renderBody(isBusy: boolean, progressText: string, progressPct: number): string {
    if (this.activeTab === 'overview') {
      return renderGoOverview(this.file);
    }
    if (this.activeTab === 'packages') {
      return renderGoPackagesView(this.file, this.pkgFilter);
    }
    if (this.activeTab === 'symbols') {
      this.loadedItems =
        this.file.filter.crossFile && this.file.filter.query.trim()
          ? this.host.getCrossFileResults(this.file.filter.query)
          : this.getFilteredSymbols();
      this.renderedCount = 0;
      return renderGoSymbolsShell(
        this.file,
        this.loadedItems.length,
        0,
        this.host.getFileCount(),
      );
    }
    if (this.activeTab === 'types') {
      return renderGoTypesListView(this.file.summary.goTypes, this.typeQuery, this.typePkgFilter);
    }
    if (this.activeTab === 'strings') {
      return renderGoStringsView(
        this.file.stringHits,
        this.stringsQuery,
        this.isStringsLoading,
      );
    }
    if (this.activeTab === 'log') {
      const optNotes = this.file.summary.optionalNotes ?? [];
      const optHtml =
        optNotes.length > 0
          ? `<section class="section" style="margin-top:12px">
              <div class="section-heading">Informasi Opsional (${optNotes.length})</div>
              <div class="card card-pad-sm">
                <ul class="alert-list">${optNotes.map((n) => `<li class="muted tiny">${escapeHtml(n)}</li>`).join('')}</ul>
              </div>
            </section>`
          : '';
      return `${renderLogView(
        this.symbolizeInput,
        this.symbolizeHits,
        this.symbolizeSearched,
        'pc=0x00401a2c\nmain.handleRequest+0x44 (0x00402104)\n0x00450f10',
      )}${optHtml}`;
    }
    return renderGoExportView(this.file, isBusy, progressText, progressPct);
  }

  renderDetail(): string {
    if (this.activeStructAddr !== null) {
      const st = this.structsByAddr.get(this.activeStructAddr);
      if (st) return renderGoStructDetailView(st, this.structsByAddr);
    }
    if (!this.detailOpen) return '';
    let html = renderDetailView(
      this.file.lastDisasm,
      this.isDisasmLoading,
      this.detailHint,
      'gopclntab',
    );
    const dis = this.file.lastDisasm;
    if (dis && !this.isDisasmLoading) {
      const sig = this.file.summary.goSignatures.find((s) => s.addr === dis.symbolAddress);
      const relatedButtons = (sig?.relatedTypes ?? [])
        .map((name) => {
          const st = this.structsByName.get(name);
          if (!st) return '';
          return `<button type="button" class="xref-fn-btn" data-action="open-struct" data-type-addr="${st.typeOffset}">
            <span class="mono truncate">${escapeHtml(st.fullName)}</span>
            <span class="mono muted tiny">${st.fields.length} field →</span>
          </button>`;
        })
        .filter(Boolean)
        .join('');
      const relatedHtml = relatedButtons
        ? `<section class="section go-extra-block"><div class="section-heading">Struct terkait</div><div class="card card-pad-sm"><div class="xref-refs">${relatedButtons}</div></div></section>`
        : '';

      const consts = extractGoConstants64(dis.instructions);
      const constsHtml =
        consts.length > 0
          ? `<section class="section go-extra-block">
              <details class="card call-block">
                <summary class="call-block-summary"><span>Konstanta 64-bit MOVZ/MOVK (${consts.length})</span></summary>
                <div class="call-block-body">
                  ${consts
                    .map(
                      (c) => `<div class="mod-row">
                        <span class="mono tiny">${escapeHtml(c.reg)} · ${formatHex(c.pc)}</span>
                        <span class="mono tiny">${escapeHtml(c.hex)} (${escapeHtml(c.value)})</span>
                      </div>`,
                    )
                    .join('')}
                </div>
              </details>
            </section>`
          : '';

      if (relatedHtml || constsHtml) {
        const idx = html.lastIndexOf('</div>\n    </div>');
        if (idx >= 0) {
          html = `${html.slice(0, idx)}${relatedHtml}${constsHtml}${html.slice(idx)}`;
        }
      }
    }
    return html;
  }

  afterRender(): void {
    this.disconnectObserver();
    if (this.activeTab === 'symbols') {
      this.appendSymbolBatch();
      this.setupInfiniteScroll();
    }
  }

  disconnectObserver(): void {
    if (this.loadMoreObserver) {
      this.loadMoreObserver.disconnect();
      this.loadMoreObserver = null;
    }
  }

  closeDetail(): void {
    this.detailOpen = false;
    this.activeStructAddr = null;
  }

  async openFunctionDetail(addr: number): Promise<void> {
    const sym = this.file.summary.symbols.find((s) => s.address === addr) ?? null;
    if (sym) this.file.selectedSymbol = sym;
    this.detailHint = sym;
    this.detailOpen = true;

    const cached = this.file.disasmCache.get(addr);
    if (cached) {
      this.file.lastDisasm = cached;
      this.isDisasmLoading = false;
      this.host.renderAll();
      return;
    }

    this.isDisasmLoading = true;
    this.host.renderAll();
    try {
      const res = await this.host.sendWorker({
        type: 'DISASM_FUNCTION',
        mode: 'go',
        requestId: this.host.nextReqId(),
        fileId: this.file.fileId,
        symbolAddress: addr,
        maxInstructions: 2000,
      });
      if (res.type === 'DISASM_DONE') {
        this.file.disasmCache.set(addr, res.result);
        this.file.lastDisasm = res.result;
        this.file.summary.disasmEngine = res.result.engine;
      }
    } catch (err) {
      this.host.setError(err instanceof Error ? err.message : String(err));
      this.detailOpen = false;
    } finally {
      this.isDisasmLoading = false;
      this.host.renderAll();
    }
  }

  handleAction(action: string, el: HTMLElement): boolean {
    switch (action) {
      case 'open-struct': {
        const typeAddr = Number(el.dataset.typeAddr);
        if (Number.isFinite(typeAddr) && this.structsByAddr.has(typeAddr)) {
          this.activeStructAddr = typeAddr;
          this.host.renderAll();
        }
        return true;
      }
      case 'close-struct-detail': {
        this.activeStructAddr = null;
        this.host.renderAll();
        return true;
      }
      case 'chip-type-pkg': {
        this.typePkgFilter = el.dataset.pkg ?? '';
        this.host.renderAll();
        return true;
      }
      case 'clear-type-search': {
        this.typeQuery = '';
        this.host.renderAll();
        return true;
      }
      case 'nav-tab': {
        const tab = el.dataset.tab as GoTab | undefined;
        if (tab) {
          this.activeTab = tab;
          this.detailOpen = false;
          this.activeStructAddr = null;
          this.host.renderAll();
          const scroller = document.getElementById('main-scroll');
          if (scroller) scroller.scrollTop = 0;
        }
        return true;
      }
      case 'filter-jump': {
        this.file.filter.source = el.dataset.source ?? '';
        this.activeTab = 'symbols';
        this.host.renderAll();
        const scroller = document.getElementById('main-scroll');
        if (scroller) scroller.scrollTop = 0;
        return true;
      }
      case 'jump-pkg-symbols': {
        const pkg = el.dataset.pkg ?? '';
        this.file.filter.pkg = pkg;
        this.file.selectedPkg = pkg || null;
        this.activeTab = 'symbols';
        this.host.renderAll();
        const scroller = document.getElementById('main-scroll');
        if (scroller) scroller.scrollTop = 0;
        return true;
      }
      case 'chip-source': {
        this.file.filter.source = el.dataset.source ?? '';
        this.host.renderAll();
        const scroller = document.getElementById('main-scroll');
        if (scroller) scroller.scrollTop = 0;
        return true;
      }
      case 'chip-pkg': {
        const pkg = el.dataset.pkg ?? '';
        this.file.filter.pkg = pkg;
        this.file.selectedPkg = pkg || null;
        this.host.renderAll();
        const scroller = document.getElementById('main-scroll');
        if (scroller) scroller.scrollTop = 0;
        return true;
      }
      case 'toggle-cross': {
        this.file.filter.crossFile = !this.file.filter.crossFile;
        this.host.renderAll();
        return true;
      }
      case 'clear-search': {
        this.file.filter.query = '';
        this.host.renderAll();
        return true;
      }
      case 'clear-pkg-search': {
        this.pkgFilter = '';
        this.host.renderAll();
        return true;
      }
      case 'reset-filters': {
        this.file.filter.query = '';
        this.file.filter.pkg = '';
        this.file.filter.source = '';
        this.file.selectedPkg = null;
        this.host.renderAll();
        return true;
      }
      case 'more-deps':
      case 'all-deps': {
        const deps = this.file.summary.buildInfo.modules.filter((m) => m.kind === 'dep');
        const cur = Math.min(deps.length, this.file.depsShown ?? DEPS_PAGE);
        const next = action === 'all-deps' ? deps.length : Math.min(deps.length, cur + DEPS_PAGE);
        this.file.depsShown = next;
        document.getElementById('deps-list')?.insertAdjacentHTML(
          'beforeend',
          renderGoDepRows(deps, cur, next),
        );
        const footer = document.getElementById('deps-footer');
        if (footer) footer.outerHTML = renderGoDepsFooter(next, deps.length);
        return true;
      }
      case 'load-more': {
        this.appendSymbolBatch();
        if (this.renderedCount >= this.loadedItems.length) {
          this.disconnectObserver();
        }
        return true;
      }
      case 'open-disasm': {
        const addr = Number(el.dataset.addr);
        if (Number.isFinite(addr)) void this.openFunctionDetail(addr);
        return true;
      }
      case 'jump-file': {
        const fid = el.dataset.fileId;
        const addr = Number(el.dataset.addr);
        if (fid && Number.isFinite(addr)) {
          this.host.jumpToFileSymbol(fid, addr);
        }
        return true;
      }
      case 'close-detail': {
        this.detailOpen = false;
        this.host.renderAll();
        return true;
      }
      case 'search-strings': {
        const input = document.getElementById('strings-search-input') as HTMLInputElement | null;
        void this.runStringSearch(input?.value ?? '');
        return true;
      }
      case 'run-symbolize': {
        const ta = document.getElementById('symbolize-input') as HTMLTextAreaElement | null;
        this.symbolizeInput = ta?.value ?? '';
        this.symbolizeSearched = true;
        this.symbolizeHits = symbolizeAddresses(this.file.summary.symbols, this.symbolizeInput);
        this.host.renderAll();
        return true;
      }
      case 'clear-symbolize': {
        this.symbolizeInput = '';
        this.symbolizeHits = [];
        this.symbolizeSearched = false;
        this.host.renderAll();
        return true;
      }
      case 'export-zip': {
        void this.handleExportGoZip();
        return true;
      }
      default:
        return false;
    }
  }

  handleInput(target: HTMLInputElement): boolean {
    if (target.id === 'search-input') {
      this.file.filter.query = target.value;
      window.clearTimeout(this.searchTimer);
      this.searchTimer = window.setTimeout(() => {
        this.refreshSymbolsListOnly();
      }, 120);
      return true;
    }
    if (target.id === 'type-search-input') {
      this.typeQuery = target.value;
      window.clearTimeout(this.typeTimer);
      this.typeTimer = window.setTimeout(() => {
        this.host.renderAll();
      }, 160);
      return true;
    }
    if (target.id === 'pkg-search-input') {
      this.pkgFilter = target.value;
      window.clearTimeout(this.pkgTimer);
      this.pkgTimer = window.setTimeout(() => {
        this.host.renderAll();
      }, 180);
      return true;
    }
    return false;
  }

  handleKeydown(e: KeyboardEvent, target: HTMLElement): boolean {
    if (
      e.key === 'Enter' &&
      target.id === 'strings-search-input' &&
      target instanceof HTMLInputElement
    ) {
      void this.runStringSearch(target.value);
      return true;
    }
    return false;
  }

  private getFilteredSymbols(): UnifiedSymbol[] {
    const q = this.file.filter.query.trim().toLowerCase();
    const pkgFilter = this.file.filter.pkg;
    const srcFilter = this.file.filter.source;
    const qHex = q.replace(/^0x/, '');

    return this.file.summary.symbols.filter((s) => {
      if (pkgFilter && s.pkgName !== pkgFilter) return false;
      if (srcFilter && s.source !== srcFilter) return false;
      if (!q) return true;
      if (s.fullName.toLowerCase().includes(q)) return true;
      if (s.pkgName.toLowerCase().includes(q)) return true;
      if (s.sourceFile && s.sourceFile.toLowerCase().includes(q)) return true;
      if (s.address.toString(16).includes(qHex)) return true;
      const cached = this.file.disasmCache.get(s.address);
      if (cached && cached.stringsXref.some((sx) => sx.value.toLowerCase().includes(q))) {
        return true;
      }
      return false;
    });
  }

  private appendSymbolBatch(): void {
    const listEl = document.getElementById('symbols-list');
    if (!listEl) return;

    const total = this.loadedItems.length;
    if (total === 0) {
      listEl.innerHTML = `<div class="center-state">Tidak ada simbol Go yang cocok dengan filter.</div>`;
      this.updateSymbolsFooter(0, 0);
      return;
    }

    const start = this.renderedCount;
    const end = Math.min(total, start + BATCH_SIZE);
    if (start >= end) return;

    const frag = document.createDocumentFragment();
    for (let i = start; i < end; i++) {
      const { sym, fileId, fileName } = getSymbolDisplayData(this.loadedItems[i]);
      const isSelected = this.file.selectedSymbol?.address === sym.address && !fileId;
      frag.appendChild(createSymbolRowElement(sym, isSelected, fileId, fileName));
    }
    listEl.appendChild(frag);
    this.renderedCount = end;
    this.updateSymbolsFooter(this.renderedCount, total);
  }

  private updateSymbolsFooter(shown: number, total: number): void {
    const txt = document.getElementById('symbols-footer-text');
    if (txt) {
      txt.textContent = `Menampilkan ${formatNumber(shown)} dari ${formatNumber(total)} simbol`;
    }
    const btn = document.getElementById('load-more-btn');
    if (btn) {
      if (shown >= total) btn.remove();
      else btn.textContent = `Muat lebih banyak (+${Math.min(BATCH_SIZE, total - shown)})`;
    }
  }

  private setupInfiniteScroll(): void {
    this.disconnectObserver();
    if (this.activeTab !== 'symbols') return;
    const scrollRoot = document.getElementById('main-scroll');
    const sentinel = document.getElementById('symbols-footer');
    if (!scrollRoot || !sentinel || this.renderedCount >= this.loadedItems.length) return;

    this.loadMoreObserver = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting) && this.renderedCount < this.loadedItems.length) {
          this.appendSymbolBatch();
          if (this.renderedCount >= this.loadedItems.length) {
            this.disconnectObserver();
          }
        }
      },
      { root: scrollRoot, rootMargin: '160px', threshold: 0.01 },
    );
    this.loadMoreObserver.observe(sentinel);
  }

  private refreshSymbolsListOnly(): void {
    if (this.activeTab !== 'symbols') return;
    const listEl = document.getElementById('symbols-list');
    if (!listEl) {
      this.host.renderAll();
      return;
    }

    this.loadedItems =
      this.file.filter.crossFile && this.file.filter.query.trim()
        ? this.host.getCrossFileResults(this.file.filter.query)
        : this.getFilteredSymbols();
    this.renderedCount = 0;
    listEl.innerHTML = '';

    const status = document.querySelector('.list-status');
    if (status) {
      const showCross = this.file.filter.crossFile && this.file.filter.query.trim().length > 0;
      status.innerHTML = `<span><strong>${formatNumber(this.loadedItems.length)}</strong> ${showCross ? 'hasil lintas file' : 'simbol cocok'}</span>${
        this.file.filter.pkg || this.file.filter.source || this.file.filter.query
          ? `<button type="button" class="btn-link" data-action="reset-filters">Reset</button>`
          : `<span>Tap untuk detail</span>`
      }`;
    }

    const footer = document.getElementById('symbols-footer');
    if (footer) {
      footer.outerHTML = renderSymbolsFooter(0, this.loadedItems.length, BATCH_SIZE);
    }

    this.appendSymbolBatch();
    this.setupInfiniteScroll();
  }

  private async runStringSearch(query: string): Promise<void> {
    this.stringsQuery = query;
    this.isStringsLoading = true;
    this.host.renderAll();
    try {
      const res = await this.host.sendWorker({
        type: 'INDEX_STRINGS',
        mode: 'go',
        requestId: this.host.nextReqId(),
        fileId: this.file.fileId,
        query,
        limit: 400,
      });
      if (res.type === 'STRINGS_INDEX_DONE') {
        this.file.stringHits = res.hits;
        this.file.summary.stringsCount = res.hits.length;
      }
    } catch (err) {
      this.host.setError(err instanceof Error ? err.message : String(err));
    } finally {
      this.isStringsLoading = false;
      this.host.renderAll();
    }
  }

  private async handleExportGoZip(): Promise<void> {
    this.host.setBusy(true, 'Menyusun urutan tier prioritas Go…', 8);
    try {
      const sel = selectTieredGoFunctions(
        this.file.summary,
        this.file.disasmCache.keys(),
        DEFAULT_MAX_PRIORITY_FUNCS,
      );

      const allResults: import('../../core/types/elf').DisasmFunctionResult[] = [];
      const allStringsXref: import('../../core/types/elf').StringXref[] = [];
      const extraWarnings: string[] = [];
      if (sel.warning) extraWarnings.push(sel.warning);

      // Tier 1: MUST complete in full; expand instruction budget if needed
      const tier1Budget = Math.min(
        MAX_TIER1_SAFE_INSNS,
        Math.max(
          DEFAULT_MAX_PRIORITY_INSNS,
          sel.tier1.length * DEFAULT_MAX_TIER1_INSNS_PER_FUNC,
        ),
      );
      let tier1Insns = 0;
      let tier1Disassembled = 0;

      if (sel.tier1.length > 0) {
        this.host.updateProgress(
          `Disassembly Tier 1 (${sel.tier1.length} fungsi aplikasi/protokol)…`,
          18,
        );
        const r1 = await this.host.sendWorker({
          type: 'DISASM_BATCH',
          mode: 'go',
          requestId: this.host.nextReqId(),
          fileId: this.file.fileId,
          addresses: sel.tier1,
          maxInstructionsPerFunc: DEFAULT_MAX_TIER1_INSNS_PER_FUNC,
          maxTotalInstructions: tier1Budget,
        });
        if (r1.type === 'DISASM_BATCH_DONE') {
          tier1Disassembled = r1.results.length;
          for (const fn of r1.results) {
            this.file.disasmCache.set(fn.symbolAddress, fn);
            allResults.push(fn);
            tier1Insns += fn.insnCount;
          }
          for (const sx of r1.allStringsXref) allStringsXref.push(sx);
        }
      }

      const effectiveTotalBudget = Math.max(DEFAULT_MAX_PRIORITY_INSNS, tier1Insns);
      let remainingInsns = Math.max(0, effectiveTotalBudget - tier1Insns);
      let tierHitLimit: string | null = null;
      if (tier1Disassembled < sel.tier1Eligible) {
        tierHitLimit = 'tier1_safe_cap';
        extraWarnings.push(
          `Batas aman instruksi ${MAX_TIER1_SAFE_INSNS} tercapai pada Tier 1 (${tier1Disassembled}/${sel.tier1Eligible} fungsi selesai).`,
        );
      } else if (tier1Insns > DEFAULT_MAX_PRIORITY_INSNS) {
        tierHitLimit = 'tier1_budget_expanded';
        extraWarnings.push(
          `Anggaran instruksi diperluas dari ${DEFAULT_MAX_PRIORITY_INSNS} menjadi ${effectiveTotalBudget} agar seluruh Tier 1 (${tier1Disassembled}/${sel.tier1Eligible} fungsi) selesai.`,
        );
      }

      // Tier 2: protocol stdlib (net, net/http, http2, crypto/*)
      let tier2Insns = 0;
      let tier2Disassembled = 0;
      if (sel.tier2.length > 0 && remainingInsns > 64) {
        this.host.updateProgress(
          `Disassembly Tier 2 (${sel.tier2.length} fungsi stdlib protokol)…`,
          55,
        );
        const r2 = await this.host.sendWorker({
          type: 'DISASM_BATCH',
          mode: 'go',
          requestId: this.host.nextReqId(),
          fileId: this.file.fileId,
          addresses: sel.tier2,
          maxInstructionsPerFunc: DEFAULT_MAX_INSNS_PER_FUNC,
          maxTotalInstructions: remainingInsns,
        });
        if (r2.type === 'DISASM_BATCH_DONE') {
          tier2Disassembled = r2.results.length;
          for (const fn of r2.results) {
            this.file.disasmCache.set(fn.symbolAddress, fn);
            allResults.push(fn);
            tier2Insns += fn.insnCount;
          }
          for (const sx of r2.allStringsXref) allStringsXref.push(sx);
          remainingInsns = Math.max(0, remainingInsns - tier2Insns);
          if (tier2Disassembled < sel.tier2Eligible && remainingInsns <= 64) {
            tierHitLimit = 'tier2';
          }
        }
      } else if (sel.tier2Eligible > 0 && remainingInsns <= 64 && !tierHitLimit) {
        tierHitLimit = 'tier2';
      }

      // Tier 3: remaining functions (runtime, internal/*, sync/*, os/*, fmt, io)
      let tier3Insns = 0;
      let tier3Disassembled = 0;
      if (sel.tier3.length > 0 && remainingInsns > 64) {
        this.host.updateProgress(
          `Disassembly Tier 3 (${sel.tier3.length} fungsi sisa)…`,
          78,
        );
        const r3 = await this.host.sendWorker({
          type: 'DISASM_BATCH',
          mode: 'go',
          requestId: this.host.nextReqId(),
          fileId: this.file.fileId,
          addresses: sel.tier3,
          maxInstructionsPerFunc: DEFAULT_MAX_INSNS_PER_FUNC,
          maxTotalInstructions: remainingInsns,
        });
        if (r3.type === 'DISASM_BATCH_DONE') {
          tier3Disassembled = r3.results.length;
          for (const fn of r3.results) {
            this.file.disasmCache.set(fn.symbolAddress, fn);
            allResults.push(fn);
            tier3Insns += fn.insnCount;
          }
          for (const sx of r3.allStringsXref) allStringsXref.push(sx);
          remainingInsns = Math.max(0, remainingInsns - tier3Insns);
          if (tier3Disassembled < sel.tier3Eligible && remainingInsns <= 64) {
            tierHitLimit = 'tier3';
          }
        }
      } else if (sel.tier3Eligible > 0 && remainingInsns <= 64 && !tierHitLimit) {
        tierHitLimit = 'tier3';
      }

      const tierStats: GoDisasmTierStats = {
        tier1Eligible: sel.tier1Eligible,
        tier1Disassembled,
        tier1Truncated: Math.max(0, sel.tier1Eligible - tier1Disassembled),
        tier1Insns,
        tier2Eligible: sel.tier2Eligible,
        tier2Disassembled,
        tier2Truncated: Math.max(0, sel.tier2Eligible - tier2Disassembled),
        tier2Insns,
        tier3Eligible: sel.tier3Eligible,
        tier3Disassembled,
        tier3Truncated: Math.max(0, sel.tier3Eligible - tier3Disassembled),
        tier3Insns,
        totalBudgetInsns: effectiveTotalBudget,
        tierHitLimit,
      };

      if (tierHitLimit === 'tier2' || tierHitLimit === 'tier3') {
        extraWarnings.push(
          `Anggaran instruksi ${effectiveTotalBudget} tercapai pada ${tierHitLimit} (Tier 1: ${tier1Disassembled}/${sel.tier1Eligible}, Tier 2: ${tier2Disassembled}/${sel.tier2Eligible}, Tier 3: ${tier3Disassembled}/${sel.tier3Eligible}).`,
        );
      }

      this.host.updateProgress('Mengompresi goZip…', 95);
      const blob = await generateGoExportZip(
        this.file.summary,
        allResults,
        allStringsXref,
        extraWarnings,
        tierStats,
      );
      const safeBase = this.file.fileName.replace(/[^a-zA-Z0-9._-]+/g, '_');
      triggerDownloadBlob(blob, `${safeBase}_go_analysis.zip`);
    } catch (err) {
      this.host.setError(`Ekspor goZip gagal: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      this.host.setBusy(false);
    }
  }
}
