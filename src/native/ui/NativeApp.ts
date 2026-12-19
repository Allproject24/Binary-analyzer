import type {
  CrossFileSearchResult,
  SymbolizeHit,
  UnifiedSymbol,
} from '../../core/types/elf';
import type { WorkerRequest, WorkerResponse } from '../../core/types/worker';
import { formatNumber } from '../../core/ui/format';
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
import type { NativeActiveFileState, NativeAnalysisSummary, NativeTab } from '../types';
import { generateNativeExportZip } from '../export/nativeZip';
import {
  buildNativeModeBadge,
  renderNativeExportView,
  renderNativeImpExpView,
  renderNativeOverview,
  renderNativeStringsView,
  renderNativeSymbolsShell,
  symbolMatchesCategory,
} from './renderers';

const BATCH_SIZE = 60;

export interface NativeAppHost {
  sendWorker: (
    req: WorkerRequest,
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

const NATIVE_TABS: TabBarItem[] = [
  {
    id: 'overview',
    label: 'Ringkasan',
    icon: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  },
  {
    id: 'impexp',
    label: 'Impor/Ekspor',
    icon: '<path d="M7 10l5 5 5-5"/><path d="M12 15V3"/><path d="M5 20h14"/>',
  },
  {
    id: 'symbols',
    label: 'Simbol',
    icon: '<path d="M4 6h16M4 12h16M4 18h10"/>',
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

export class NativeApp {
  readonly mode = 'native' as const;
  readonly file: NativeActiveFileState;
  private activeTab: NativeTab = 'overview';
  private detailOpen = false;
  private detailHint: UnifiedSymbol | null = null;
  private loadedItems: Array<UnifiedSymbol | CrossFileSearchResult> = [];
  private renderedCount = 0;
  private isDisasmLoading = false;
  private isStringsLoading = false;
  private stringsQuery = '';
  private selectedCategory = '';
  private symbolizeInput = '';
  private symbolizeHits: SymbolizeHit[] = [];
  private symbolizeSearched = false;
  private loadMoreObserver: IntersectionObserver | null = null;
  private searchTimer: number | undefined;

  constructor(
    fileId: string,
    fileName: string,
    summary: NativeAnalysisSummary,
    private readonly host: NativeAppHost,
  ) {
    this.file = {
      fileId,
      fileName,
      summary,
      selectedSymbol: summary.symbols[0] ?? null,
      lastDisasm: null,
      disasmCache: new Map(),
      stringHits: [],
      filter: { query: '', pkg: '', source: '', crossFile: false },
    };
  }

  getBadgeLabel(): string {
    return buildNativeModeBadge(this.file);
  }

  getBadgeClass(): string {
    return 'mode-badge-readonly mode-badge-native';
  }

  renderBottomNav(): string {
    return renderTabBar(NATIVE_TABS, this.activeTab, true);
  }

  renderBody(isBusy: boolean, progressText: string, progressPct: number): string {
    if (this.activeTab === 'overview') {
      return renderNativeOverview(this.file);
    }
    if (this.activeTab === 'impexp') {
      return renderNativeImpExpView(this.file, this.selectedCategory);
    }
    if (this.activeTab === 'symbols') {
      this.loadedItems =
        this.file.filter.crossFile && this.file.filter.query.trim()
          ? this.host.getCrossFileResults(this.file.filter.query)
          : this.getFilteredSymbols();
      this.renderedCount = 0;
      return renderNativeSymbolsShell(
        this.file,
        this.loadedItems.length,
        0,
        this.host.getFileCount(),
        this.selectedCategory,
      );
    }
    if (this.activeTab === 'strings') {
      return renderNativeStringsView(
        this.file.stringHits,
        this.stringsQuery,
        this.isStringsLoading,
      );
    }
    if (this.activeTab === 'log') {
      return renderLogView(
        this.symbolizeInput,
        this.symbolizeHits,
        this.symbolizeSearched,
        'pc=0x00024a10\nJava_com_example_Init+0x28\n0x000310f4',
      );
    }
    return renderNativeExportView(this.file, isBusy, progressText, progressPct);
  }

  renderDetail(): string {
    if (!this.detailOpen) return '';
    return renderDetailView(
      this.file.lastDisasm,
      this.isDisasmLoading,
      this.detailHint,
      'dynsym',
    );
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
        mode: 'native',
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
      case 'nav-tab': {
        const tab = el.dataset.tab as NativeTab | undefined;
        if (tab) {
          this.activeTab = tab;
          this.detailOpen = false;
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
      case 'chip-category': {
        const cat = el.dataset.category ?? '';
        this.selectedCategory = this.selectedCategory === cat ? '' : cat;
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
      case 'reset-filters': {
        this.file.filter.query = '';
        this.file.filter.source = '';
        this.selectedCategory = '';
        this.host.renderAll();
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
        void this.handleExportNativeZip();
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
    const srcFilter = this.file.filter.source;
    const qHex = q.replace(/^0x/, '');

    return this.file.summary.symbols.filter((s) => {
      if (srcFilter && s.source !== srcFilter) return false;
      if (this.selectedCategory && !symbolMatchesCategory(s.funcName, this.selectedCategory)) return false;
      if (!q) return true;
      if (s.fullName.toLowerCase().includes(q)) return true;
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
      listEl.innerHTML = `<div class="center-state">Tidak ada simbol native yang cocok dengan filter.</div>`;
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
        this.file.filter.source || this.file.filter.query || this.selectedCategory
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
        mode: 'native',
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

  private async handleExportNativeZip(): Promise<void> {
    this.host.setBusy(true, 'Menyiapkan disassembly native batch…', 10);
    try {
      const addrSet = new Set<number>(this.file.disasmCache.keys());
      for (const s of this.file.summary.symbols) {
        if (addrSet.size >= 100) break;
        if ((s.source === 'dynsym' || s.source === 'symtab') && s.size >= 16) {
          addrSet.add(s.address);
        }
      }
      if (addrSet.size === 0) {
        for (const s of this.file.summary.symbols.slice(0, 60)) {
          addrSet.add(s.address);
        }
      }

      const res = await this.host.sendWorker({
        type: 'DISASM_BATCH',
        mode: 'native',
        requestId: this.host.nextReqId(),
        fileId: this.file.fileId,
        addresses: Array.from(addrSet),
        maxInstructionsPerFunc: 200,
        maxTotalInstructions: 16000,
      });

      if (res.type === 'DISASM_BATCH_DONE') {
        this.host.updateProgress('Mengompresi nativeZip…', 95);
        const blob = await generateNativeExportZip(this.file.summary, res.results);
        const safeBase = this.file.fileName.replace(/[^a-zA-Z0-9._-]+/g, '_');
        triggerDownloadBlob(blob, `${safeBase}_native_analysis.zip`);
      }
    } catch (err) {
      this.host.setError(`Ekspor nativeZip gagal: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      this.host.setBusy(false);
    }
  }
}
