import type {
  CrossFileSearchResult,
  UnifiedSymbol,
} from '../types/elf';
import type {
  ActiveFileState,
  WorkerRequest,
  WorkerResponse,
} from '../types/worker';
import { generateExportZip, triggerDownloadBlob } from '../export/exporter';
import { escapeHtml, formatBytes, formatNumber } from './format';
import {
  createSymbolRowElement,
  getSymbolDisplayData,
  DEPS_PAGE,
  renderDepRows,
  renderDepsFooter,
  renderDetailView,
  renderExportView,
  renderLogView,
  renderOverview,
  renderStringsView,
  renderSymbolsShell,
  type SymbolizeHit,
} from './renderers';

type NavTab = 'overview' | 'symbols' | 'strings' | 'log' | 'export';

interface PendingWaiter {
  resolve: (msg: WorkerResponse) => void;
  reject: (err: Error) => void;
}

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

const BATCH_SIZE = 60;

export class ElfAnalyzerApp {
  private root: HTMLElement;
  private worker: Worker;
  private waiters = new Map<string, PendingWaiter>();
  private files = new Map<string, ActiveFileState>();
  private activeFileId: string | null = null;
  private activeTab: NavTab = 'overview';
  private detailOpen = false;
  private detailHint: UnifiedSymbol | null = null;
  private loadedItems: Array<UnifiedSymbol | CrossFileSearchResult> = [];
  private renderedCount = 0;
  private progressText = '';
  private progressPct = 0;
  private isBusy = false;
  private isDisasmLoading = false;
  private isStringsLoading = false;
  private stringsQuery = '';
  private symbolizeInput = '';
  private symbolizeHits: SymbolizeHit[] = [];
  private symbolizeSearched = false;
  private errorBanner: string | null = null;
  private reqCounter = 0;
  private isOnline = navigator.onLine;
  private deferredInstallPrompt: BeforeInstallPromptEvent | null = null;
  private loadMoreObserver: IntersectionObserver | null = null;
  private searchTimer: number | undefined;

  constructor(root: HTMLElement) {
    this.root = root;
    this.worker = new Worker(
      new URL('../workers/analyzer.worker.ts', import.meta.url),
      { type: 'module' },
    );
    this.worker.addEventListener('message', (ev: MessageEvent<WorkerResponse>) =>
      this.handleWorkerMessage(ev.data),
    );
    this.worker.addEventListener('error', (ev) => {
      this.errorBanner = `Worker error: ${ev.message}`;
      this.isBusy = false;
      this.render();
    });

    window.addEventListener('online', () => {
      this.isOnline = true;
      this.updateStatusDot();
    });
    window.addEventListener('offline', () => {
      this.isOnline = false;
      this.updateStatusDot();
    });
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      this.deferredInstallPrompt = e as BeforeInstallPromptEvent;
      this.render();
    });
    window.addEventListener('appinstalled', () => {
      this.deferredInstallPrompt = null;
      this.render();
    });

    this.bindDelegatedEvents();
    this.bindGlobalDrop();
    this.render();
  }

  private nextReqId(): string {
    this.reqCounter++;
    return `req_${this.reqCounter}_${Date.now()}`;
  }

  private updateStatusDot(): void {
    const dot = document.getElementById('net-status-dot');
    const lbl = document.getElementById('net-status-label');
    if (dot) dot.className = this.isOnline ? 'status-dot online' : 'status-dot offline';
    if (lbl) {
      const file = this.getActiveFile();
      const base = this.isOnline ? 'Offline siap' : 'Offline';
      lbl.textContent = file ? `${base} · ${file.fileName}` : base;
    }
  }

  private disconnectObserver(): void {
    if (this.loadMoreObserver) {
      this.loadMoreObserver.disconnect();
      this.loadMoreObserver = null;
    }
  }

  private appendSymbolBatch(): void {
    const listEl = document.getElementById('symbols-list');
    const file = this.getActiveFile();
    if (!listEl || !file) return;

    const total = this.loadedItems.length;
    if (total === 0) {
      listEl.innerHTML = `<div class="center-state">Tidak ada simbol yang cocok dengan filter.</div>`;
      this.updateSymbolsFooter(0, 0);
      return;
    }

    const start = this.renderedCount;
    const end = Math.min(total, start + BATCH_SIZE);
    if (start >= end) return;

    const frag = document.createDocumentFragment();
    for (let i = start; i < end; i++) {
      const { sym, fileId, fileName } = getSymbolDisplayData(this.loadedItems[i]);
      const isSelected = file.selectedSymbol?.address === sym.address && !fileId;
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
      if (shown >= total) {
        btn.remove();
      } else {
        const rem = total - shown;
        btn.textContent = `Muat lebih banyak (+${Math.min(BATCH_SIZE, rem)})`;
      }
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

  private bindDelegatedEvents(): void {
    this.root.addEventListener('click', (e) => {
      const target = e.target as HTMLElement;

      // Close chip button takes precedence over tab select
      const closeBtn = target.closest<HTMLElement>('[data-action="close-file"]');
      if (closeBtn) {
        e.stopPropagation();
        const fid = closeBtn.dataset.fileId;
        if (fid) this.closeFile(fid);
        return;
      }

      const actionEl = target.closest<HTMLElement>('[data-action]');
      if (!actionEl) return;

      const action = actionEl.dataset.action;
      const file = this.getActiveFile();

      switch (action) {
        case 'select-file': {
          const fid = actionEl.dataset.fileId;
          if (fid && this.files.has(fid)) {
            this.activeFileId = fid;
            this.detailOpen = false;
            this.render();
          }
          break;
        }
        case 'nav-tab': {
          const tab = actionEl.dataset.tab as NavTab | undefined;
          if (tab) {
            this.activeTab = tab;
            this.detailOpen = false;
            this.render();
            const scroller = document.getElementById('main-scroll');
            if (scroller) scroller.scrollTop = 0;
          }
          break;
        }
        case 'dismiss-error': {
          this.errorBanner = null;
          this.render();
          break;
        }
        case 'install-pwa': {
          if (this.deferredInstallPrompt) {
            void this.deferredInstallPrompt.prompt().then(() => {
              this.deferredInstallPrompt = null;
              this.render();
            });
          }
          break;
        }
        case 'filter-jump': {
          if (!file) return;
          file.filter.source = actionEl.dataset.source ?? '';
          this.activeTab = 'symbols';
          this.render();
          const scroller = document.getElementById('main-scroll');
          if (scroller) scroller.scrollTop = 0;
          break;
        }
        case 'chip-source': {
          if (!file) return;
          file.filter.source = actionEl.dataset.source ?? '';
          this.render();
          const scroller = document.getElementById('main-scroll');
          if (scroller) scroller.scrollTop = 0;
          break;
        }
        case 'chip-pkg': {
          if (!file) return;
          const pkg = actionEl.dataset.pkg ?? '';
          file.filter.pkg = pkg;
          file.selectedPkg = pkg || null;
          this.render();
          const scroller = document.getElementById('main-scroll');
          if (scroller) scroller.scrollTop = 0;
          break;
        }
        case 'toggle-cross': {
          if (!file) return;
          file.filter.crossFile = !file.filter.crossFile;
          this.render();
          break;
        }
        case 'clear-search': {
          if (!file) return;
          file.filter.query = '';
          this.render();
          break;
        }
        case 'reset-filters': {
          if (!file) return;
          file.filter.query = '';
          file.filter.pkg = '';
          file.filter.source = '';
          file.selectedPkg = null;
          this.render();
          break;
        }
        case 'more-deps':
        case 'all-deps': {
          if (!file) return;
          const deps = file.summary.buildInfo.modules.filter((m) => m.kind === 'dep');
          const cur = Math.min(deps.length, file.depsShown ?? DEPS_PAGE);
          const next = action === 'all-deps' ? deps.length : Math.min(deps.length, cur + DEPS_PAGE);
          file.depsShown = next;
          // Append in place so the scroll position stays where it is.
          document.getElementById('deps-list')?.insertAdjacentHTML('beforeend', renderDepRows(deps, cur, next));
          const footer = document.getElementById('deps-footer');
          if (footer) footer.outerHTML = renderDepsFooter(next, deps.length);
          break;
        }
        case 'load-more': {
          this.appendSymbolBatch();
          if (this.renderedCount >= this.loadedItems.length) {
            this.disconnectObserver();
          }
          break;
        }
        case 'open-disasm': {
          const addr = Number(actionEl.dataset.addr);
          if (Number.isFinite(addr)) void this.openFunctionDetail(addr);
          break;
        }
        case 'jump-file': {
          const fid = actionEl.dataset.fileId;
          const addr = Number(actionEl.dataset.addr);
          if (fid && this.files.has(fid) && Number.isFinite(addr)) {
            this.activeFileId = fid;
            void this.openFunctionDetail(addr);
          }
          break;
        }
        case 'close-detail': {
          this.detailOpen = false;
          this.render();
          break;
        }
        case 'search-strings': {
          const input = document.getElementById('strings-search-input') as HTMLInputElement | null;
          void this.runStringSearch(input?.value ?? '');
          break;
        }
        case 'run-symbolize': {
          const ta = document.getElementById('symbolize-input') as HTMLTextAreaElement | null;
          this.runSymbolize(ta?.value ?? '');
          break;
        }
        case 'clear-symbolize': {
          this.symbolizeInput = '';
          this.symbolizeHits = [];
          this.symbolizeSearched = false;
          this.render();
          break;
        }
        case 'export-zip': {
          void this.handleExportZip();
          break;
        }
      }
    });

    this.root.addEventListener('change', (e) => {
      const target = e.target as HTMLElement;
      if (target instanceof HTMLInputElement && target.type === 'file') {
        if (target.files?.length) {
          void this.handleFiles(Array.from(target.files));
          target.value = '';
        }
      }
    });

    this.root.addEventListener('input', (e) => {
      const target = e.target as HTMLElement;
      const file = this.getActiveFile();
      if (target.id === 'search-input' && target instanceof HTMLInputElement && file) {
        file.filter.query = target.value;
        window.clearTimeout(this.searchTimer);
        this.searchTimer = window.setTimeout(() => {
          this.refreshSymbolsListOnly();
        }, 120);
      }
    });

    this.root.addEventListener('keydown', (e) => {
      const target = e.target as HTMLElement;
      if (e.key === 'Enter' && target.id === 'strings-search-input' && target instanceof HTMLInputElement) {
        void this.runStringSearch(target.value);
      }
    });
  }

  private refreshSymbolsListOnly(): void {
    const file = this.getActiveFile();
    if (!file || this.activeTab !== 'symbols') return;
    const listEl = document.getElementById('symbols-list');
    if (!listEl) {
      this.render();
      return;
    }

    this.loadedItems =
      file.filter.crossFile && file.filter.query.trim()
        ? this.getCrossFileResults(file.filter.query)
        : this.getFilteredSymbols(file);
    this.renderedCount = 0;
    listEl.innerHTML = '';

    const status = this.root.querySelector('.list-status');
    if (status) {
      const showCross = file.filter.crossFile && file.filter.query.trim().length > 0;
      status.innerHTML = `<span><strong>${formatNumber(this.loadedItems.length)}</strong> ${showCross ? 'hasil lintas file' : 'simbol cocok'}</span>${
        file.filter.pkg || file.filter.source || file.filter.query
          ? `<button type="button" class="btn-link" data-action="reset-filters">Reset</button>`
          : `<span>Tap untuk detail</span>`
      }`;
    }

    const footer = document.getElementById('symbols-footer');
    if (footer) {
      footer.innerHTML = `<div id="symbols-footer-text" class="list-footer-text">Menampilkan 0 dari ${formatNumber(this.loadedItems.length)} simbol</div>${
        this.loadedItems.length > BATCH_SIZE
          ? `<button type="button" id="load-more-btn" class="btn btn-secondary btn-block" data-action="load-more">Muat lebih banyak (+60)</button>`
          : ''
      }`;
    }

    this.appendSymbolBatch();
    this.setupInfiniteScroll();
  }

  private sendWorker(req: WorkerRequest, transfer?: Transferable[]): Promise<WorkerResponse> {
    return new Promise((resolve, reject) => {
      this.waiters.set(req.requestId, { resolve, reject });
      if (transfer && transfer.length > 0) {
        this.worker.postMessage(req, transfer);
      } else {
        this.worker.postMessage(req);
      }
    });
  }

  private handleWorkerMessage(msg: WorkerResponse): void {
    if (msg.type === 'PROGRESS') {
      this.progressText = msg.stage;
      this.progressPct = msg.percent;
      this.updateProgressDom();
      return;
    }

    const waiter = this.waiters.get(msg.requestId);
    if (!waiter) return;
    this.waiters.delete(msg.requestId);

    if (msg.type === 'ERROR') {
      waiter.reject(new Error(msg.error));
    } else {
      waiter.resolve(msg);
    }
  }

  private updateProgressDom(): void {
    document.querySelectorAll<HTMLElement>('.progress-fill').forEach((b) => {
      b.style.width = `${this.progressPct}%`;
    });
    const txt = document.getElementById('progress-text');
    if (txt) txt.textContent = this.progressText;
    const pct = document.getElementById('progress-pct');
    if (pct) pct.textContent = `${this.progressPct}%`;
  }

  private bindGlobalDrop(): void {
    window.addEventListener('dragover', (e) => {
      e.preventDefault();
      this.root.classList.add('drag-over');
    });
    window.addEventListener('dragleave', (e) => {
      if (e.target === document.body || e.target === this.root) {
        this.root.classList.remove('drag-over');
      }
    });
    window.addEventListener('drop', (e) => {
      e.preventDefault();
      this.root.classList.remove('drag-over');
      if (e.dataTransfer?.files?.length) {
        void this.handleFiles(Array.from(e.dataTransfer.files));
      }
    });
  }

  private async handleFiles(fileList: File[]): Promise<void> {
    this.errorBanner = null;
    for (const file of fileList) {
      this.isBusy = true;
      this.progressPct = 5;
      this.progressText = `Membaca ${file.name} (${formatBytes(file.size)})…`;
      this.render();

      try {
        const buffer = await file.arrayBuffer();
        const fileId = `f_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
        const res = await this.sendWorker(
          {
            type: 'ANALYZE_FILE',
            requestId: this.nextReqId(),
            fileId,
            fileName: file.name,
            buffer,
          },
          [buffer],
        );

        if (res.type === 'ANALYZE_DONE') {
          this.files.set(fileId, {
            fileId,
            fileName: file.name,
            summary: res.summary,
            selectedPkg: null,
            selectedSymbol: res.summary.symbols[0] ?? null,
            lastDisasm: null,
            disasmCache: new Map(),
            stringHits: [],
            filter: { query: '', pkg: '', source: '', crossFile: false },
          });
          this.activeFileId = fileId;
          this.activeTab = 'overview';
          this.detailOpen = false;
        }
      } catch (err) {
        this.errorBanner = `Gagal menganalisis "${file.name}": ${err instanceof Error ? err.message : String(err)}`;
      } finally {
        this.isBusy = false;
        this.render();
      }
    }
  }

  private closeFile(fileId: string): void {
    this.files.delete(fileId);
    void this.worker.postMessage({
      type: 'UNLOAD_FILE',
      requestId: this.nextReqId(),
      fileId,
    } satisfies WorkerRequest);

    if (this.activeFileId === fileId) {
      const next = this.files.keys().next().value as string | undefined;
      this.activeFileId = next ?? null;
      this.detailOpen = false;
    }
    this.render();
  }

  private getActiveFile(): ActiveFileState | null {
    if (!this.activeFileId) return null;
    return this.files.get(this.activeFileId) ?? null;
  }

  private async openFunctionDetail(addr: number): Promise<void> {
    const file = this.getActiveFile();
    if (!file) return;

    const sym = file.summary.symbols.find((s) => s.address === addr) ?? null;
    if (sym) file.selectedSymbol = sym;
    this.detailHint = sym;
    this.detailOpen = true;

    const cached = file.disasmCache.get(addr);
    if (cached) {
      file.lastDisasm = cached;
      this.isDisasmLoading = false;
      this.render();
      return;
    }

    this.isDisasmLoading = true;
    this.render();
    try {
      const res = await this.sendWorker({
        type: 'DISASM_FUNCTION',
        requestId: this.nextReqId(),
        fileId: file.fileId,
        symbolAddress: addr,
        maxInstructions: 2000,
      });
      if (res.type === 'DISASM_DONE') {
        file.disasmCache.set(addr, res.result);
        file.lastDisasm = res.result;
        file.summary.disasmEngine = res.result.engine;
      }
    } catch (err) {
      this.errorBanner = err instanceof Error ? err.message : String(err);
      this.detailOpen = false;
    } finally {
      this.isDisasmLoading = false;
      this.render();
    }
  }

  private async runStringSearch(query: string): Promise<void> {
    const file = this.getActiveFile();
    if (!file) return;
    this.stringsQuery = query;
    this.isStringsLoading = true;
    this.render();
    try {
      const res = await this.sendWorker({
        type: 'INDEX_STRINGS',
        requestId: this.nextReqId(),
        fileId: file.fileId,
        query,
        limit: 400,
      });
      if (res.type === 'STRINGS_INDEX_DONE') {
        file.stringHits = res.hits;
        file.summary.stringsCount = res.hits.length;
      }
    } catch (err) {
      this.errorBanner = err instanceof Error ? err.message : String(err);
    } finally {
      this.isStringsLoading = false;
      this.render();
    }
  }

  private runSymbolize(text: string): void {
    const file = this.getActiveFile();
    if (!file) return;
    this.symbolizeInput = text;
    this.symbolizeSearched = true;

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

    const syms = file.summary.symbols;
    this.symbolizeHits = foundAddrs.map((addr) => {
      let lo = 0;
      let hi = syms.length - 1;
      let match: UnifiedSymbol | null = null;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        const s = syms[mid];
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

    this.render();
  }

  private async handleExportZip(): Promise<void> {
    const file = this.getActiveFile();
    if (!file) return;

    this.isBusy = true;
    this.progressPct = 10;
    this.progressText = 'Menyiapkan disassembly batch…';
    this.render();

    try {
      const addrSet = new Set<number>(file.disasmCache.keys());
      for (const s of file.summary.symbols) {
        if (addrSet.size >= 100) break;
        if (s.source === 'gopclntab' && s.size >= 16) {
          addrSet.add(s.address);
        }
      }
      if (addrSet.size === 0) {
        for (const s of file.summary.symbols.slice(0, 60)) {
          addrSet.add(s.address);
        }
      }

      const res = await this.sendWorker({
        type: 'DISASM_BATCH',
        requestId: this.nextReqId(),
        fileId: file.fileId,
        addresses: Array.from(addrSet),
        maxInstructionsPerFunc: 200,
        maxTotalInstructions: 16000,
      });

      if (res.type === 'DISASM_BATCH_DONE') {
        this.progressPct = 95;
        this.progressText = 'Mengompresi ZIP…';
        this.updateProgressDom();

        const blob = await generateExportZip(file.summary, res.results, res.allStringsXref);
        const safeBase = file.fileName.replace(/[^a-zA-Z0-9._-]+/g, '_');
        triggerDownloadBlob(blob, `${safeBase}_analysis.zip`);
      }
    } catch (err) {
      this.errorBanner = `Ekspor ZIP gagal: ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      this.isBusy = false;
      this.render();
    }
  }

  private getFilteredSymbols(file: ActiveFileState): UnifiedSymbol[] {
    const q = file.filter.query.trim().toLowerCase();
    const pkgFilter = file.filter.pkg;
    const srcFilter = file.filter.source;
    const qHex = q.replace(/^0x/, '');

    return file.summary.symbols.filter((s) => {
      if (pkgFilter && s.pkgName !== pkgFilter) return false;
      if (srcFilter && s.source !== srcFilter) return false;
      if (!q) return true;
      if (s.fullName.toLowerCase().includes(q)) return true;
      if (s.pkgName.toLowerCase().includes(q)) return true;
      if (s.sourceFile && s.sourceFile.toLowerCase().includes(q)) return true;
      if (s.address.toString(16).includes(qHex)) return true;
      const cached = file.disasmCache.get(s.address);
      if (cached && cached.stringsXref.some((sx) => sx.value.toLowerCase().includes(q))) {
        return true;
      }
      return false;
    });
  }

  private getCrossFileResults(query: string): CrossFileSearchResult[] {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    const qHex = q.replace(/^0x/, '');
    const results: CrossFileSearchResult[] = [];
    for (const file of this.files.values()) {
      for (const s of file.summary.symbols) {
        if (
          s.fullName.toLowerCase().includes(q) ||
          s.pkgName.toLowerCase().includes(q) ||
          s.address.toString(16).includes(qHex)
        ) {
          results.push({
            fileId: file.fileId,
            fileName: file.fileName,
            symbol: s,
            matchType: s.pkgName.toLowerCase().includes(q)
              ? 'pkg'
              : s.address.toString(16).includes(qHex)
                ? 'address'
                : 'name',
          });
          if (results.length >= 500) return results;
        }
      }
    }
    return results;
  }

  private renderBottomNav(hasFile: boolean): string {
    const items: Array<{ id: NavTab; label: string; icon: string }> = [
      {
        id: 'overview',
        label: 'Ringkasan',
        icon: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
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

    return `
      <nav class="bottom-nav${hasFile ? '' : ' is-idle'}" aria-label="Navigasi utama">
        ${items
          .map(
            (item) => `<button type="button" class="nav-item${this.activeTab === item.id ? ' active' : ''}" data-action="nav-tab" data-tab="${item.id}"${hasFile ? '' : ' disabled'}>
              <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${item.icon}</svg>
              <span>${item.label}</span>
            </button>`,
          )
          .join('')}
      </nav>
    `;
  }

  private render(): void {
    this.disconnectObserver();
    const file = this.getActiveFile();

    const tabsHtml = Array.from(this.files.values())
      .map(
        (f) => `<div class="file-chip${f.fileId === this.activeFileId ? ' active' : ''}" data-action="select-file" data-file-id="${escapeHtml(f.fileId)}">
          <span class="file-chip-name mono">${escapeHtml(f.fileName)}</span>
          <button type="button" class="file-chip-close" data-action="close-file" data-file-id="${escapeHtml(f.fileId)}" aria-label="Tutup ${escapeHtml(f.fileName)}">×</button>
        </div>`,
      )
      .join('');

    const progressHtml =
      this.isBusy && this.activeTab !== 'export'
        ? `<div class="progress-banner">
            <div class="progress-meta"><span id="progress-text">${escapeHtml(this.progressText)}</span><span id="progress-pct">${this.progressPct}%</span></div>
            <div class="progress-track"><div class="progress-fill" style="width:${this.progressPct}%"></div></div>
          </div>`
        : '';

    const errorHtml = this.errorBanner
      ? `<div class="alert alert-error">
          <span>${escapeHtml(this.errorBanner)}</span>
          <button type="button" class="btn-link" data-action="dismiss-error">Tutup</button>
        </div>`
      : '';

    let bodyHtml = '';
    if (!file) {
      bodyHtml = `
        <div class="empty-hero">
          <div class="hero-icon mono">ELF64</div>
          <h1>ELF ARM64 Analyzer</h1>
          <p class="muted small">Analisis biner Go <code>arm64-v8a</code> (10–50 MB) langsung di browser. 100% lokal, tanpa upload.</p>
          <label class="btn btn-primary btn-h44 file-btn">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>
            Pilih Berkas ELF
            <input type="file" multiple hidden />
          </label>
          <div class="hero-meta">
            <span class="meta-pill">Offline PWA</span>
            <span class="meta-pill">Multi-file</span>
            <span class="meta-pill">Go 1.18–1.26</span>
          </div>
        </div>
      `;
    } else if (this.activeTab === 'overview') {
      bodyHtml = renderOverview(file);
    } else if (this.activeTab === 'symbols') {
      this.loadedItems =
        file.filter.crossFile && file.filter.query.trim()
          ? this.getCrossFileResults(file.filter.query)
          : this.getFilteredSymbols(file);
      this.renderedCount = 0;
      bodyHtml = renderSymbolsShell(file, this.loadedItems.length, 0, this.files.size);
    } else if (this.activeTab === 'strings') {
      bodyHtml = renderStringsView(file.stringHits, this.stringsQuery, this.isStringsLoading);
    } else if (this.activeTab === 'log') {
      bodyHtml = renderLogView(this.symbolizeInput, this.symbolizeHits, this.symbolizeSearched);
    } else if (this.activeTab === 'export') {
      bodyHtml = renderExportView(file, this.isBusy, this.progressText, this.progressPct);
    }

    const detailHtml =
      file && this.detailOpen
        ? renderDetailView(file.lastDisasm, this.isDisasmLoading, this.detailHint)
        : '';

    const statusText = `${this.isOnline ? 'Offline siap' : 'Offline'}${file ? ` · ${file.fileName}` : ''}`;

    this.root.innerHTML = `
      <div class="app-shell">
        <header class="topbar">
          <div class="topbar-left">
            <div class="app-badge mono">ELF</div>
            <div class="topbar-titles">
              <div class="app-title">ARM64 Analyzer</div>
              <div class="app-subtitle truncate">
                <span id="net-status-dot" class="status-dot ${this.isOnline ? 'online' : 'offline'}"></span>
                <span id="net-status-label">${escapeHtml(statusText)}</span>
              </div>
            </div>
          </div>
          <div class="topbar-right">
            ${
              this.deferredInstallPrompt
                ? `<button type="button" class="btn btn-ghost btn-topbar" data-action="install-pwa">Pasang</button>`
                : ''
            }
            <label class="btn btn-primary btn-topbar file-btn" aria-label="Tambah berkas ELF">
              + ELF
              <input type="file" multiple hidden />
            </label>
          </div>
        </header>

        ${tabsHtml ? `<div class="file-strip" role="tablist" aria-label="Berkas terbuka">${tabsHtml}</div>` : ''}
        ${progressHtml}
        ${errorHtml}

        <main id="main-scroll" class="main-scroll">
          <div class="main-inner">${bodyHtml}</div>
        </main>

        ${this.renderBottomNav(Boolean(file))}
        ${detailHtml}
      </div>
    `;

    if (file && this.activeTab === 'symbols') {
      this.appendSymbolBatch();
      this.setupInfiniteScroll();
    }
  }
}
