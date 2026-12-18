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
import { escapeHtml, formatBytes } from './format';
import {
  renderDisasmSheet,
  renderExportView,
  renderOverview,
  renderStringsView,
  renderSymbolizerView,
  renderSymbolsView,
  type SymbolizeHit,
} from './renderers';

type NavTab = 'overview' | 'symbols' | 'strings' | 'symbolize' | 'export';

interface PendingWaiter {
  resolve: (msg: WorkerResponse) => void;
  reject: (err: Error) => void;
}

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

const PAGE_STEP = 100;

export class ElfAnalyzerApp {
  private root: HTMLElement;
  private worker: Worker;
  private waiters = new Map<string, PendingWaiter>();
  private files = new Map<string, ActiveFileState>();
  private activeFileId: string | null = null;
  private activeTab: NavTab = 'overview';
  private disasmOpen = false;
  private disasmHint: UnifiedSymbol | null = null;
  private renderLimit = PAGE_STEP;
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

    this.render();
    this.bindGlobalDrop();
  }

  private nextReqId(): string {
    this.reqCounter++;
    return `req_${this.reqCounter}_${Date.now()}`;
  }

  private updateStatusDot(): void {
    const dot = document.getElementById('net-status-dot');
    const lbl = document.getElementById('net-status-label');
    if (dot) {
      dot.className = this.isOnline ? 'status-dot online' : 'status-dot offline';
    }
    if (lbl) {
      lbl.textContent = this.isOnline ? 'Offline-ready' : 'Offline';
    }
  }

  private disconnectObserver(): void {
    if (this.loadMoreObserver) {
      this.loadMoreObserver.disconnect();
      this.loadMoreObserver = null;
    }
  }

  private setupInfiniteScroll(scrollRoot: HTMLElement | null): void {
    this.disconnectObserver();
    if (this.activeTab !== 'symbols') return;
    const sentinel = document.getElementById('load-more-sentinel');
    if (!sentinel || !scrollRoot) return;

    this.loadMoreObserver = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          this.loadMoreItems(scrollRoot);
        }
      },
      {
        root: scrollRoot,
        rootMargin: '200px',
        threshold: 0.01,
      },
    );
    this.loadMoreObserver.observe(sentinel);
  }

  private loadMoreItems(scrollRoot?: HTMLElement | null): void {
    const file = this.getActiveFile();
    if (!file) return;
    const total = file.filter.crossFile && file.filter.query.trim()
      ? this.getCrossFileResults(file.filter.query).length
      : this.getFilteredSymbols(file).length;
    if (this.renderLimit >= total) return;

    const prevScroll = scrollRoot?.scrollTop ?? document.getElementById('app-main')?.scrollTop ?? 0;
    this.renderLimit += PAGE_STEP;
    this.render();
    const nextMain = document.getElementById('app-main');
    if (nextMain) nextMain.scrollTop = prevScroll;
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
    const bars = document.querySelectorAll<HTMLElement>('.progress-fill');
    bars.forEach((b) => {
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
        const requestId = this.nextReqId();
        const res = await this.sendWorker(
          {
            type: 'ANALYZE_FILE',
            requestId,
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
            filter: {
              query: '',
              pkg: '',
              source: '',
              crossFile: false,
            },
          });
          this.activeFileId = fileId;
          this.activeTab = 'overview';
          this.disasmOpen = false;
          this.renderLimit = PAGE_STEP;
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
      this.disasmOpen = false;
      this.renderLimit = PAGE_STEP;
    }
    this.render();
  }

  private getActiveFile(): ActiveFileState | null {
    if (!this.activeFileId) return null;
    return this.files.get(this.activeFileId) ?? null;
  }

  private async openFunctionDisasm(addr: number): Promise<void> {
    const file = this.getActiveFile();
    if (!file) return;

    const sym = file.summary.symbols.find((s) => s.address === addr) ?? null;
    if (sym) file.selectedSymbol = sym;
    this.disasmHint = sym;
    this.disasmOpen = true;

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
      this.disasmOpen = false;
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

      if (!match) {
        return {
          address: addr,
          symbol: null,
          offset: 0,
          stringsPreview: '',
        };
      }

      const cachedDis = file.disasmCache.get(match.address);
      const stringsPreview =
        cachedDis && cachedDis.stringsXref.length > 0
          ? cachedDis.stringsXref
              .slice(0, 2)
              .map((x) => `"${x.value.slice(0, 32)}"`)
              .join(', ')
          : '';

      return {
        address: addr,
        symbol: match,
        offset: addr - match.address,
        stringsPreview,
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

        const blob = await generateExportZip(
          file.summary,
          res.results,
          res.allStringsXref,
        );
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

  private renderBottomNav(): string {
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
        id: 'symbolize',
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
      <nav class="bottom-nav" aria-label="Navigasi utama">
        ${items
          .map(
            (item) => `<button class="nav-item ${this.activeTab === item.id ? 'active' : ''}" data-tab="${item.id}" type="button">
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
        (f) => `<div class="file-chip ${f.fileId === this.activeFileId ? 'active' : ''}" data-file-tab="${escapeHtml(f.fileId)}">
          <span class="file-chip-name mono">${escapeHtml(f.fileName)}</span>
          <button class="file-chip-close" data-close-file="${escapeHtml(f.fileId)}" aria-label="Tutup ${escapeHtml(f.fileName)}">×</button>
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
          <button class="btn-text" id="dismiss-err" type="button">Tutup</button>
        </div>`
      : '';

    let bodyHtml = '';
    if (!file) {
      bodyHtml = `
        <div class="empty-hero">
          <div class="hero-icon mono">ELF64</div>
          <h1>ELF ARM64 Analyzer</h1>
          <p class="muted small">Analisis biner Go <code>arm64-v8a</code> (10–50 MB) langsung di browser. 100% lokal, tanpa upload.</p>
          <label class="btn btn-primary file-btn">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>
            Pilih Berkas ELF
            <input id="file-picker" type="file" multiple hidden />
          </label>
          <div class="hero-meta">
            <span class="meta-chip">Offline PWA</span>
            <span class="meta-chip">Multi-file</span>
            <span class="meta-chip">Go 1.18–1.26</span>
          </div>
        </div>
      `;
    } else {
      const filteredSymbols = this.activeTab === 'symbols' ? this.getFilteredSymbols(file) : [];
      const crossResults =
        this.activeTab === 'symbols' && file.filter.crossFile
          ? this.getCrossFileResults(file.filter.query)
          : [];

      if (this.activeTab === 'overview') {
        bodyHtml = renderOverview(file);
      } else if (this.activeTab === 'symbols') {
        bodyHtml = renderSymbolsView(
          file,
          filteredSymbols,
          crossResults,
          this.renderLimit,
          this.files.size,
        );
      } else if (this.activeTab === 'strings') {
        bodyHtml = renderStringsView(
          file.stringHits,
          this.stringsQuery,
          this.isStringsLoading,
        );
      } else if (this.activeTab === 'symbolize') {
        bodyHtml = renderSymbolizerView(
          this.symbolizeInput,
          this.symbolizeHits,
          this.symbolizeSearched,
        );
      } else if (this.activeTab === 'export') {
        bodyHtml = renderExportView(
          file,
          this.isBusy,
          this.progressText,
          this.progressPct,
        );
      }
    }

    const sheetHtml =
      file && this.disasmOpen
        ? renderDisasmSheet(file.lastDisasm, this.isDisasmLoading, this.disasmHint)
        : '';

    this.root.innerHTML = `
      <div class="app-shell">
        <header class="app-topbar">
          <div class="topbar-left">
            <div class="app-badge mono">ELF</div>
            <div class="topbar-titles">
              <div class="app-title">ARM64 Analyzer</div>
              <div class="app-status">
                <span id="net-status-dot" class="status-dot ${this.isOnline ? 'online' : 'offline'}"></span>
                <span id="net-status-label">${this.isOnline ? 'Offline-ready' : 'Offline'}</span>
                ${file ? `<span class="active-file-dot">·</span><span class="active-file-label mono truncate">${escapeHtml(file.fileName)}</span>` : ''}
              </div>
            </div>
          </div>
          <div class="topbar-right">
            ${
              this.deferredInstallPrompt
                ? `<button id="pwa-install-btn" class="btn btn-ghost btn-xs" type="button">Pasang</button>`
                : ''
            }
            <label class="btn btn-primary btn-xs file-btn" aria-label="Tambah berkas ELF">
              <span>+ ELF</span>
              <input id="file-picker-top" type="file" multiple hidden />
            </label>
          </div>
        </header>

        ${tabsHtml ? `<div class="file-strip" role="tablist" aria-label="Berkas terbuka">${tabsHtml}</div>` : ''}
        ${progressHtml}
        ${errorHtml}

        <main id="app-main" class="app-main">
          <div class="main-inner">${bodyHtml}</div>
        </main>

        ${file ? this.renderBottomNav() : ''}
        ${sheetHtml}
      </div>
    `;

    this.bindEvents();
    this.setupInfiniteScroll(document.getElementById('app-main'));
  }

  private bindEvents(): void {
    const pickers = [
      document.getElementById('file-picker'),
      document.getElementById('file-picker-top'),
    ];
    for (const p of pickers) {
      if (p instanceof HTMLInputElement) {
        p.addEventListener('change', () => {
          if (p.files?.length) {
            void this.handleFiles(Array.from(p.files));
            p.value = '';
          }
        });
      }
    }

    document.getElementById('pwa-install-btn')?.addEventListener('click', async () => {
      if (!this.deferredInstallPrompt) return;
      await this.deferredInstallPrompt.prompt();
      this.deferredInstallPrompt = null;
      this.render();
    });

    document.getElementById('dismiss-err')?.addEventListener('click', () => {
      this.errorBanner = null;
      this.render();
    });

    document.getElementById('disasm-back-btn')?.addEventListener('click', () => {
      this.disasmOpen = false;
      this.render();
    });

    document.getElementById('export-zip-btn')?.addEventListener('click', () => {
      void this.handleExportZip();
    });

    this.root.querySelectorAll('[data-file-tab]').forEach((el) => {
      el.addEventListener('click', (e) => {
        if ((e.target as HTMLElement).closest('[data-close-file]')) return;
        const fid = (el as HTMLElement).dataset.fileTab;
        if (fid && this.files.has(fid)) {
          this.activeFileId = fid;
          this.disasmOpen = false;
          this.renderLimit = PAGE_STEP;
          this.render();
        }
      });
    });

    this.root.querySelectorAll('[data-close-file]').forEach((el) => {
      el.addEventListener('click', (e) => {
        e.stopPropagation();
        const fid = (el as HTMLElement).dataset.closeFile;
        if (fid) this.closeFile(fid);
      });
    });

    this.root.querySelectorAll('[data-tab]').forEach((el) => {
      el.addEventListener('click', () => {
        const tab = (el as HTMLElement).dataset.tab as NavTab | undefined;
        if (tab) {
          this.activeTab = tab;
          this.disasmOpen = false;
          this.render();
          const mainEl = document.getElementById('app-main');
          if (mainEl) mainEl.scrollTop = 0;
        }
      });
    });

    const file = this.getActiveFile();
    if (!file) return;

    this.root.querySelectorAll('[data-filter-jump]').forEach((el) => {
      el.addEventListener('click', () => {
        const src = (el as HTMLElement).dataset.filterJump ?? '';
        file.filter.source = src;
        this.activeTab = 'symbols';
        this.renderLimit = PAGE_STEP;
        this.render();
        const mainEl = document.getElementById('app-main');
        if (mainEl) mainEl.scrollTop = 0;
      });
    });

    this.root.querySelectorAll('[data-chip-source]').forEach((el) => {
      el.addEventListener('click', () => {
        const src = (el as HTMLElement).dataset.chipSource ?? '';
        file.filter.source = src;
        this.renderLimit = PAGE_STEP;
        this.render();
        const mainEl = document.getElementById('app-main');
        if (mainEl) mainEl.scrollTop = 0;
      });
    });

    this.root.querySelectorAll('[data-chip-pkg]').forEach((el) => {
      el.addEventListener('click', () => {
        const pkg = (el as HTMLElement).dataset.chipPkg ?? '';
        file.filter.pkg = pkg;
        file.selectedPkg = pkg || null;
        this.renderLimit = PAGE_STEP;
        this.render();
        const mainEl = document.getElementById('app-main');
        if (mainEl) mainEl.scrollTop = 0;
      });
    });

    document.getElementById('toggle-cross-btn')?.addEventListener('click', () => {
      file.filter.crossFile = !file.filter.crossFile;
      this.renderLimit = PAGE_STEP;
      this.render();
    });

    document.getElementById('reset-filters-btn')?.addEventListener('click', () => {
      file.filter.query = '';
      file.filter.pkg = '';
      file.filter.source = '';
      file.selectedPkg = null;
      this.renderLimit = PAGE_STEP;
      this.render();
    });

    document.getElementById('clear-search-btn')?.addEventListener('click', () => {
      file.filter.query = '';
      this.renderLimit = PAGE_STEP;
      this.render();
    });

    document.getElementById('load-more-btn')?.addEventListener('click', () => {
      this.loadMoreItems();
    });

    const searchInput = document.getElementById('search-input') as HTMLInputElement | null;
    if (searchInput) {
      let timer: number | undefined;
      searchInput.addEventListener('input', () => {
        file.filter.query = searchInput.value;
        this.renderLimit = PAGE_STEP;
        window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          this.render();
          const refreshed = document.getElementById('search-input') as HTMLInputElement | null;
          if (refreshed) {
            refreshed.focus();
            const len = refreshed.value.length;
            refreshed.setSelectionRange(len, len);
          }
        }, 120);
      });
    }

    this.root.querySelectorAll('[data-open-addr]').forEach((el) => {
      el.addEventListener('click', () => {
        const raw = (el as HTMLElement).dataset.openAddr;
        if (raw) void this.openFunctionDisasm(Number(raw));
      });
    });

    this.root.querySelectorAll('[data-jump-file]').forEach((el) => {
      el.addEventListener('click', () => {
        const fid = (el as HTMLElement).dataset.jumpFile;
        const addr = Number((el as HTMLElement).dataset.jumpAddr);
        if (fid && this.files.has(fid)) {
          this.activeFileId = fid;
          void this.openFunctionDisasm(addr);
        }
      });
    });

    const strInput = document.getElementById('strings-search-input') as HTMLInputElement | null;
    document.getElementById('strings-search-btn')?.addEventListener('click', () => {
      void this.runStringSearch(strInput?.value ?? '');
    });
    strInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') void this.runStringSearch(strInput.value);
    });

    const symInput = document.getElementById('symbolize-input') as HTMLTextAreaElement | null;
    document.getElementById('symbolize-btn')?.addEventListener('click', () => {
      this.runSymbolize(symInput?.value ?? '');
    });
  }
}
