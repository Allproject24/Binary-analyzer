import type {
  CrossFileSearchResult,
  DisasmFunctionResult,
  UnifiedSymbol,
} from '../types/elf';
import type {
  ActiveFileState,
  WorkerRequest,
  WorkerResponse,
  WorkspaceTab,
} from '../types/worker';
import { generateExportZip, triggerDownloadBlob } from '../export/exporter';
import { escapeHtml, formatBytes, formatHex, sourceBadgeClass } from './format';
import {
  renderDisasmView,
  renderOverview,
  renderPackagesAndFunctions,
  renderStringsTab,
  renderSymbolizerTab,
} from './renderers';

interface PendingWaiter {
  resolve: (msg: WorkerResponse) => void;
  reject: (err: Error) => void;
}

export class ElfAnalyzerApp {
  private root: HTMLElement;
  private worker: Worker;
  private waiters = new Map<string, PendingWaiter>();
  private files = new Map<string, ActiveFileState>();
  private activeFileId: string | null = null;
  private activeTab: WorkspaceTab = 'overview';
  private progressText = '';
  private progressPct = 0;
  private isBusy = false;
  private isDisasmLoading = false;
  private isStringsLoading = false;
  private stringsQuery = '';
  private symbolizeInput = '';
  private symbolizeOutputHtml = '';
  private errorBanner: string | null = null;
  private reqCounter = 0;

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
    this.render();
    this.bindGlobalDrop();
  }

  private nextReqId(): string {
    this.reqCounter++;
    return `req_${this.reqCounter}_${Date.now()}`;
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
    const bar = document.getElementById('progress-bar-fill');
    const txt = document.getElementById('progress-text');
    if (bar) bar.style.width = `${this.progressPct}%`;
    if (txt) txt.textContent = this.progressText;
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

    const sym = file.summary.symbols.find((s) => s.address === addr);
    if (sym) file.selectedSymbol = sym;
    this.activeTab = 'disasm';

    const cached = file.disasmCache.get(addr);
    if (cached) {
      file.lastDisasm = cached;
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

    if (foundAddrs.length === 0) {
      this.symbolizeOutputHtml = `<div class="card muted">Tidak ditemukan alamat hex (format <code>0x...</code>) pada input.</div>`;
      this.render();
      return;
    }

    const syms = file.summary.symbols;
    const rows = foundAddrs.map((addr) => {
      // Binary search for containing symbol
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
        return `<tr>
          <td class="mono">${formatHex(addr)}</td>
          <td colspan="4" class="muted">Tidak berada dalam rentang fungsi mana pun</td>
        </tr>`;
      }

      const delta = addr - match.address;
      const cachedDis = file.disasmCache.get(match.address);
      const stringsPreview = cachedDis
        ? cachedDis.stringsXref
            .slice(0, 3)
            .map((x) => `"${x.value.slice(0, 36)}"`)
            .join(', ')
        : '— (buka disassembly untuk resolve string)';

      return `<tr class="clickable-row" data-open-addr="${match.address}">
        <td class="mono">${formatHex(addr)}</td>
        <td class="mono"><strong>${escapeHtml(match.funcName)}</strong>+0x${delta.toString(16)}</td>
        <td class="mono small">${escapeHtml(match.pkgName)}</td>
        <td><span class="${sourceBadgeClass(match.source)}">${escapeHtml(match.source)}</span></td>
        <td class="mono small muted">${escapeHtml(stringsPreview)}</td>
      </tr>`;
    });

    this.symbolizeOutputHtml = `
      <section class="card">
        <h3>Hasil Simbolisasi (${foundAddrs.length} alamat)</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Alamat Input</th><th>Fungsi Go + Offset</th><th>Paket</th><th>Sumber</th><th>Referensi String</th></tr></thead>
            <tbody>${rows.join('')}</tbody>
          </table>
        </div>
      </section>
    `;
    this.render();
  }

  private async handleExportZip(): Promise<void> {
    const file = this.getActiveFile();
    if (!file) return;

    this.isBusy = true;
    this.progressPct = 10;
    this.progressText = 'Menyiapkan disassembly batch untuk ekspor ZIP…';
    this.render();

    try {
      // Export cached functions + top priority Go functions (up to 100 functions)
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
        this.progressText = 'Mengompresi paket ZIP (JSZip)…';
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
    const pkgFilter = file.filter.pkg || file.selectedPkg || '';
    const srcFilter = file.filter.source;

    return file.summary.symbols.filter((s) => {
      if (pkgFilter && s.pkgName !== pkgFilter) return false;
      if (srcFilter && s.source !== srcFilter) return false;
      if (!q) return true;
      if (s.fullName.toLowerCase().includes(q)) return true;
      if (s.pkgName.toLowerCase().includes(q)) return true;
      if (formatHex(s.address).toLowerCase().includes(q)) return true;
      if (s.address.toString(16).toLowerCase().includes(q.replace(/^0x/, ''))) return true;
      // Also match cached disassembly strings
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
    const results: CrossFileSearchResult[] = [];
    for (const file of this.files.values()) {
      for (const s of file.summary.symbols) {
        if (
          s.fullName.toLowerCase().includes(q) ||
          s.pkgName.toLowerCase().includes(q) ||
          formatHex(s.address).toLowerCase().includes(q)
        ) {
          results.push({
            fileId: file.fileId,
            fileName: file.fileName,
            symbol: s,
            matchType: s.pkgName.toLowerCase().includes(q)
              ? 'pkg'
              : formatHex(s.address).toLowerCase().includes(q)
                ? 'address'
                : 'name',
          });
          if (results.length >= 300) return results;
        }
      }
    }
    return results;
  }

  private render(): void {
    const file = this.getActiveFile();
    const tabsHtml = Array.from(this.files.values())
      .map(
        (f) => `<div class="file-tab ${f.fileId === this.activeFileId ? 'active' : ''}" data-file-tab="${escapeHtml(f.fileId)}">
          <span class="mono">${escapeHtml(f.fileName)}</span>
          <button class="tab-close" data-close-file="${escapeHtml(f.fileId)}" title="Tutup file">×</button>
        </div>`,
      )
      .join('');

    const progressHtml = this.isBusy
      ? `<div class="progress-bar-wrap">
          <div class="progress-meta"><span id="progress-text">${escapeHtml(this.progressText)}</span><span>${this.progressPct}%</span></div>
          <div class="progress-track"><div id="progress-bar-fill" class="progress-fill" style="width:${this.progressPct}%"></div></div>
        </div>`
      : '';

    const errorHtml = this.errorBanner
      ? `<div class="alert alert-error"><span>${escapeHtml(this.errorBanner)}</span><button class="btn-link" id="dismiss-err">Tutup</button></div>`
      : '';

    let mainBody = '';
    if (!file) {
      mainBody = `
        <div class="dropzone" id="dropzone">
          <div class="dropzone-icon">📦</div>
          <h2>Tarik &amp; Lepas Berkas ELF ARM64/AArch64</h2>
          <p class="muted">Mendukung biner Go 1.18–1.26 (arm64-v8a, ukuran 10–50 MB) dan multi-file.<br/>Seluruh analisis berjalan 100% lokal di browser tanpa upload atau server.</p>
          <label class="btn btn-primary file-btn">
            Pilih Berkas ELF
            <input id="file-picker" type="file" multiple hidden />
          </label>
        </div>
      `;
    } else {
      const filteredSymbols = this.getFilteredSymbols(file);
      const crossResults = file.filter.crossFile
        ? this.getCrossFileResults(file.filter.query)
        : [];

      let tabContent = '';
      if (this.activeTab === 'overview') {
        tabContent = renderOverview(file);
      } else if (this.activeTab === 'packages') {
        tabContent = renderPackagesAndFunctions(file, filteredSymbols, crossResults);
      } else if (this.activeTab === 'disasm') {
        tabContent = renderDisasmView(file, file.lastDisasm, this.isDisasmLoading);
      } else if (this.activeTab === 'strings') {
        tabContent = renderStringsTab(file.stringHits, this.stringsQuery, this.isStringsLoading);
      } else if (this.activeTab === 'symbolize') {
        tabContent = renderSymbolizerTab(this.symbolizeInput, this.symbolizeOutputHtml);
      }

      mainBody = `
        <nav class="subnav">
          <button class="subnav-btn ${this.activeTab === 'overview' ? 'active' : ''}" data-tab="overview">Ringkasan ELF</button>
          <button class="subnav-btn ${this.activeTab === 'packages' ? 'active' : ''}" data-tab="packages">Paket &amp; Fungsi (${file.summary.packages.length})</button>
          <button class="subnav-btn ${this.activeTab === 'disasm' ? 'active' : ''}" data-tab="disasm">Disassembly</button>
          <button class="subnav-btn ${this.activeTab === 'strings' ? 'active' : ''}" data-tab="strings">String Data</button>
          <button class="subnav-btn ${this.activeTab === 'symbolize' ? 'active' : ''}" data-tab="symbolize">Simbolisasi Log</button>
        </nav>
        <div class="workspace-body">${tabContent}</div>
      `;
    }

    this.root.innerHTML = `
      <header class="topbar">
        <div class="brand">
          <span class="brand-badge mono">ELF64</span>
          <div>
            <div class="brand-title">ELF ARM64 Analyzer</div>
            <div class="brand-sub">Offline PWA · 100% Lokal di Browser</div>
          </div>
        </div>
        <div class="topbar-actions">
          <label class="btn btn-secondary file-btn">
            + Tambah ELF
            <input id="file-picker-top" type="file" multiple hidden />
          </label>
          ${file ? `<button id="export-zip-btn" class="btn btn-primary" ${this.isBusy ? 'disabled' : ''}>Ekspor ZIP</button>` : ''}
        </div>
      </header>
      ${tabsHtml ? `<div class="file-tabs">${tabsHtml}</div>` : ''}
      ${progressHtml}
      ${errorHtml}
      <main class="container">${mainBody}</main>
    `;

    this.bindEvents();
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

    document.getElementById('dismiss-err')?.addEventListener('click', () => {
      this.errorBanner = null;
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
        const tab = (el as HTMLElement).dataset.tab as WorkspaceTab | undefined;
        if (tab) {
          this.activeTab = tab;
          this.render();
        }
      });
    });

    const file = this.getActiveFile();
    if (!file) return;

    this.root.querySelectorAll('[data-pkg]').forEach((el) => {
      el.addEventListener('click', () => {
        const pkg = (el as HTMLElement).dataset.pkg ?? '';
        file.selectedPkg = pkg;
        file.filter.pkg = pkg;
        this.render();
      });
    });

    document.getElementById('clear-pkg-btn')?.addEventListener('click', () => {
      file.selectedPkg = null;
      file.filter.pkg = '';
      this.render();
    });

    const searchInput = document.getElementById('search-input') as HTMLInputElement | null;
    if (searchInput) {
      let timer: number | undefined;
      searchInput.addEventListener('input', () => {
        file.filter.query = searchInput.value;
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

    const filterPkg = document.getElementById('filter-pkg') as HTMLSelectElement | null;
    filterPkg?.addEventListener('change', () => {
      file.filter.pkg = filterPkg.value;
      file.selectedPkg = filterPkg.value || null;
      this.render();
    });

    const filterSource = document.getElementById('filter-source') as HTMLSelectElement | null;
    filterSource?.addEventListener('change', () => {
      file.filter.source = filterSource.value;
      this.render();
    });

    const filterCross = document.getElementById('filter-cross') as HTMLInputElement | null;
    filterCross?.addEventListener('change', () => {
      file.filter.crossFile = filterCross.checked;
      this.render();
    });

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

    const symBtn = document.getElementById('symbolize-btn');
    const symInput = document.getElementById('symbolize-input') as HTMLTextAreaElement | null;
    symBtn?.addEventListener('click', () => {
      this.runSymbolize(symInput?.value ?? '');
    });
  }
}
