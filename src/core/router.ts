import type { AnalysisMode, CrossFileSearchResult } from './types/elf';
import type { WorkerRequest, WorkerResponse } from './types/worker';
import { detectAnalysisMode } from './elf/detect';
import { escapeHtml, formatBytes } from './ui/format';
import {
  renderErrorAlert,
  renderFileDropHero,
  renderProgressBanner,
} from './ui/components';
import { GoApp } from '../go/ui/GoApp';
import type { GoAnalysisSummary } from '../go/types';
import { NativeApp } from '../native/ui/NativeApp';
import type { NativeAnalysisSummary } from '../native/types';

interface PendingWaiter {
  resolve: (msg: WorkerResponse) => void;
  reject: (err: Error) => void;
}

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

type MountedApp = GoApp | NativeApp;

interface TabSession {
  fileId: string;
  fileName: string;
  mode: AnalysisMode;
  app: MountedApp;
  rawBytes: ArrayBuffer;
}

export class AppRouter {
  private readonly root: HTMLElement;
  private readonly worker: Worker;
  private readonly waiters = new Map<string, PendingWaiter>();
  private readonly tabs = new Map<string, TabSession>();
  private activeFileId: string | null = null;
  private progressText = '';
  private progressPct = 0;
  private isBusy = false;
  private errorBanner: string | null = null;
  private reqCounter = 0;
  private isOnline = navigator.onLine;
  private deferredInstallPrompt: BeforeInstallPromptEvent | null = null;

  constructor(root: HTMLElement) {
    this.root = root;
    this.worker = new Worker(
      new URL('./worker/dispatcher.ts', import.meta.url),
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

    this.bindEvents();
    this.bindGlobalDrop();
    this.render();
  }

  private nextReqId = (): string => {
    this.reqCounter++;
    return `req_${this.reqCounter}_${Date.now()}`;
  };

  private sendWorker = (
    req: WorkerRequest,
    transfer?: Transferable[],
  ): Promise<WorkerResponse> => {
    return new Promise((resolve, reject) => {
      this.waiters.set(req.requestId, { resolve, reject });
      if (transfer && transfer.length > 0) {
        this.worker.postMessage(req, transfer);
      } else {
        this.worker.postMessage(req);
      }
    });
  };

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

  private updateStatusDot(): void {
    const dot = document.getElementById('net-status-dot');
    const lbl = document.getElementById('net-status-label');
    if (dot) dot.className = this.isOnline ? 'status-dot online' : 'status-dot offline';
    if (lbl) {
      const session = this.getActiveSession();
      const base = this.isOnline ? 'Offline siap' : 'Offline';
      lbl.textContent = session ? `${base} · ${session.fileName}` : base;
    }
  }

  private getActiveSession(): TabSession | null {
    if (!this.activeFileId) return null;
    return this.tabs.get(this.activeFileId) ?? null;
  }

  private makeHost() {
    return {
      sendWorker: this.sendWorker,
      nextReqId: this.nextReqId,
      renderAll: () => this.render(),
      setBusy: (busy: boolean, text?: string, pct?: number) => {
        this.isBusy = busy;
        if (text !== undefined) this.progressText = text;
        if (pct !== undefined) this.progressPct = pct;
        this.render();
      },
      updateProgress: (text: string, pct: number) => {
        this.progressText = text;
        this.progressPct = pct;
        this.updateProgressDom();
      },
      setError: (msg: string | null) => {
        this.errorBanner = msg;
      },
      getCrossFileResults: (query: string) => this.getCrossFileResults(query),
      getFileCount: () => this.tabs.size,
      jumpToFileSymbol: (fileId: string, addr: number) => {
        const target = this.tabs.get(fileId);
        if (!target) return;
        this.activeFileId = fileId;
        void target.app.openFunctionDetail(addr);
      },
    };
  }

  private getCrossFileResults(query: string): CrossFileSearchResult[] {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    const qHex = q.replace(/^0x/, '');
    const results: CrossFileSearchResult[] = [];
    for (const tab of this.tabs.values()) {
      for (const s of tab.app.file.summary.symbols) {
        if (
          s.fullName.toLowerCase().includes(q) ||
          s.pkgName.toLowerCase().includes(q) ||
          s.address.toString(16).includes(qHex)
        ) {
          results.push({
            fileId: tab.fileId,
            fileName: tab.fileName,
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

  private async runPipelineForTab(
    fileId: string,
    fileName: string,
    mode: AnalysisMode,
    rawBytes: ArrayBuffer,
  ): Promise<MountedApp> {
    const copy = rawBytes.slice(0);
    const res = await this.sendWorker(
      {
        type: 'ANALYZE_FILE',
        mode,
        requestId: this.nextReqId(),
        fileId,
        fileName,
        buffer: copy,
      },
      [copy],
    );
    if (res.type !== 'ANALYZE_DONE') {
      throw new Error('Respons worker tidak terduga saat analisis berkas.');
    }

    const host = this.makeHost();
    if (mode === 'go') {
      return new GoApp(fileId, fileName, res.summary as GoAnalysisSummary, host);
    }
    return new NativeApp(fileId, fileName, res.summary as NativeAnalysisSummary, host);
  }

  private async handleFiles(fileList: File[]): Promise<void> {
    this.errorBanner = null;
    for (const file of fileList) {
      this.isBusy = true;
      this.progressPct = 5;
      this.progressText = `Mendeteksi tipe ELF ${file.name} (${formatBytes(file.size)})…`;
      this.render();

      try {
        const rawBytes = await file.arrayBuffer();
        const mode = await detectAnalysisMode(rawBytes);
        const fileId = `f_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

        const app = await this.runPipelineForTab(fileId, file.name, mode, rawBytes);
        this.tabs.set(fileId, { fileId, fileName: file.name, mode, app, rawBytes });
        this.activeFileId = fileId;
      } catch (err) {
        this.errorBanner = `Gagal menganalisis "${file.name}": ${err instanceof Error ? err.message : String(err)}`;
      } finally {
        this.isBusy = false;
        this.render();
      }
    }
  }

  private async switchActiveMode(): Promise<void> {
    const session = this.getActiveSession();
    if (!session || this.isBusy) return;

    const oldMode = session.mode;
    const nextMode: AnalysisMode = oldMode === 'go' ? 'native' : 'go';

    this.errorBanner = null;
    this.isBusy = true;
    this.progressPct = 5;
    this.progressText = `Beralih ke mode ${nextMode.toUpperCase()} untuk ${session.fileName}…`;
    this.render();

    try {
      session.app.disconnectObserver();
      this.worker.postMessage({
        type: 'UNLOAD_FILE',
        mode: oldMode,
        requestId: this.nextReqId(),
        fileId: session.fileId,
      } satisfies WorkerRequest);

      const newApp = await this.runPipelineForTab(
        session.fileId,
        session.fileName,
        nextMode,
        session.rawBytes,
      );
      session.mode = nextMode;
      session.app = newApp;
    } catch (err) {
      this.errorBanner = `Gagal beralih ke mode ${nextMode.toUpperCase()}: ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      this.isBusy = false;
      this.render();
    }
  }

  private closeFile(fileId: string): void {
    const session = this.tabs.get(fileId);
    if (!session) return;
    session.app.disconnectObserver();
    this.tabs.delete(fileId);

    this.worker.postMessage({
      type: 'UNLOAD_FILE',
      mode: session.mode,
      requestId: this.nextReqId(),
      fileId,
    } satisfies WorkerRequest);

    if (this.activeFileId === fileId) {
      const next = this.tabs.keys().next().value as string | undefined;
      this.activeFileId = next ?? null;
    }
    this.render();
  }

  private bindEvents(): void {
    this.root.addEventListener('click', (e) => {
      const target = e.target as HTMLElement;

      const closeBtn = target.closest<HTMLElement>('[data-action="close-file"]');
      if (closeBtn) {
        e.stopPropagation();
        const fid = closeBtn.dataset.fileId;
        if (fid) this.closeFile(fid);
        return;
      }

      const actionEl = target.closest<HTMLElement>('[data-action]');
      if (!actionEl) return;
      const action = actionEl.dataset.action ?? '';

      if (action === 'select-file') {
        const fid = actionEl.dataset.fileId;
        if (fid && this.tabs.has(fid)) {
          this.activeFileId = fid;
          this.tabs.get(fid)?.app.closeDetail();
          this.render();
        }
        return;
      }
      if (action === 'switch-mode') {
        void this.switchActiveMode();
        return;
      }
      if (action === 'dismiss-error') {
        this.errorBanner = null;
        this.render();
        return;
      }
      if (action === 'install-pwa') {
        if (this.deferredInstallPrompt) {
          void this.deferredInstallPrompt.prompt().then(() => {
            this.deferredInstallPrompt = null;
            this.render();
          });
        }
        return;
      }

      const session = this.getActiveSession();
      if (session) session.app.handleAction(action, actionEl);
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
      const session = this.getActiveSession();
      if (session && target instanceof HTMLInputElement) {
        session.app.handleInput(target);
      }
    });

    this.root.addEventListener('keydown', (e) => {
      const target = e.target as HTMLElement;
      const session = this.getActiveSession();
      if (session) session.app.handleKeydown(e, target);
    });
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

  private render(): void {
    for (const tab of this.tabs.values()) {
      tab.app.disconnectObserver();
    }

    const session = this.getActiveSession();

    const tabsHtml = Array.from(this.tabs.values())
      .map(
        (t) => `<div class="file-chip${t.fileId === this.activeFileId ? ' active' : ''}" data-action="select-file" data-file-id="${escapeHtml(t.fileId)}">
          <span class="file-chip-mode ${t.mode === 'go' ? 'chip-go' : 'chip-native'}">${t.mode === 'go' ? 'GO' : 'NAT'}</span>
          <span class="file-chip-name mono">${escapeHtml(t.fileName)}</span>
          <button type="button" class="file-chip-close" data-action="close-file" data-file-id="${escapeHtml(t.fileId)}" aria-label="Tutup ${escapeHtml(t.fileName)}">×</button>
        </div>`,
      )
      .join('');

    const modeBadgeHtml = session
      ? `<button type="button" class="${session.app.getBadgeClass()}" data-action="switch-mode" title="Tap untuk beralih ke aplikasi ${session.mode === 'go' ? 'Native' : 'Go'}">${escapeHtml(session.app.getBadgeLabel())}</button>`
      : '';

    const progressHtml = this.isBusy ? renderProgressBanner(this.progressText, this.progressPct) : '';
    const errorHtml = this.errorBanner ? renderErrorAlert(this.errorBanner) : '';
    const bodyHtml = session
      ? session.app.renderBody(this.isBusy, this.progressText, this.progressPct)
      : renderFileDropHero();
    const bottomNavHtml = session ? session.app.renderBottomNav() : '';
    const detailHtml = session ? session.app.renderDetail() : '';
    const statusText = `${this.isOnline ? 'Offline siap' : 'Offline'}${session ? ` · ${session.fileName}` : ''}`;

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

        ${modeBadgeHtml ? `<div class="mode-bar">${modeBadgeHtml}<span class="mode-switch-hint muted tiny">Tap badge untuk switch mode</span></div>` : ''}
        ${tabsHtml ? `<div class="file-strip" role="tablist" aria-label="Berkas terbuka">${tabsHtml}</div>` : ''}
        ${progressHtml}
        ${errorHtml}

        <main id="main-scroll" class="main-scroll">
          <div class="main-inner">${bodyHtml}</div>
        </main>

        ${bottomNavHtml}
        ${detailHtml}
      </div>
    `;

    session?.app.afterRender();
  }
}
