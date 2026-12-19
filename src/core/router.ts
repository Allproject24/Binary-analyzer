import type { AnalysisMode, CrossFileSearchResult } from './types/elf';
import type { WorkerRequest, WorkerResponse } from './types/worker';
import { inspectElfForValidation } from './elf/detect';
import { escapeHtml, formatBytes } from './ui/format';
import {
  renderErrorAlert,
  renderHomeModePicker,
  renderModeBadgeReadOnly,
  renderModeUploadView,
  renderProgressBanner,
  renderValidationBanner,
  type ValidationBannerState,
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

type RouterScreen = 'home' | 'upload' | 'result';
type MountedApp = GoApp | NativeApp;

interface TabSession {
  fileId: string;
  fileName: string;
  app: MountedApp;
  rawBytes: ArrayBuffer;
}

interface PendingCrossModeFile {
  fileName: string;
  rawBytes: ArrayBuffer;
  targetMode: AnalysisMode;
}

export class AppRouter {
  private readonly root: HTMLElement;
  private readonly worker: Worker;
  private readonly waiters = new Map<string, PendingWaiter>();
  private readonly tabs = new Map<string, TabSession>();
  private screen: RouterScreen = 'home';
  private selectedMode: AnalysisMode | null = null;
  private activeFileId: string | null = null;
  private progressText = '';
  private progressPct = 0;
  private isBusy = false;
  private errorBanner: string | null = null;
  private validationBanner: ValidationBannerState | null = null;
  private pendingCrossMode: PendingCrossModeFile | null = null;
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
      getRawBytes: (fileId: string) => this.tabs.get(fileId)?.rawBytes ?? null,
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

  private clearAllTabs(): void {
    const mode = this.selectedMode;
    for (const tab of this.tabs.values()) {
      tab.app.disconnectObserver();
      if (mode) {
        this.worker.postMessage({
          type: 'UNLOAD_FILE',
          mode,
          requestId: this.nextReqId(),
          fileId: tab.fileId,
        } satisfies WorkerRequest);
      }
    }
    this.tabs.clear();
    this.activeFileId = null;
  }

  private selectModeFromHome(mode: AnalysisMode): void {
    this.clearAllTabs();
    this.selectedMode = mode;
    this.screen = 'upload';
    this.errorBanner = null;
    this.validationBanner = null;
    this.pendingCrossMode = null;
    this.render();
  }

  private goBackToHome(): void {
    this.clearAllTabs();
    this.selectedMode = null;
    this.screen = 'home';
    this.errorBanner = null;
    this.validationBanner = null;
    this.pendingCrossMode = null;
    this.isBusy = false;
    this.render();
  }

  private async runPipelineForLockedMode(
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

  private async processSingleBuffer(
    fileName: string,
    rawBytes: ArrayBuffer,
    mode: AnalysisMode,
  ): Promise<void> {
    this.isBusy = true;
    this.progressPct = 5;
    this.progressText = `Memvalidasi ${fileName} (${formatBytes(rawBytes.byteLength)})…`;
    this.render();

    try {
      const check = await inspectElfForValidation(rawBytes);

      if (mode === 'go' && !check.hasGopclntab) {
        this.pendingCrossMode = {
          fileName,
          rawBytes,
          targetMode: 'native',
        };
        this.validationBanner = {
          kind: 'error',
          message:
            'File ini tidak memiliki .gopclntab — bukan biner Go. Gunakan Mode Native.',
          actionLabel: 'Pindah ke Mode Native',
          actionId: 'open-pending-mode',
        };
        return;
      }

      if (mode === 'native' && check.isGo) {
        this.pendingCrossMode = {
          fileName,
          rawBytes,
          targetMode: 'go',
        };
        this.validationBanner = {
          kind: 'info',
          message:
            'File ini terdeteksi biner Go. Mode Native tetap bisa menganalisis bagian linker/simbol native-nya (PLT/GOT/dynsym). Untuk protokol Go, gunakan Mode Go.',
          actionLabel: 'Buka di Mode Go',
          actionId: 'open-pending-mode',
        };
      }

      const fileId = `f_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      const app = await this.runPipelineForLockedMode(fileId, fileName, mode, rawBytes);
      this.tabs.set(fileId, { fileId, fileName, app, rawBytes });
      this.activeFileId = fileId;
      this.screen = 'result';
    } catch (err) {
      this.errorBanner = `Gagal menganalisis "${fileName}": ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      this.isBusy = false;
      this.render();
    }
  }

  private async handleFiles(fileList: File[]): Promise<void> {
    if (!this.selectedMode) return;
    this.errorBanner = null;
    this.validationBanner = null;
    this.pendingCrossMode = null;

    for (const file of fileList) {
      const rawBytes = await file.arrayBuffer();
      await this.processSingleBuffer(file.name, rawBytes, this.selectedMode);
    }
  }

  private async openPendingInTargetMode(): Promise<void> {
    const pending = this.pendingCrossMode;
    if (!pending || this.isBusy) return;

    this.clearAllTabs();
    this.selectedMode = pending.targetMode;
    this.screen = 'upload';
    this.errorBanner = null;
    this.validationBanner = null;
    this.pendingCrossMode = null;

    await this.processSingleBuffer(
      pending.fileName,
      pending.rawBytes,
      this.selectedMode,
    );
  }

  private closeFile(fileId: string): void {
    const session = this.tabs.get(fileId);
    if (!session || !this.selectedMode) return;
    session.app.disconnectObserver();
    this.tabs.delete(fileId);

    this.worker.postMessage({
      type: 'UNLOAD_FILE',
      mode: this.selectedMode,
      requestId: this.nextReqId(),
      fileId,
    } satisfies WorkerRequest);

    if (this.activeFileId === fileId) {
      const next = this.tabs.keys().next().value as string | undefined;
      this.activeFileId = next ?? null;
    }
    if (this.tabs.size === 0) {
      this.screen = 'upload';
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

      if (action === 'choose-mode') {
        const mode = actionEl.dataset.mode as AnalysisMode | undefined;
        if (mode === 'go' || mode === 'native') {
          this.selectModeFromHome(mode);
        }
        return;
      }
      if (action === 'back-home') {
        this.goBackToHome();
        return;
      }
      if (action === 'open-pending-mode') {
        void this.openPendingInTargetMode();
        return;
      }
      if (action === 'dismiss-validation') {
        this.validationBanner = null;
        this.pendingCrossMode = null;
        this.render();
        return;
      }
      if (action === 'select-file') {
        const fid = actionEl.dataset.fileId;
        if (fid && this.tabs.has(fid)) {
          this.activeFileId = fid;
          this.tabs.get(fid)?.app.closeDetail();
          this.render();
        }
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
      if (!this.selectedMode) return;
      e.preventDefault();
      this.root.classList.add('drag-over');
    });
    window.addEventListener('dragleave', (e) => {
      if (e.target === document.body || e.target === this.root) {
        this.root.classList.remove('drag-over');
      }
    });
    window.addEventListener('drop', (e) => {
      if (!this.selectedMode) return;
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
    const mode = this.selectedMode;

    const tabsHtml =
      this.screen === 'result'
        ? Array.from(this.tabs.values())
            .map(
              (t) => `<div class="file-chip${t.fileId === this.activeFileId ? ' active' : ''}" data-action="select-file" data-file-id="${escapeHtml(t.fileId)}">
                <span class="file-chip-name mono">${escapeHtml(t.fileName)}</span>
                <button type="button" class="file-chip-close" data-action="close-file" data-file-id="${escapeHtml(t.fileId)}" aria-label="Tutup ${escapeHtml(t.fileName)}">×</button>
              </div>`,
            )
            .join('')
        : '';

    let modeBarHtml = '';
    if (mode && this.screen === 'upload') {
      modeBarHtml = `<div class="mode-bar">${renderModeBadgeReadOnly(mode)}</div>`;
    } else if (mode && this.screen === 'result' && session) {
      modeBarHtml = `<div class="mode-bar">${renderModeBadgeReadOnly(mode, session.app.getBadgeLabel())}</div>`;
    }

    const progressHtml = this.isBusy ? renderProgressBanner(this.progressText, this.progressPct) : '';
    const validationHtml = this.validationBanner ? renderValidationBanner(this.validationBanner) : '';
    const errorHtml = this.errorBanner ? renderErrorAlert(this.errorBanner) : '';

    let bodyHtml = '';
    if (this.screen === 'home' || !mode) {
      bodyHtml = renderHomeModePicker();
    } else if (this.screen === 'upload' || !session) {
      bodyHtml = renderModeUploadView(mode);
    } else {
      bodyHtml = session.app.renderBody(this.isBusy, this.progressText, this.progressPct);
    }

    const bottomNavHtml = this.screen === 'result' && session ? session.app.renderBottomNav() : '';
    const detailHtml = this.screen === 'result' && session ? session.app.renderDetail() : '';
    const statusText = `${this.isOnline ? 'Offline siap' : 'Offline'}${session ? ` · ${session.fileName}` : ''}`;

    const topbarLeft =
      mode
        ? `<button type="button" class="back-btn topbar-back-btn" data-action="back-home" aria-label="Kembali ke pilihan mode" title="Kembali ke pilihan mode">
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M15 18l-6-6 6-6" />
            </svg>
          </button>`
        : `<div class="app-badge mono">ELF</div>`;

    const addBtnHtml =
      mode
        ? `<label class="btn ${mode === 'go' ? 'btn-primary' : 'btn-native'} btn-topbar file-btn" aria-label="Tambah berkas">
            + File
            <input type="file" multiple hidden />
          </label>`
        : '';

    this.root.innerHTML = `
      <div class="app-shell">
        <header class="topbar">
          <div class="topbar-left">
            ${topbarLeft}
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
            ${addBtnHtml}
          </div>
        </header>

        ${modeBarHtml}
        ${tabsHtml ? `<div class="file-strip" role="tablist" aria-label="Berkas terbuka">${tabsHtml}</div>` : ''}
        ${progressHtml}
        ${validationHtml}
        ${errorHtml}

        <main id="main-scroll" class="main-scroll">
          <div class="main-inner">${bodyHtml}</div>
        </main>

        ${bottomNavHtml}
        ${detailHtml}
      </div>
    `;

    if (this.screen === 'result') {
      session?.app.afterRender();
    }
  }
}
