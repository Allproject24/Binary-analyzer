import type {
  CrossFileSearchResult,
  StringXrefGroupEntry,
  SymbolizeHit,
  UnifiedSymbol,
} from '../../core/types/elf';
import type { WorkerRequest, WorkerResponse } from '../../core/types/worker';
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
import type {
  FindInFileMode,
  ImportEntry,
  NativeActiveFileState,
  NativeAnalysisSummary,
  NativeTab,
} from '../types';
import { generateNativeExportZip } from '../export/nativeZip';
import { detectHeaderVersionStrings, parseHexPattern, searchBytesInBuffer } from '../parsers/rawStrings';
import { extractNativeConstants64 } from '../disasm/nativeConstants';
import { CRYPTO_STRING_RE, classifyImportCategory } from '../export/mappedReport';
import {
  renderFindInFileDetail,
  renderFindInFileView,
  type FindInFileResultItem,
  type FindInFileState,
} from './findInFileView';
import {
  buildNativeModeBadge,
  renderNativeConstantsPanel,
  renderNativeDataDetail,
  renderNativeExportView,
  renderNativeImportDetail,
  renderNativeImpExpView,
  renderNativeOverview,
  renderNativeSymbolsShell,
  symbolMatchesCategory,
} from './renderers';

const BATCH_SIZE = 60;
const FIND_PAGE_SIZE = 200;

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
  getRawBytes: (fileId: string) => ArrayBuffer | null;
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
  /** Kunci fileId:alamat fungsi yang sudah dicoba di-disasm ulang penuh saat ekspor. */
  private readonly fullDisasmTried = new Set<string>();
  private isDisasmLoading = false;
  private selectedCategory = '';
  private selectedKind = '';
  private dataDetailSym: UnifiedSymbol | null = null;
  private importDetailEntry: ImportEntry | null = null;
  private readonly importDisplaySymbols: UnifiedSymbol[] = [];
  private readonly importIndexBySym = new Map<UnifiedSymbol, number>();
  private symbolizeInput = '';
  private symbolizeHits: SymbolizeHit[] = [];
  private symbolizeSearched = false;
  private loadMoreObserver: IntersectionObserver | null = null;
  private searchTimer: number | undefined;
  private findTimer: number | undefined;
  private readonly xrefByAddr = new Map<number, StringXrefGroupEntry>();
  private findState: FindInFileState = {
    mode: 'text',
    query: '',
    matchCase: false,
    results: [],
    activeIndex: 0,
    shownCount: FIND_PAGE_SIZE,
    error: null,
    detailOpen: false,
  };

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
    for (const entry of summary.stringXrefGroups) {
      this.xrefByAddr.set(entry.addr, entry);
    }
    const imports = summary.dynamic.imports;
    for (let i = 0; i < imports.length; i++) {
      const imp = imports[i];
      const addr = imp.gotAddr || imp.pltAddr || 0;
      const lib = imp.library || 'UND/GOT';
      const sym: UnifiedSymbol = {
        address: addr,
        endAddress: addr,
        size: 0,
        insnCount: 0,
        fullName: imp.name,
        pkgName: lib,
        funcName: imp.name,
        source: 'dynsym',
        sources: ['dynsym'],
        sourceFile: '',
        lineStart: 0,
        lineEnd: 0,
        elfTypeName: imp.type ? `STT_${imp.type.toUpperCase()}` : 'STT_NOTYPE',
        elfBind: imp.binding || 'GLOBAL',
        shndx: 0,
        kind: 'IMPOR',
        kindReason: 'dynamic import (UND/GOT)',
        sectionName: imp.gotAddr ? '.got.plt' : 'SHN_UNDEF',
        sectionFlags: imp.gotAddr ? 'PF_R|PF_W' : '-',
      };
      this.importDisplaySymbols.push(sym);
      this.importIndexBySym.set(sym, i);
    }
    this.runFindSearch();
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
        this.selectedKind,
      );
    }
    if (this.activeTab === 'strings') {
      return renderFindInFileView(
        this.findState,
        this.file.summary.rawStrings.length,
        this.file.summary.rawStringsTotalFound,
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
    if (this.findState.detailOpen) {
      const item = this.findState.results[this.findState.activeIndex];
      if (item) {
        const buf = this.host.getRawBytes(this.file.fileId);
        const bytes = buf ? new Uint8Array(buf) : null;
        return renderFindInFileDetail(
          item,
          this.file.summary.rawStrings,
          this.xrefByAddr,
          bytes,
        );
      }
    }
    if (!this.detailOpen) return '';
    if (this.importDetailEntry) {
      return renderNativeImportDetail(this.importDetailEntry);
    }
    if (this.dataDetailSym) {
      const buf = this.host.getRawBytes(this.file.fileId);
      const bytes = buf ? new Uint8Array(buf) : null;
      const xrefEntry = this.xrefByAddr.get(this.dataDetailSym.address);
      const xrefCount = xrefEntry ? xrefEntry.functions.length : 0;
      return renderNativeDataDetail(
        this.dataDetailSym,
        bytes,
        xrefCount,
        this.dataDetailSym.kind === 'INVALID_FUNC',
      );
    }
    const baseHtml = renderDetailView(
      this.file.lastDisasm,
      this.isDisasmLoading,
      this.detailHint,
      'dynsym',
    );
    if (!this.isDisasmLoading && this.file.lastDisasm && this.file.lastDisasm.instructions.length > 0) {
      const consts = extractNativeConstants64(this.file.lastDisasm.instructions);
      if (consts.length > 0) {
        const panel = renderNativeConstantsPanel(consts);
        const marker = '</div>\n    </div>';
        const idx = baseHtml.lastIndexOf(marker);
        if (idx >= 0) {
          return baseHtml.slice(0, idx) + panel + baseHtml.slice(idx);
        }
        return baseHtml + panel;
      }
    }
    return baseHtml;
  }

  afterRender(): void {
    this.disconnectObserver();
    if (this.activeTab === 'symbols') {
      this.appendSymbolBatch();
      this.renderSymbolTabStringMatches();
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
    this.dataDetailSym = null;
    this.importDetailEntry = null;
    this.importDetailEntry = null;
    this.findState.detailOpen = false;
  }

  async openFunctionDetail(addr: number): Promise<void> {
    this.findState.detailOpen = false;
    const sym = this.file.summary.symbols.find((s) => s.address === addr) ?? null;
    if (sym) this.file.selectedSymbol = sym;
    this.detailHint = sym;
    this.detailOpen = true;

    if (sym && sym.kind && sym.kind !== 'FUNC') {
      this.dataDetailSym = sym;
      this.isDisasmLoading = false;
      this.host.renderAll();
      return;
    }
    this.dataDetailSym = null;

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
          this.findState.detailOpen = false;
          this.host.renderAll();
          const scroller = document.getElementById('main-scroll');
          if (scroller) scroller.scrollTop = 0;
        }
        return true;
      }
      case 'find-mode': {
        const mode = el.dataset.mode as FindInFileMode | undefined;
        if (mode === 'text' || mode === 'hex' || mode === 'regex') {
          this.findState.mode = mode;
          this.findState.shownCount = FIND_PAGE_SIZE;
          this.findState.activeIndex = 0;
          this.runFindSearch();
          this.host.renderAll();
        }
        return true;
      }
      case 'find-clear': {
        this.findState.query = '';
        this.findState.shownCount = FIND_PAGE_SIZE;
        this.findState.activeIndex = 0;
        this.runFindSearch();
        this.host.renderAll();
        return true;
      }
      case 'find-prev': {
        const n = this.findState.results.length;
        if (n > 0) {
          this.findState.activeIndex = (this.findState.activeIndex - 1 + n) % n;
          if (this.findState.activeIndex >= this.findState.shownCount) {
            this.findState.shownCount = this.findState.activeIndex + 1;
          }
          this.host.renderAll();
          this.scrollActiveFindRowIntoView();
        }
        return true;
      }
      case 'find-next': {
        const n = this.findState.results.length;
        if (n > 0) {
          this.findState.activeIndex = (this.findState.activeIndex + 1) % n;
          if (this.findState.activeIndex >= this.findState.shownCount) {
            this.findState.shownCount = Math.min(n, this.findState.activeIndex + FIND_PAGE_SIZE);
          }
          this.host.renderAll();
          this.scrollActiveFindRowIntoView();
        }
        return true;
      }
      case 'find-select': {
        const idx = Number(el.dataset.idx);
        if (Number.isInteger(idx) && idx >= 0 && idx < this.findState.results.length) {
          this.findState.activeIndex = idx;
          this.findState.detailOpen = true;
          this.host.renderAll();
        }
        return true;
      }
      case 'find-detail': {
        const idx = Number(el.dataset.idx);
        if (Number.isInteger(idx) && idx >= 0 && idx < this.findState.results.length) {
          this.findState.activeIndex = idx;
          this.findState.detailOpen = true;
          this.host.renderAll();
        }
        return true;
      }
      case 'close-find-detail': {
        this.findState.detailOpen = false;
        this.host.renderAll();
        return true;
      }
      case 'find-more': {
        this.findState.shownCount += FIND_PAGE_SIZE;
        this.host.renderAll();
        return true;
      }
      case 'jump-string-search': {
        const q = el.dataset.query ?? this.file.filter.query;
        const mode = (el.dataset.mode as FindInFileMode | undefined) ?? 'text';
        this.findState.mode = mode;
        this.findState.query = q;
        this.findState.shownCount = FIND_PAGE_SIZE;
        this.findState.activeIndex = 0;
        this.runFindSearch();
        this.activeTab = 'strings';
        this.host.renderAll();
        const scroller = document.getElementById('main-scroll');
        if (scroller) scroller.scrollTop = 0;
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
      case 'chip-kind': {
        const k = el.dataset.kind ?? '';
        this.selectedKind = this.selectedKind === k ? '' : k;
        this.file.filter.kind = this.selectedKind;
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
        this.file.filter.kind = '';
        this.selectedCategory = '';
        this.selectedKind = '';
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
      case 'open-import': {
        const idx = Number(el.dataset.importIdx);
        const imp = Number.isInteger(idx) ? this.file.summary.dynamic.imports[idx] : undefined;
        if (imp) {
          this.findState.detailOpen = false;
          this.dataDetailSym = null;
          this.importDetailEntry = imp;
          this.detailOpen = true;
          this.isDisasmLoading = false;
          this.host.renderAll();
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
        this.dataDetailSym = null;
        this.importDetailEntry = null;
        this.host.renderAll();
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
    if (target.id === 'find-in-file-input') {
      this.findState.query = target.value;
      this.findState.shownCount = FIND_PAGE_SIZE;
      this.findState.activeIndex = 0;
      window.clearTimeout(this.findTimer);
      this.findTimer = window.setTimeout(() => {
        this.runFindSearch();
        this.refreshFindListOnly();
      }, 140);
      return true;
    }
    if (target.id === 'find-match-case') {
      this.findState.matchCase = target.checked;
      this.findState.activeIndex = 0;
      this.runFindSearch();
      this.host.renderAll();
      return true;
    }
    return false;
  }

  handleKeydown(e: KeyboardEvent, target: HTMLElement): boolean {
    if (e.key === 'Enter' && target.id === 'find-in-file-input') {
      window.clearTimeout(this.findTimer);
      this.runFindSearch();
      this.host.renderAll();
      return true;
    }
    return false;
  }

  private scrollActiveFindRowIntoView(): void {
    const active = document.querySelector<HTMLElement>('.find-row.is-active');
    active?.scrollIntoView({ block: 'nearest' });
  }

  private runFindSearch(): void {
    const { mode, query, matchCase } = this.findState;
    const rawStrings = this.file.summary.rawStrings;
    this.findState.error = null;
    this.findState.results = [];

    if (mode === 'text') {
      const q = query;
      if (!q) {
        this.findState.results = rawStrings.map((s, idx) => ({
          kind: 'string',
          offset: s.offset,
          addr: s.addr,
          length: s.length,
          preview: s.text,
          section: s.section,
          rawIndex: idx,
          count: s.count,
        }));
        return;
      }
      const needle = matchCase ? q : q.toLowerCase();
      for (let i = 0; i < rawStrings.length; i++) {
        const s = rawStrings[i];
        const hay = matchCase ? s.text : s.text.toLowerCase();
        const pos = hay.indexOf(needle);
        if (pos >= 0) {
          this.findState.results.push({
            kind: 'string',
            offset: s.offset,
            addr: s.addr,
            length: s.length,
            preview: s.text,
            section: s.section,
            rawIndex: i,
            count: s.count,
            matchStart: pos,
            matchLen: q.length,
          });
        }
      }
      return;
    }

    if (mode === 'regex') {
      if (!query) {
        this.findState.results = rawStrings.map((s, idx) => ({
          kind: 'string',
          offset: s.offset,
          addr: s.addr,
          length: s.length,
          preview: s.text,
          section: s.section,
          rawIndex: idx,
          count: s.count,
        }));
        return;
      }
      let re: RegExp;
      try {
        re = new RegExp(query, matchCase ? 'g' : 'gi');
      } catch (err) {
        this.findState.error = `Regex tidak valid: ${err instanceof Error ? err.message : String(err)}`;
        return;
      }
      for (let i = 0; i < rawStrings.length; i++) {
        const s = rawStrings[i];
        re.lastIndex = 0;
        const m = re.exec(s.text);
        if (m) {
          this.findState.results.push({
            kind: 'string',
            offset: s.offset,
            addr: s.addr,
            length: s.length,
            preview: s.text,
            section: s.section,
            rawIndex: i,
            count: s.count,
            matchStart: m.index,
            matchLen: Math.max(1, m[0].length),
          });
        }
      }
      return;
    }

    // HEX mode: scan entire file bytes
    const parsed = parseHexPattern(query);
    if (parsed.error) {
      this.findState.error = parsed.error;
      return;
    }
    if (parsed.bytes.length === 0) return;
    const rawBuf = this.host.getRawBytes(this.file.fileId);
    if (!rawBuf) {
      this.findState.error = 'Buffer file tidak tersedia untuk pencarian HEX.';
      return;
    }
    const matches = searchBytesInBuffer(
      new Uint8Array(rawBuf),
      parsed.bytes,
      this.file.summary.programHeaders,
      1000,
    );
    this.findState.results = matches.map((m) => ({
      kind: 'hex',
      offset: m.offset,
      addr: m.addr,
      length: m.length,
      preview: m.hexPreview,
      section: 'file-bytes',
    }));
  }

  private refreshFindListOnly(): void {
    if (this.activeTab !== 'strings') return;
    const total = this.findState.results.length;
    const shown = Math.min(total, this.findState.shownCount);
    const counter = document.querySelector('.find-counter');
    if (counter) {
      counter.textContent =
        total > 0
          ? `${formatNumber(this.findState.activeIndex + 1)} of ${formatNumber(total)}`
          : 'Tidak ada hasil';
    }
    const listEl = document.querySelector('.find-list');
    if (!listEl) {
      this.host.renderAll();
      return;
    }
    this.host.renderAll();
    const input = document.getElementById('find-in-file-input') as HTMLInputElement | null;
    if (input) {
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    }
    void shown;
  }

  private getFilteredSymbols(): UnifiedSymbol[] {
    const q = this.file.filter.query.trim().toLowerCase();
    const srcFilter = this.file.filter.source;
    const qHex = q.replace(/^0x/, '');
    const pool =
      this.selectedKind === 'IMPOR'
        ? this.importDisplaySymbols
        : this.selectedKind === ''
          ? [...this.file.summary.symbols, ...this.importDisplaySymbols]
          : this.file.summary.symbols;

    return pool.filter((s) => {
      if (srcFilter && this.selectedKind !== 'IMPOR' && s.source !== srcFilter) return false;
      if (this.selectedKind) {
        if (this.selectedKind === 'FUNC' && s.kind !== 'FUNC') return false;
        if (this.selectedKind === 'DATA' && s.kind !== 'DATA') return false;
        if (this.selectedKind === 'IMPOR' && s.kind !== 'IMPOR') return false;
      }
      if (this.selectedCategory && !symbolMatchesCategory(s.funcName, this.selectedCategory)) return false;
      if (!q) return true;
      if (s.fullName.toLowerCase().includes(q)) return true;
      if (s.address > 0 && s.address.toString(16).includes(qHex)) return true;
      const impIdx = this.importIndexBySym.get(s);
      if (impIdx !== undefined) {
        const imp = this.file.summary.dynamic.imports[impIdx];
        if (imp) {
          if (imp.library && imp.library.toLowerCase().includes(q)) return true;
          if (imp.label && imp.label.toLowerCase().includes(q)) return true;
          if (imp.gotAddr > 0 && imp.gotAddr.toString(16).includes(qHex)) return true;
          if (imp.pltAddr > 0 && imp.pltAddr.toString(16).includes(qHex)) return true;
        }
      }
      const cached = this.file.disasmCache.get(s.address);
      if (cached && cached.stringsXref.some((sx) => sx.value.toLowerCase().includes(q))) {
        return true;
      }
      return false;
    });
  }

  private renderSymbolTabStringMatches(): void {
    const q = this.file.filter.query.trim();
    const listEl = document.getElementById('symbols-list');
    if (!listEl || !q) return;

    const old = document.getElementById('sym-string-matches');
    if (old) old.remove();

    const needle = q.toLowerCase();
    const matchedStrings: FindInFileResultItem[] = [];
    const rawStrings = this.file.summary.rawStrings;
    for (let i = 0; i < rawStrings.length && matchedStrings.length < 30; i++) {
      const s = rawStrings[i];
      if (s.text.toLowerCase().includes(needle)) {
        matchedStrings.push({
          kind: 'string',
          offset: s.offset,
          addr: s.addr,
          length: s.length,
          preview: s.text,
          section: s.section,
          rawIndex: i,
        });
      }
    }

    const wrap = document.createElement('div');
    wrap.id = 'sym-string-matches';
    wrap.className = 'stack-8';
    wrap.style.marginTop = '12px';

    if (matchedStrings.length > 0) {
      const rows = matchedStrings
        .map(
          (m) => `<button type="button" class="xref-fn-btn" data-action="jump-string-search" data-mode="text" data-query="${escapeHtml(q)}">
            <span class="mono truncate">${escapeHtml(m.preview.slice(0, 80))}</span>
            <span class="mono muted tiny">${formatHex(m.addr || m.offset)}</span>
          </button>`,
        )
        .join('');
      wrap.innerHTML = `<div class="section-heading">String <span class="badge-green-sm">${matchedStrings.length}</span></div><div class="card card-pad-sm">${rows}</div>`;
      listEl.after(wrap);
      return;
    }

    if (this.loadedItems.length === 0) {
      const hexCheck = parseHexPattern(q);
      if (!hexCheck.error && hexCheck.bytes.length >= 2) {
        wrap.innerHTML = `<div class="card card-pad-sm"><button type="button" class="btn btn-secondary btn-block btn-h44" data-action="jump-string-search" data-mode="hex" data-query="${escapeHtml(q)}">Cari sebagai HEX di tab String</button></div>`;
        listEl.after(wrap);
      }
    }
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
      frag.appendChild(this.createNativeSymbolRow(sym, isSelected, fileId, fileName));
    }
    listEl.appendChild(frag);
    this.renderedCount = end;
    this.updateSymbolsFooter(this.renderedCount, total);
  }

  private createNativeSymbolRow(
    sym: UnifiedSymbol,
    isSelected: boolean,
    fileId?: string,
    fileName?: string,
  ): HTMLButtonElement {
    const btn = createSymbolRowElement(sym, isSelected, fileId, fileName);
    const kind = sym.kind ?? 'FUNC';
    const badgeCls =
      kind === 'FUNC'
        ? 'badge badge-kind-func'
        : kind === 'DATA'
          ? 'badge badge-kind-data'
          : kind === 'IMPOR'
            ? 'badge badge-kind-impor'
            : kind === 'INVALID_FUNC'
              ? 'badge badge-kind-invalid'
              : 'badge badge-kind-meta';

    const line1 = btn.querySelector('.sym-line1');
    if (line1) {
      const kBadge = document.createElement('span');
      kBadge.className = badgeCls;
      kBadge.textContent = kind;
      line1.appendChild(kBadge);
    }

    const metaEl = btn.querySelector('.sym-meta');
    if (metaEl) {
      if (kind === 'DATA') {
        const prev = sym.preview
          ? sym.previewIsAscii
            ? `"${sym.preview.slice(0, 32)}"`
            : sym.preview.slice(0, 24)
          : '';
        metaEl.textContent = prev ? `${sym.size}B · ${prev}` : `${sym.size}B`;
      } else if (kind === 'FUNC') {
        const cached = this.file.disasmCache.get(sym.address);
        metaEl.textContent = cached
          ? `${sym.size}B · ${cached.insnCount}i`
          : `${sym.size}B · belum disasm`;
      } else if (kind === 'INVALID_FUNC') {
        metaEl.textContent = `${sym.size}B · non-exec`;
      } else if (kind === 'IMPOR') {
        const impIdx = this.importIndexBySym.get(sym);
        if (impIdx !== undefined) {
          btn.dataset.action = 'open-import';
          btn.dataset.importIdx = String(impIdx);
          const imp = this.file.summary.dynamic.imports[impIdx];
          if (imp) {
            const addrEl = btn.querySelector('.sym-addr');
            if (addrEl) {
              addrEl.textContent = imp.gotAddr
                ? `GOT ${formatHex(imp.gotAddr)}`
                : imp.pltAddr
                  ? `PLT ${formatHex(imp.pltAddr)}`
                  : 'UND';
            }
            const parts: string[] = [];
            if (imp.library) parts.push(imp.library);
            parts.push(`${imp.callSites} calls`);
            metaEl.textContent = parts.join(' · ');
          }
        } else {
          metaEl.textContent = 'UND';
        }
      } else {
        metaEl.textContent = `${sym.size}B`;
      }
    }

    return btn;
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
      status.innerHTML = `<span><strong>${formatNumber(this.loadedItems.length)}</strong> ${showCross ? 'hasil lintas file' : 'simbol cocok'} <span class="badge-blue-sm">Simbol</span></span>${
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
    this.renderSymbolTabStringMatches();
    this.setupInfiniteScroll();
  }

  private getRelevantFuncAddresses(maxFuncs = 300): {
    addresses: number[];
    totalCandidates: number;
    capped: boolean;
  } {
    const summary = this.file.summary;
    const validFuncs = summary.symbols.filter((s) => s.kind === 'FUNC');
    const validFuncSet = new Set(validFuncs.map((s) => s.address));
    const symByAddr = new Map(validFuncs.map((s) => [s.address, s] as const));

    // Kumpulkan alamat string kategori crypto (termasuk penanda JCE/JNI) dan header/versi
    const targetStrAddrs = new Set<number>();
    for (const s of summary.rawStrings) {
      if (s.addr > 0 && CRYPTO_STRING_RE.test(s.text)) targetStrAddrs.add(s.addr);
    }
    for (const h of detectHeaderVersionStrings(summary.rawStrings, 100)) {
      if (h.addr > 0) targetStrAddrs.add(h.addr);
    }

    // Kumpulkan alamat PLT/GOT impor kategori crypto
    const cryptoImportAddrs = new Set<number>();
    for (const imp of summary.dynamic.imports) {
      if (classifyImportCategory(imp.name) === 'crypto') {
        if (imp.pltAddr > 0) cryptoImportAddrs.add(imp.pltAddr);
        if (imp.gotAddr > 0) cryptoImportAddrs.add(imp.gotAddr);
      }
    }

    // Urutan prioritas (insertion order): inti relevan -> caller (reverse callgraph) -> cache -> top prioritas
    const chosen = new Set<number>();
    const core = new Set<number>();

    // 1. Fungsi FUNC valid yang mereferensi string crypto/JCE atau header/versi
    for (const entry of summary.stringXrefGroups) {
      if (!targetStrAddrs.has(entry.addr)) continue;
      for (const fn of entry.functions) {
        if (validFuncSet.has(fn.addr)) core.add(fn.addr);
      }
    }
    // 2. Fungsi yang memanggil impor kripto (PLT/GOT)
    for (const [fromStr, targets] of Object.entries(summary.callGraph.callees)) {
      const fromAddr = Number(fromStr);
      if (!validFuncSet.has(fromAddr)) continue;
      if (targets.some((t) => cryptoImportAddrs.has(t))) core.add(fromAddr);
    }
    for (const a of core) chosen.add(a);

    // 3. Caller fungsi relevan hingga kedalaman 2 (reverse callgraph); simbol JNI Java_* didahulukan
    const callerTiers: number[][] = [[], []];
    let frontier = Array.from(core);
    const seenCallers = new Set<number>(core);
    for (let depth = 0; depth < 2; depth++) {
      const next: number[] = [];
      for (const target of frontier) {
        for (const caller of summary.callGraph.callers[target] ?? []) {
          if (seenCallers.has(caller) || !validFuncSet.has(caller)) continue;
          seenCallers.add(caller);
          callerTiers[depth].push(caller);
          next.push(caller);
        }
      }
      frontier = next;
    }
    const isJni = (a: number): boolean => /^Java_/.test(symByAddr.get(a)?.fullName ?? '');
    const jniCallers = [...callerTiers[0], ...callerTiers[1]].filter(isJni);
    for (const a of jniCallers) chosen.add(a);
    for (const a of callerTiers[0]) chosen.add(a);
    for (const a of callerTiers[1]) chosen.add(a);

    // 4. Fungsi yang sudah ada di cache (FUNC valid)
    for (const addr of this.file.disasmCache.keys()) {
      if (validFuncSet.has(addr)) chosen.add(addr);
    }
    // 5. Top prioritas (refStrings + callees + callers)
    const refCounts = new Map<number, number>();
    for (const entry of summary.stringXrefGroups) {
      for (const fn of entry.functions) {
        refCounts.set(fn.addr, (refCounts.get(fn.addr) ?? 0) + 1);
      }
    }
    const score = (a: number): number =>
      (refCounts.get(a) ?? 0) * 3 +
      (summary.callGraph.callees[a]?.length ?? 0) +
      (summary.callGraph.callers[a]?.length ?? 0);
    const ranked = [...validFuncs].sort((a, b) => score(b.address) - score(a.address) || b.size - a.size);
    for (const s of ranked.slice(0, maxFuncs)) {
      if (chosen.size >= maxFuncs) break;
      chosen.add(s.address);
    }

    const totalCandidates = chosen.size;
    const addresses = Array.from(chosen).slice(0, maxFuncs);
    return {
      addresses,
      totalCandidates,
      capped: totalCandidates > maxFuncs,
    };
  }

  /** Fungsi di cache yang terbaca kurang dari perkiraan ukuran simbol (mis. hasil batas lama 220 instruksi). */
  private isCachedDisasmIncomplete(addr: number): boolean {
    const cached = this.file.disasmCache.get(addr);
    if (!cached) return false;
    const sym = this.file.summary.symbols.find((s) => s.address === addr);
    if (!sym || sym.size <= 0) return false;
    const expected = Math.floor(sym.size / 4);
    return expected > 0 && cached.insnCount < expected * 0.995;
  }

  private async handleExportNativeZip(): Promise<void> {
    const MAX_AUTO_FUNCS = 300;
    const MAX_INSNS_PER_FUNC = 4000;
    const MAX_TOTAL_INSNS = 80000;
    this.host.setBusy(true, 'Mengidentifikasi fungsi relevan untuk auto-disasm…', 10);
    try {
      const extraWarnings: string[] = [];
      const plan = this.getRelevantFuncAddresses(MAX_AUTO_FUNCS);
      const retried = new Set<number>();
      const pendingAddrs = plan.addresses.filter((a) => {
        if (!this.file.disasmCache.has(a)) return true;
        const key = `${this.file.fileId}:${a}`;
        // Disasm lama yang terpotong diulang sekali (tanpa batas 220 instruksi)
        if (this.isCachedDisasmIncomplete(a) && !this.fullDisasmTried.has(key)) {
          this.fullDisasmTried.add(key);
          retried.add(a);
          return true;
        }
        return false;
      });

      if (plan.capped) {
        extraWarnings.push(
          `Auto-disasm dibatasi ke ${MAX_AUTO_FUNCS} fungsi relevan dari ${plan.totalCandidates} kandidat.`,
        );
      }

      if (pendingAddrs.length > 0) {
        this.host.updateProgress(
          `Auto-disasm ${pendingAddrs.length} fungsi relevan…`,
          25,
        );
        const res = await this.host.sendWorker({
          type: 'DISASM_BATCH',
          mode: 'native',
          requestId: this.host.nextReqId(),
          fileId: this.file.fileId,
          addresses: pendingAddrs,
          maxInstructionsPerFunc: MAX_INSNS_PER_FUNC,
          maxTotalInstructions: MAX_TOTAL_INSNS,
        });
        if (res.type === 'DISASM_BATCH_DONE') {
          for (const item of res.results) {
            if (item.instructions.length > 0) {
              this.file.disasmCache.set(item.symbolAddress, item);
              this.file.summary.disasmEngine = item.engine;
            }
          }
          if (res.results.length < pendingAddrs.length) {
            extraWarnings.push(
              `Auto-disasm parsial: ${res.results.length}/${pendingAddrs.length} fungsi selesai (batas total ${MAX_TOTAL_INSNS} instruksi atau fungsi ditolak guard).`,
            );
          }
        }
      }

      const validFuncSet = new Set(
        this.file.summary.symbols.filter((s) => s.kind === 'FUNC').map((s) => s.address),
      );
      const allValidDisasms = Array.from(this.file.disasmCache.values()).filter((d) =>
        validFuncSet.has(d.symbolAddress),
      );

      this.host.updateProgress('Membangun laporan alur, spesifikasi & mengompresi ZIP…', 92);
      const rawBuf = this.host.getRawBytes(this.file.fileId);
      const blob = await generateNativeExportZip(
        this.file.summary,
        allValidDisasms,
        rawBuf ? new Uint8Array(rawBuf) : null,
        extraWarnings,
      );
      const safeBase = this.file.fileName.replace(/[^a-zA-Z0-9._-]+/g, '_');
      triggerDownloadBlob(blob, `${safeBase}_native_analysis.zip`);
    } catch (err) {
      this.host.setError(`Ekspor nativeZip gagal: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      this.host.setBusy(false);
    }
  }
}
