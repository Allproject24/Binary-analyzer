import type { StringXrefGroupEntry } from '../../core/types/elf';
import { escapeHtml, formatHex, formatNumber } from '../../core/ui/format';
import {
  buildHexDumpWindow,
  type RawStringEntry,
} from '../parsers/rawStrings';
import type { FindInFileMode } from '../types';

export interface FindInFileResultItem {
  kind: 'string' | 'hex';
  offset: number;
  addr: number;
  length: number;
  preview: string;
  section: string;
  /** Index into summary.rawStrings (only for TEXT/REGEX matches). */
  rawIndex?: number;
  /** Duplicate occurrence count (only for TEXT/REGEX matches). */
  count?: number;
  /** Highlight range inside preview text (only for TEXT/REGEX). */
  matchStart?: number;
  matchLen?: number;
}

export interface FindInFileState {
  mode: FindInFileMode;
  query: string;
  matchCase: boolean;
  results: FindInFileResultItem[];
  activeIndex: number;
  shownCount: number;
  error: string | null;
  detailOpen: boolean;
}

const MAX_TEXT_PREVIEW = 80;

function escapeAndHighlight(
  text: string,
  matchStart?: number,
  matchLen?: number,
): string {
  const cut = text.length > MAX_TEXT_PREVIEW ? `${text.slice(0, MAX_TEXT_PREVIEW)}…` : text;
  if (
    matchStart === undefined ||
    matchLen === undefined ||
    matchLen <= 0 ||
    matchStart < 0 ||
    matchStart >= cut.length
  ) {
    return escapeHtml(cut);
  }
  const end = Math.min(cut.length, matchStart + matchLen);
  return `${escapeHtml(cut.slice(0, matchStart))}<mark class="find-mark">${escapeHtml(cut.slice(matchStart, end))}</mark>${escapeHtml(cut.slice(end))}`;
}

export function renderFindInFileDetail(
  item: FindInFileResultItem,
  rawStrings: RawStringEntry[],
  xrefByAddr: Map<number, StringXrefGroupEntry>,
  rawBytes: Uint8Array | null,
): string {
  const hexDumpHtml = rawBytes
    ? buildHexDumpWindow(rawBytes, item.offset, item.length, 64)
        .map((line) => {
          const hexCells = line.bytes
            .map(
              (c) =>
                `<span class="hd-byte${c.highlighted ? ' hd-hit' : ''}">${c.hex}</span>`,
            )
            .join(' ');
          const asciiCells = line.bytes
            .map(
              (c) =>
                `<span class="${c.highlighted ? 'hd-hit' : ''}">${escapeHtml(c.ascii)}</span>`,
            )
            .join('');
          return `<div class="hd-line mono">
            <span class="hd-off">${formatHex(line.offset)}</span>
            <span class="hd-hex">${hexCells}</span>
            <span class="hd-ascii">${asciiCells}</span>
          </div>`;
        })
        .join('')
    : '<div class="muted tiny">Buffer byte file tidak tersedia.</div>';

  let neighborsHtml = '';
  if (item.kind === 'string' && item.rawIndex !== undefined) {
    const startIdx = Math.max(0, item.rawIndex - 3);
    const endIdx = Math.min(rawStrings.length - 1, item.rawIndex + 3);
    const rows: string[] = [];
    for (let i = startIdx; i <= endIdx; i++) {
      const s = rawStrings[i];
      const isCurrent = i === item.rawIndex;
      const preview = s.text.length > 80 ? `${s.text.slice(0, 80)}…` : s.text;
      rows.push(`<div class="neighbor-row${isCurrent ? ' is-current' : ''}">
        <span class="mono muted tiny">${s.addr > 0 ? formatHex(s.addr) : formatHex(s.offset)}</span>
        <span class="mono tiny neighbor-text">${escapeHtml(preview)}</span>
      </div>`);
    }
    neighborsHtml = `
      <section class="section">
        <div class="section-heading">String Tetangga (±3)</div>
        <div class="card card-pad-sm stack-8">${rows.join('')}</div>
      </section>`;
  }

  const xref = item.addr > 0 ? xrefByAddr.get(item.addr) : undefined;
  const xrefHtml =
    xref && xref.functions.length > 0
      ? `<div class="xref-refs">
          ${xref.functions
            .map(
              (fn) => `<button type="button" class="xref-fn-btn" data-action="open-disasm" data-addr="${fn.addr}">
                <span class="mono truncate">${escapeHtml(fn.name)}</span>
                <span class="mono muted tiny">${formatHex(fn.addr)}</span>
              </button>`,
            )
            .join('')}
        </div>`
      : '<div class="muted tiny">(tidak direferensi instruksi)</div>';

  return `
    <div class="detail-view" role="dialog" aria-modal="true" aria-label="Detail Match">
      <header class="detail-topbar">
        <button type="button" class="back-btn" data-action="close-find-detail" aria-label="Kembali">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M15 18l-6-6 6-6" />
          </svg>
        </button>
        <div class="detail-title mono truncate">Offset ${formatHex(item.offset)}${item.addr > 0 ? ` · VA ${formatHex(item.addr)}` : ''}</div>
        <span class="badge badge-dyn">${item.kind.toUpperCase()}</span>
      </header>
      <div class="detail-scroll stack-12">
        <section class="section">
          <div class="section-heading">Hex Dump (64 byte)</div>
          <div class="card card-pad-sm hd-wrap">${hexDumpHtml}</div>
        </section>

        <section class="section">
          <div class="section-heading">Dipakai oleh</div>
          <div class="card card-pad-sm">${xrefHtml}</div>
        </section>

        ${neighborsHtml}
      </div>
    </div>
  `;
}

export function renderFindInFileView(
  state: FindInFileState,
  totalRawStrings: number,
  totalFoundBeforeCap: number,
): string {
  const total = state.results.length;
  const shown = Math.min(total, state.shownCount);
  const currentNum = total > 0 ? state.activeIndex + 1 : 0;
  const counterLabel =
    total > 0 ? `${formatNumber(currentNum)} of ${formatNumber(total)}` : 'Tidak ada hasil';

  const placeholder =
    state.mode === 'hex'
      ? 'Contoh: 48 4B 44 46 atau 0x484b4446…'
      : state.mode === 'regex'
        ? 'Contoh: ^HKDF|AES_256…'
        : 'Cari substring di seluruh raw string…';

  const modeBtn = (mode: FindInFileMode, label: string): string =>
    `<button type="button" class="find-mode-btn${state.mode === mode ? ' active' : ''}" data-action="find-mode" data-mode="${mode}">${label}</button>`;

  const errorHtml = state.error
    ? `<div class="find-error tiny">${escapeHtml(state.error)}</div>`
    : '';

  const rowsHtml = state.results
    .slice(0, shown)
    .map((item, idx) => {
      const isActive = idx === state.activeIndex;
      const vaBadge =
        item.addr > 0
          ? `<span class="va-badge mono">VA ${formatHex(item.addr)}</span>`
          : '';
      const countBadge =
        item.count && item.count > 1
          ? `<span class="meta-pill mono">×${item.count}</span>`
          : '';
      const previewHtml =
        item.kind === 'hex'
          ? `<span class="mono">${escapeHtml(item.preview)}</span>`
          : `<span class="mono">${escapeAndHighlight(item.preview, item.matchStart, item.matchLen)}</span>`;

      return `<div class="find-row${isActive ? ' is-active' : ''}" data-action="find-select" data-idx="${idx}">
        <div class="find-row-top">
          <div class="find-row-addrs">
            <span class="sym-addr mono">${formatHex(item.offset)}</span>
            ${vaBadge}
            <span class="meta-pill mono">${escapeHtml(item.section)}</span>
            ${countBadge}
          </div>
          <button type="button" class="btn-lihat" data-action="find-detail" data-idx="${idx}">Lihat</button>
        </div>
        <div class="find-row-preview">${previewHtml}</div>
      </div>`;
    })
    .join('');

  const loadMoreHtml =
    shown < total
      ? `<button type="button" class="btn btn-secondary btn-block btn-h44" data-action="find-more">Muat lebih banyak (+${Math.min(200, total - shown)})</button>`
      : '';

  const capNote =
    totalFoundBeforeCap > totalRawStrings
      ? ` (di-cap ${formatNumber(totalRawStrings)} dari ${formatNumber(totalFoundBeforeCap)} string)`
      : '';

  return `
    <div class="view-enter stack-12">
      <div class="find-panel card card-pad-sm stack-8">
        <div class="find-mode-row" role="group" aria-label="Mode pencarian">
          ${modeBtn('text', 'TEXT')}
          ${modeBtn('hex', 'HEX')}
          ${modeBtn('regex', 'REGEX')}
        </div>

        <div class="find-input-wrap">
          <svg class="find-search-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.5-3.5" />
          </svg>
          <input
            id="find-in-file-input"
            type="search"
            class="find-input"
            placeholder="${escapeHtml(placeholder)}"
            value="${escapeHtml(state.query)}"
            autocomplete="off"
            autocapitalize="none"
          />
          ${
            state.query
              ? `<button type="button" class="find-clear-btn" data-action="find-clear" aria-label="Hapus">×</button>`
              : ''
          }
        </div>

        <div class="find-controls-row">
          <span class="find-counter mono">${counterLabel}</span>
          <div class="find-nav-group">
            <button type="button" class="find-nav-btn" data-action="find-prev" aria-label="Hasil sebelumnya" ${total === 0 ? 'disabled' : ''}>∧</button>
            <button type="button" class="find-nav-btn" data-action="find-next" aria-label="Hasil berikutnya" ${total === 0 ? 'disabled' : ''}>∨</button>
            <label class="find-case-toggle">
              <input id="find-match-case" type="checkbox" ${state.matchCase ? 'checked' : ''} ${state.mode === 'hex' ? 'disabled' : ''} />
              <span>Match case</span>
            </label>
          </div>
        </div>

        ${errorHtml}
        <div class="muted tiny">Indeks: ${formatNumber(totalRawStrings)} raw string unik (<code>strings -n 4</code>)${capNote}</div>
      </div>

      <div class="find-list stack-8">
        ${
          total > 0
            ? rowsHtml
            : `<div class="center-state">${state.error ? 'Perbaiki pola pencarian di atas.' : 'Tidak ada hasil yang cocok.'}</div>`
        }
        ${loadMoreHtml}
      </div>
    </div>
  `;
}
