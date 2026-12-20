import { escapeHtml, formatHex, formatNumber, shortPkgName } from '../../core/ui/format';
import { renderSearchInput } from '../../core/ui/components';
import type { GoStructType, GoTypesParseResult } from '../types';

export function renderGoTypesListView(
  goTypes: GoTypesParseResult,
  query: string,
  pkgFilter: string,
): string {
  if (!goTypes.found || goTypes.structs.length === 0) {
    const msg =
      goTypes.error ||
      goTypes.warning ||
      'Tidak ada metadata runtime type struct Go yang ditemukan pada biner ini.';
    const steps = goTypes.diagnostics?.steps ?? [];
    const stepsHtml =
      steps.length > 0
        ? `<ul class="alert-list muted tiny">${steps.map((s) => `<li>${escapeHtml(s)}</li>`).join('')}</ul>`
        : '';
    return `
      <div class="view-enter stack-12">
        <section class="section">
          <div class="section-heading">Go Types</div>
          <div class="card card-pad-sm">
            <div class="center-state">
              <p class="mono"><strong>Metadata tipe tidak tersedia</strong></p>
              <p class="muted small">${escapeHtml(msg)}</p>
              ${stepsHtml}
            </div>
          </div>
        </section>
      </div>
    `;
  }

  const pkgCounts = new Map<string, number>();
  for (const st of goTypes.structs) {
    pkgCounts.set(st.pkgPath, (pkgCounts.get(st.pkgPath) ?? 0) + 1);
  }
  const topPkgs = Array.from(pkgCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 8);

  const q = query.trim().toLowerCase();
  const filtered = goTypes.structs.filter((st) => {
    if (pkgFilter && st.pkgPath !== pkgFilter) return false;
    if (!q) return true;
    if (st.fullName.toLowerCase().includes(q)) return true;
    if (st.pkgPath.toLowerCase().includes(q)) return true;
    return st.fields.some(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        f.typName.toLowerCase().includes(q) ||
        f.tag.toLowerCase().includes(q) ||
        f.jsonTag.toLowerCase().includes(q),
    );
  });

  const pkgChipsHtml = [
    `<button type="button" class="filter-chip${!pkgFilter ? ' active' : ''}" data-action="chip-type-pkg" data-pkg="">Semua Paket</button>`,
    ...topPkgs.map(
      ([pkg, cnt]) =>
        `<button type="button" class="filter-chip${pkgFilter === pkg ? ' active' : ''}" data-action="chip-type-pkg" data-pkg="${escapeHtml(pkg)}" title="${escapeHtml(pkg)}">${escapeHtml(shortPkgName(pkg))}<span class="chip-count">${cnt}</span></button>`,
    ),
  ].join('');

  const listHtml = filtered
    .slice(0, 200)
    .map(
      (st) => `<button type="button" class="sym-row" data-action="open-struct" data-type-addr="${st.typeOffset}">
        <div class="sym-line1">
          <span class="sym-addr mono">${formatHex(st.typeOffset)}</span>
          <span class="meta-pill mono">${st.size} B · ${st.fields.length} field</span>
          ${st.hasJsonTag ? '<span class="badge-green-sm">JSON tag</span>' : ''}
        </div>
        <div class="sym-line2 mono">${escapeHtml(st.fullName)}</div>
        <div class="sym-line3">
          <span class="sym-pkg mono">${escapeHtml(st.pkgPath)}</span>
        </div>
      </button>`,
    )
    .join('');

  const moreNote =
    filtered.length > 200
      ? `<p class="muted tiny center-state">Menampilkan 200 dari ${formatNumber(filtered.length)} struct. Gunakan pencarian atau filter paket.</p>`
      : '';

  const diagSteps = goTypes.diagnostics?.steps ?? [];
  const diagHtml =
    diagSteps.length > 0
      ? `<section class="section">
          <div class="section-heading">Diagnostik Pemulihan Tipe</div>
          <div class="card card-pad-sm">
            <ul class="alert-list muted tiny">${diagSteps.map((s) => `<li>${escapeHtml(s)}</li>`).join('')}</ul>
          </div>
        </section>`
      : '';
  const sparseHtml = goTypes.warning
    ? `<div class="alert alert-warn"><div class="alert-title">Catatan diagnostik</div>${escapeHtml(goTypes.warning)}</div>`
    : '';

  return `
    <div class="view-enter stack-12">
      ${sparseHtml}
      <div class="sticky-controls">
        ${renderSearchInput({
          id: 'type-search-input',
          value: query,
          placeholder: 'Cari struct, field, atau json tag…',
          clearAction: 'clear-type-search',
        })}
        <div class="chip-row" aria-label="Filter paket struct">${pkgChipsHtml}</div>
        <div class="list-status">
          <span><strong>${formatNumber(filtered.length)}</strong> struct cocok</span>
          <span>Tap struct untuk lihat field &amp; offset</span>
        </div>
      </div>

      <div class="sym-list">
        ${listHtml || '<div class="center-state">Tidak ada struct yang cocok.</div>'}
      </div>
      ${moreNote}
      ${diagHtml}
    </div>
  `;
}

export function renderGoStructDetailView(
  st: GoStructType,
  structsByAddr: Map<number, GoStructType>,
): string {
  const rowsHtml = st.fields
    .map((f) => {
      const targetStruct = f.isStructRef && f.typOffset > 0 ? structsByAddr.get(f.typOffset) : undefined;
      const typCell = targetStruct
        ? `<button type="button" class="btn-link mono" data-action="open-struct" data-type-addr="${targetStruct.typeOffset}">${escapeHtml(f.typName)} →</button>`
        : `<span class="mono">${escapeHtml(f.typName)}</span>`;
      const tagText = f.tag ? f.tag : f.jsonTag ? `json:"${f.jsonTag}"` : '-';

      return `<tr>
        <td class="mono">${escapeHtml(f.name)}</td>
        <td>${typCell}</td>
        <td class="mono">${formatHex(f.offset, 4)} (${f.offset})</td>
        <td class="mono">${escapeHtml(tagText)}</td>
      </tr>`;
    })
    .join('');

  return `
    <div class="detail-view" role="dialog" aria-modal="true" aria-label="Detail Struct Go">
      <header class="detail-topbar">
        <button type="button" class="back-btn" data-action="close-struct-detail" aria-label="Kembali">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M15 18l-6-6 6-6" />
          </svg>
        </button>
        <div class="detail-title mono truncate">${escapeHtml(st.fullName)}</div>
        ${st.hasJsonTag ? '<span class="badge-green-sm">JSON tag</span>' : '<span class="badge badge-go">struct</span>'}
      </header>
      <div class="detail-scroll stack-12">
        <div class="card card-pad-sm detail-meta">
          <div class="detail-pkg mono truncate">${escapeHtml(st.pkgPath)}</div>
          <div class="chip-wrap detail-pills">
            <span class="meta-pill mono">_type ${formatHex(st.typeOffset)}</span>
            <span class="meta-pill mono">${st.size} byte</span>
            <span class="meta-pill">${st.fields.length} field</span>
          </div>
        </div>

        <section class="section">
          <div class="section-heading">Daftar Field (${st.fields.length})</div>
          <div class="card card-pad-sm">
            <div class="dyn-scroll">
              <table class="dyn-table">
                <thead><tr><th>Nama</th><th>Tipe</th><th>Offset</th><th>Tag</th></tr></thead>
                <tbody>${rowsHtml || '<tr><td colspan="4" class="muted">Struct tanpa field (empty struct).</td></tr>'}</tbody>
              </table>
            </div>
          </div>
        </section>
      </div>
    </div>
  `;
}
