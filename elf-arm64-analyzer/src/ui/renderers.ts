import type {
  CrossFileSearchResult,
  DisasmFunctionResult,
  UnifiedSymbol,
} from '../types/elf';
import type { ActiveFileState, IndexedStringHit } from '../types/worker';
import {
  escapeHtml,
  formatBytes,
  formatHex,
  formatNumber,
  sourceBadgeClass,
} from './format';

export function renderOverview(file: ActiveFileState): string {
  const { summary } = file;
  const { header, buildInfo, gopclntab, sourceCounts } = summary;

  const warningsHtml =
    summary.warnings.length > 0
      ? `<div class="alert alert-warn">
          <strong>Catatan / Peringatan (${summary.warnings.length}):</strong>
          <ul>${summary.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul>
        </div>`
      : '';

  const neededHtml =
    header.dtNeeded.length > 0
      ? `<div class="chip-list">${header.dtNeeded
          .map((lib) => `<span class="chip mono">${escapeHtml(lib)}</span>`)
          .join('')}</div>`
      : '<span class="muted">Tidak ada DT_NEEDED (static binary).</span>';

  const deps = buildInfo.modules.filter((m) => m.kind === 'dep');
  const modsHtml =
    deps.length > 0
      ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>Modul</th><th>Versi</th><th>Replace / Checksum</th></tr></thead>
          <tbody>
            ${deps
              .slice(0, 120)
              .map(
                (m) => `<tr>
                  <td class="mono">${escapeHtml(m.path)}</td>
                  <td class="mono">${escapeHtml(m.version || '-')}</td>
                  <td class="mono muted">${escapeHtml(
                    m.replacePath
                      ? `=> ${m.replacePath} ${m.replaceVersion || ''}`
                      : m.sum || '-',
                  )}</td>
                </tr>`,
              )
              .join('')}
          </tbody>
        </table></div>
        ${deps.length > 120 ? `<p class="muted small">Menampilkan 120 dari ${deps.length} modul (seluruhnya tersedia di report.json / skeleton/go.mod).</p>` : ''}`
      : '<p class="muted">Tidak ada daftar modul dependensi.</p>';

  return `
    ${warningsHtml}
    <div class="grid-cards">
      <div class="stat-card">
        <div class="stat-label">Arsitektur</div>
        <div class="stat-value mono">${escapeHtml(header.eMachineName)}</div>
        <div class="stat-sub">${escapeHtml(header.eiClass)} · ${escapeHtml(header.eTypeName)}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Ukuran & Waktu Fase 1</div>
        <div class="stat-value">${formatBytes(header.fileSize)}</div>
        <div class="stat-sub">${summary.elapsedMs} ms (lokal di worker)</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Total Simbol</div>
        <div class="stat-value">${formatNumber(summary.symbols.length)}</div>
        <div class="stat-sub">${formatNumber(summary.packages.length)} paket Go</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Versi Go</div>
        <div class="stat-value mono">${escapeHtml(buildInfo.goVersion || 'Non-Go / stripped')}</div>
        <div class="stat-sub">${gopclntab.found ? `${escapeHtml(gopclntab.goFormat)} (${escapeHtml(gopclntab.source)})` : '.gopclntab tidak ditemukan'}</div>
      </div>
    </div>

    <div class="panel-grid">
      <section class="card">
        <h3>Header ELF64</h3>
        <dl class="kv-list">
          <dt>Entry Point</dt><dd class="mono">${formatHex(header.eEntry)}</dd>
          <dt>Endianness</dt><dd>${escapeHtml(header.eiData)}</dd>
          <dt>Program / Section Hdr</dt><dd>${header.ePhnum} PH / ${header.eShnum} SH</dd>
          <dt>SHA-256</dt><dd class="mono break-all">${escapeHtml(header.sha256)}</dd>
          <dt>SONAME</dt><dd class="mono">${escapeHtml(header.soname || '-')}</dd>
          <dt>DT_NEEDED</dt><dd>${neededHtml}</dd>
        </dl>
      </section>

      <section class="card">
        <h3>Metadata .go.buildinfo</h3>
        ${
          buildInfo.found
            ? `<dl class="kv-list">
                <dt>Main Path</dt><dd class="mono break-all">${escapeHtml(buildInfo.mainPath || '-')}</dd>
                <dt>Main Version</dt><dd class="mono">${escapeHtml(buildInfo.mainVersion || '-')}</dd>
                <dt>-buildmode</dt><dd class="mono">${escapeHtml(buildInfo.buildMode || '-')}</dd>
                <dt>-tags</dt><dd class="mono">${escapeHtml(buildInfo.tags || '-')}</dd>
                <dt>CGO_ENABLED</dt><dd class="mono">${escapeHtml(buildInfo.cgoEnabled || '-')}</dd>
                <dt>GOOS / GOARCH</dt><dd class="mono">${escapeHtml(buildInfo.goos || '-')} / ${escapeHtml(buildInfo.goarch || '-')}</dd>
                <dt>GOARM64</dt><dd class="mono">${escapeHtml(buildInfo.goarm64 || '-')}</dd>
                <dt>Compiler / VCS</dt><dd class="mono">${escapeHtml(buildInfo.compiler || '-')} ${buildInfo.vcsRevision ? `· ${escapeHtml(buildInfo.vcsRevision.slice(0, 12))}` : ''}</dd>
              </dl>`
            : '<p class="muted">Section <code>.go.buildinfo</code> tidak ditemukan pada biner ini.</p>'
        }
      </section>
    </div>

    <div class="panel-grid">
      <section class="card">
        <h3>Statistik Sumber Simbol</h3>
        <div class="source-grid">
          <div class="src-item"><span class="badge badge-go">gopclntab</span><strong>${formatNumber(sourceCounts.gopclntab)}</strong></div>
          <div class="src-item"><span class="badge badge-dyn">dynsym</span><strong>${formatNumber(sourceCounts.dynsym)}</strong></div>
          <div class="src-item"><span class="badge badge-plt">plt</span><strong>${formatNumber(sourceCounts.plt)}</strong></div>
          <div class="src-item"><span class="badge badge-unwind">unwind</span><strong>${formatNumber(sourceCounts.unwind)}</strong></div>
          <div class="src-item"><span class="badge badge-bl">bl-target</span><strong>${formatNumber(sourceCounts['bl-target'])}</strong></div>
        </div>
      </section>

      <section class="card">
        <h3>Header .gopclntab</h3>
        ${
          gopclntab.found
            ? `<dl class="kv-list">
                <dt>Magic / Format</dt><dd class="mono">${escapeHtml(gopclntab.magic)} (${escapeHtml(gopclntab.goFormat)})</dd>
                <dt>Sumber</dt><dd class="mono">${escapeHtml(gopclntab.source)} @ ${formatHex(gopclntab.offset)}</dd>
                <dt>ptrSize / minLC</dt><dd class="mono">${gopclntab.ptrSize} / ${gopclntab.minLC}</dd>
                <dt>nfunc / nfiles</dt><dd class="mono">${formatNumber(gopclntab.nfunc)} / ${formatNumber(gopclntab.nfiles)}</dd>
                <dt>textStart</dt><dd class="mono">${formatHex(gopclntab.textStart)}</dd>
                <dt>funcnameOff / pclnOff</dt><dd class="mono">${formatHex(gopclntab.funcnameOffset)} / ${formatHex(gopclntab.pclnOffset)}</dd>
              </dl>`
            : '<p class="muted">Tabel <code>.gopclntab</code> tidak ditemukan.</p>'
        }
      </section>
    </div>

    <section class="card">
      <h3>Daftar Modul Dependensi (${deps.length})</h3>
      ${modsHtml}
    </section>
  `;
}

export function renderPackagesAndFunctions(
  file: ActiveFileState,
  filteredSymbols: UnifiedSymbol[],
  crossFileResults: CrossFileSearchResult[],
): string {
  const { summary, selectedPkg, filter } = file;
  const pkgs = summary.packages.slice(0, 400);

  const pkgOptions = pkgs
    .map(
      (p) =>
        `<option value="${escapeHtml(p.name)}" ${filter.pkg === p.name ? 'selected' : ''}>${escapeHtml(p.name)} (${p.funcCount})</option>`,
    )
    .join('');

  const sidebarItems = pkgs
    .map(
      (p) => `
      <button class="pkg-item ${selectedPkg === p.name ? 'active' : ''}" data-pkg="${escapeHtml(p.name)}">
        <div class="pkg-name mono">${escapeHtml(p.name)}</div>
        <div class="pkg-meta">
          <span>${p.funcCount} fn</span>
          <span>${formatBytes(p.totalSize)}</span>
          <span>${formatNumber(p.insnCount)} insn</span>
        </div>
        <div class="pkg-range mono">${formatHex(p.startAddress)} – ${formatHex(p.endAddress)}</div>
      </button>`,
    )
    .join('');

  const showCross = filter.crossFile && filter.query.trim().length > 0;
  const listHtml = showCross
    ? `<div class="table-wrap"><table class="data-table">
        <thead><tr><th>Berkas</th><th>Alamat</th><th>Paket / Fungsi</th><th>Ukuran</th><th>Sumber</th></tr></thead>
        <tbody>
          ${
            crossFileResults.length > 0
              ? crossFileResults
                  .slice(0, 300)
                  .map(
                    (r) => `<tr class="clickable-row" data-jump-file="${escapeHtml(r.fileId)}" data-jump-addr="${r.symbol.address}">
                      <td class="mono small">${escapeHtml(r.fileName)}</td>
                      <td class="mono">${formatHex(r.symbol.address)}</td>
                      <td>
                        <div class="mono fn-name">${escapeHtml(r.symbol.funcName)}</div>
                        <div class="muted small mono">${escapeHtml(r.symbol.pkgName)}</div>
                      </td>
                      <td class="mono">${r.symbol.size} B</td>
                      <td><span class="${sourceBadgeClass(r.symbol.source)}">${escapeHtml(r.symbol.source)}</span></td>
                    </tr>`,
                  )
                  .join('')
              : '<tr><td colspan="5" class="muted center">Tidak ada hasil lintas file.</td></tr>'
          }
        </tbody>
      </table></div>`
    : `<div class="table-wrap"><table class="data-table">
        <thead><tr><th>Alamat</th><th>Nama Fungsi</th><th>Paket</th><th>Ukuran</th><th>Insn</th><th>Sumber</th></tr></thead>
        <tbody>
          ${
            filteredSymbols.length > 0
              ? filteredSymbols
                  .slice(0, 350)
                  .map(
                    (s) => `<tr class="clickable-row ${file.selectedSymbol?.address === s.address ? 'row-selected' : ''}" data-open-addr="${s.address}">
                      <td class="mono">${formatHex(s.address)}</td>
                      <td class="mono fn-name">${escapeHtml(s.funcName)}</td>
                      <td class="mono muted small">${escapeHtml(s.pkgName)}</td>
                      <td class="mono">${s.size} B</td>
                      <td class="mono">${s.insnCount}</td>
                      <td><span class="${sourceBadgeClass(s.source)}">${escapeHtml(s.source)}</span></td>
                    </tr>`,
                  )
                  .join('')
              : '<tr><td colspan="6" class="muted center">Tidak ada simbol yang cocok dengan filter saat ini.</td></tr>'
          }
        </tbody>
      </table></div>
      ${filteredSymbols.length > 350 ? `<p class="muted small pad-top">Menampilkan 350 dari ${formatNumber(filteredSymbols.length)} simbol. Persempit pencarian atau pilih paket.</p>` : ''}`;

  return `
    <div class="toolbar card">
      <input
        id="search-input"
        type="search"
        class="input"
        placeholder="Cari nama fungsi, paket, alamat 0x..., atau teks string…"
        value="${escapeHtml(filter.query)}"
      />
      <select id="filter-pkg" class="select">
        <option value="">Semua Paket (${summary.packages.length})</option>
        ${pkgOptions}
      </select>
      <select id="filter-source" class="select">
        <option value="">Semua Sumber</option>
        <option value="gopclntab" ${filter.source === 'gopclntab' ? 'selected' : ''}>gopclntab</option>
        <option value="dynsym" ${filter.source === 'dynsym' ? 'selected' : ''}>dynsym</option>
        <option value="plt" ${filter.source === 'plt' ? 'selected' : ''}>plt</option>
        <option value="unwind" ${filter.source === 'unwind' ? 'selected' : ''}>unwind</option>
        <option value="bl-target" ${filter.source === 'bl-target' ? 'selected' : ''}>bl-target</option>
      </select>
      <label class="checkbox-label">
        <input id="filter-cross" type="checkbox" ${filter.crossFile ? 'checked' : ''} />
        Lintas file
      </label>
    </div>

    <div class="split-layout">
      <aside class="card pkg-sidebar">
        <div class="sidebar-head">
          <strong>Paket Go</strong>
          <button class="btn-link" id="clear-pkg-btn">Reset</button>
        </div>
        <div class="pkg-list">${sidebarItems}</div>
      </aside>
      <section class="card fn-panel">
        <div class="sidebar-head">
          <strong>${showCross ? `Hasil Lintas File (${crossFileResults.length})` : `Simbol / Fungsi (${formatNumber(filteredSymbols.length)})`}</strong>
          <span class="muted small">Klik baris untuk membuka disassembly teranotasi</span>
        </div>
        ${listHtml}
      </section>
    </div>
  `;
}

export function renderDisasmView(
  file: ActiveFileState,
  disasm: DisasmFunctionResult | null,
  loading: boolean,
): string {
  if (loading) {
    return `<div class="card center pad-lg">
      <div class="spinner"></div>
      <p>Melakukan disassembly & anotasi ARM64 di Web Worker…</p>
    </div>`;
  }

  if (!disasm) {
    return `<div class="card center pad-lg">
      <p class="muted">Pilih salah satu fungsi dari tab <strong>Paket & Fungsi</strong> atau simbolisasi alamat di tab <strong>Simbolisasi Log</strong> untuk melihat disassembly ARM64 teranotasi.</p>
    </div>`;
  }

  const warnHtml =
    disasm.warnings.length > 0
      ? `<div class="alert alert-info small">${disasm.warnings.map((w) => escapeHtml(w)).join('<br/>')}</div>`
      : '';

  const rowsHtml = disasm.instructions
    .map((insn) => {
      const targetBtn =
        insn.targetAddr && insn.targetSymbol
          ? `<button class="btn-inline mono" data-open-addr="${insn.targetAddr}">→ ${escapeHtml(insn.targetSymbol)}</button>`
          : insn.annotation
            ? `<span class="${insn.refString ? 'ann-str' : 'ann-comment'}">${escapeHtml(insn.annotation)}</span>`
            : '';
      return `<tr>
        <td class="mono addr-col">${formatHex(insn.address)}</td>
        <td class="mono bytes-col">${escapeHtml(insn.bytesHex)}</td>
        <td class="mono mnem-col">${escapeHtml(insn.mnemonic)}</td>
        <td class="mono ops-col">${escapeHtml(insn.opStr)}</td>
        <td class="mono ann-col">${targetBtn}</td>
      </tr>`;
    })
    .join('');

  const xrefHtml =
    disasm.stringsXref.length > 0
      ? `<section class="card">
          <h3>Referensi String & Konstanta (${disasm.stringsXref.length})</h3>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Alamat Data</th><th>Section</th><th>Encoding</th><th>Nilai</th></tr></thead>
            <tbody>
              ${disasm.stringsXref
                .map(
                  (sx) => `<tr>
                    <td class="mono">${formatHex(sx.address)}</td>
                    <td class="mono small">${escapeHtml(sx.section)}</td>
                    <td><span class="badge">${escapeHtml(sx.encoding)}</span></td>
                    <td class="mono break-all">${escapeHtml(sx.value)}</td>
                  </tr>`,
                )
                .join('')}
            </tbody>
          </table></div>
        </section>`
      : '';

  return `
    ${warnHtml}
    <section class="card">
      <div class="disasm-header">
        <div>
          <h3 class="mono">${escapeHtml(disasm.symbolName)}</h3>
          <div class="muted small mono">
            Paket: ${escapeHtml(disasm.pkgName)} · Rentang: ${formatHex(disasm.symbolAddress)} – ${formatHex(disasm.endAddress)} · ${disasm.size} byte · ${disasm.insnCount} instruksi
          </div>
        </div>
        <span class="badge ${disasm.engine === 'capstone' ? 'badge-go' : 'badge-warn'}">
          Engine: ${escapeHtml(disasm.engine)}
        </span>
      </div>
      <div class="table-wrap disasm-wrap">
        <table class="disasm-table">
          <thead><tr><th>Alamat</th><th>Byte</th><th>Mnem</th><th>Operand</th><th>Anotasi / Target</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    </section>
    ${xrefHtml}
  `;
}

export function renderStringsTab(
  hits: IndexedStringHit[],
  query: string,
  loading: boolean,
): string {
  return `
    <div class="toolbar card">
      <input
        id="strings-search-input"
        type="search"
        class="input"
        placeholder="Cari isi string di .rodata / .data / .go.buildinfo…"
        value="${escapeHtml(query)}"
      />
      <button id="strings-search-btn" class="btn btn-primary">Cari String</button>
    </div>
    <section class="card">
      <div class="sidebar-head">
        <strong>Indeks String (${hits.length} hasil)</strong>
        <span class="muted small">${loading ? 'Memindai…' : 'Maks. 400 hasil per pencarian'}</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Alamat</th><th>Section</th><th>Nilai String</th></tr></thead>
          <tbody>
            ${
              hits.length > 0
                ? hits
                    .map(
                      (h) => `<tr>
                        <td class="mono">${formatHex(h.address)}</td>
                        <td class="mono small">${escapeHtml(h.section)}</td>
                        <td class="mono break-all">${escapeHtml(h.value)}</td>
                      </tr>`,
                    )
                    .join('')
                : `<tr><td colspan="3" class="muted center">${loading ? 'Memindai section data…' : 'Klik "Cari String" untuk memindai .rodata/.data.'}</td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>
  `;
}

export function renderSymbolizerTab(
  rawInput: string,
  resultsHtml: string,
): string {
  return `
    <section class="card">
      <h3>Simbolisasi Log Error / Stack Trace</h3>
      <p class="muted small">Tempel alamat hex (mis. <code>0x00401a2c</code>) atau blok stack trace panic Go. Aplikasi akan memetakan setiap alamat ke paket, fungsi Go, offset instruksi, dan string terkait (jika sudah di-cache disassembly).</p>
      <textarea
        id="symbolize-input"
        class="textarea mono"
        rows="6"
        placeholder="Contoh:&#10;pc=0x00401a2c&#10;main.handleRequest+0x44 (0x00402104)&#10;0x00450f10"
      >${escapeHtml(rawInput)}</textarea>
      <div class="action-row">
        <button id="symbolize-btn" class="btn btn-primary">Simbolisasi Alamat</button>
      </div>
    </section>
    <div id="symbolize-output">${resultsHtml}</div>
  `;
}
