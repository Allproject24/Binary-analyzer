# ELF ARM64 Analyzer (PWA)

Aplikasi web statis offline-first (Progressive Web App) untuk menganalisis, menyimbolisasi stack trace, dan mendokumentasikan berkas biner **ELF ARM64/AArch64** (khususnya biner **Go `arm64-v8a`** berukuran 10–50 MB).

Seluruh proses analisis berjalan **100% lokal di browser** menggunakan Web Worker dan WebAssembly. Tidak ada upload berkas, login, database, ataupun telemetry.

## Fitur Utama

1. **Header ELF & Metadata Build Go**:
   - Identifikasi `e_machine`, tipe (`EXEC`/`DYN`/`REL`), endianness, entry point, ukuran, SHA-256 (Web Crypto API), dan `DT_NEEDED`.
   - Parser `.go.buildinfo` (Go 1.18–1.26, varint modinfo): versi Go, main path, `-buildmode`, `-tags`, `CGO_ENABLED`, `GOOS`, `GOARCH`, `GOARM64`, dan daftar modul/dependensi.
2. **Parser `.gopclntab` (Go 1.18–1.26)**:
   - Membaca section `.gopclntab` secara langsung, dengan fallback pemindaian magic little-endian `0xfffffff1` (Go 1.20+) dan `0xfffffff0` (Go 1.18–1.19).
   - Membaca `pcHeader` (`ptrSize`, `nfunc`, `textStart`, `funcnameOffset`, `pclnOffset`), `functab`, serta `_func.nameOff` untuk memetakan alamat entry ke nama paket dan fungsi Go asli.
3. **Penggabungan Simbol**:
   - Menggabungkan simbol dari `.gopclntab`, `.dynsym`, `.plt`/`.plt.got`, `.eh_frame`, dan target `BL`/`B`.
   - Deduplikasi per alamat dengan prioritas: `.gopclntab` > `.dynsym` > `plt` > `unwind` > `bl-target` (`sub_<alamat>`).
4. **Disassembler ARM64 + Anotasi**:
   - Menggunakan `@alexaltea/capstone-js` 5.0.9 (ARM64, mode detail: operand + `regs_access`) jika tersedia, dengan fallback decoder AArch64 ringan bawaan (mendukung `ADRP`, `ADR`, `ADD`, `SUB`, `LDR`/`STR`, `LDP`/`STP`, `BL`, `B`, `B.cond`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `MOVZ`/`MOVN`/`MOVK`, `RET`, dan lainnya).
   - Resolusi pasangan `ADRP+ADD`, `ADR`, dan `LDR` literal ke string printable atau hex di `.rodata`/`.data`.
   - Resolusi target `BL`/`B` ke nama paket dan fungsi.
5. **Pengelompokan Paket, Pencarian & Filter**:
   - Pengelompokan per paket Go lengkap dengan rentang alamat, total ukuran, jumlah fungsi, dan estimasi/jumlah instruksi.
   - Pencarian case-insensitive instan untuk nama fungsi, nama paket, alamat hex (`0x...`), dan isi string.
   - Filter per paket dan per sumber simbol (`gopclntab`, `dynsym`, `plt`, `unwind`, `bl-target`).
6. **Ekspor ZIP**:
   - `report.json`, `symbols.csv`, `strings_xref.json`, `disasm_resolved.md`, `disasm_resolved.txt`.
   - Folder `skeleton/` berisi berkas `.go` deklarasi fungsi per paket, `.s` assembly, dan `go.mod`.
7. **Performa 2 Fase & Multi-File**:
   - Fase 1 cepat: membaca header, buildinfo, dan simbol di Web Worker sehingga UI segera responsif.
   - Fase 2 on-demand: disassembly + anotasi dihitung saat fungsi dibuka atau saat ekspor ZIP.
   - Mendukung drag-and-drop banyak berkas ELF, tab file aktif, dan pencarian lintas file.
8. **PWA Offline-First**:
   - Dapat dipasang (installable) dan bekerja offline setelah kunjungan pertama menggunakan Service Worker cache-first (`vite-plugin-pwa`).

## Instalasi & Pengembangan

Pastikan Node.js 18+ (disarankan 20+) sudah terpasang.

```bash
npm install
npm run dev
```

Buka URL lokal yang ditampilkan Vite (biasanya `http://localhost:5173`).

## Build & Preview Produksi

```bash
npm run build
npm run preview
```

Hasil build statis tersimpan di folder `dist/`.

## Deploy ke Vercel

1. Ekstrak ZIP proyek dan push ke repositori GitHub/GitLab/Bitbucket (atau gunakan Vercel CLI).
2. Di Vercel, pilih proyek dan pastikan pengaturan berikut (sudah dikonfigurasi otomatis via `vercel.json`):
   - **Framework Preset**: `Vite`
   - **Build Command**: `npm run build`
   - **Output Directory**: `dist`
3. Atau deploy langsung via Vercel CLI:
   ```bash
   npx vercel --prod
   ```

`vercel.json` sudah menyertakan header cache `max-age=0, must-revalidate` untuk `/sw.js`, cache immutable untuk `/assets/*`, serta security headers (`nosniff`, `DENY`, `no-referrer`, `COOP`, `COEP`).

## Tahap 2A — dukungan .so native

- Parser hybrid: DT_* via PT_DYNAMIC bila section header hilang (SONAME, build-id, `.note.android.ident`).
- Relokasi AArch64: `.rela.dyn`, `.rela.plt`, `.rel.dyn`, Android packed (APS2), dan RELR.
- Stub PLT dikenali lewat Capstone detail (hanya rentang `.plt`) lalu dipetakan PLT -> GOT -> relokasi -> impor; `bl` ke PLT dianotasi `nama@lib`.
- Panel "Impor/Ekspor" di tab Ringkasan; ZIP ekspor menambah `imports.csv`, `exports.csv`, `relocations.csv`, `summary_extra.json`.
