# Ikon PWA

Proyek ini menggunakan ikon SVG (`icon-192.svg` dan `icon-512.svg`) agar ukuran repositori ringan tanpa base64 besar.

Jika Anda membutuhkan berkas PNG untuk kompatibilitas perangkat lawas (iOS/Android tertentu), Anda dapat mengonversinya dengan salah satu perintah berikut:

## Menggunakan ImageMagick
```bash
magick -background none public/icons/icon-192.svg -resize 192x192 public/icons/icon-192.png
magick -background none public/icons/icon-512.svg -resize 512x512 public/icons/icon-512.png
```

## Menggunakan Inkscape
```bash
inkscape public/icons/icon-192.svg --export-type=png --export-width=192 --export-filename=public/icons/icon-192.png
inkscape public/icons/icon-512.svg --export-type=png --export-width=512 --export-filename=public/icons/icon-512.png
```

## Menggunakan rsvg-convert
```bash
rsvg-convert -w 192 -h 192 public/icons/icon-192.svg -o public/icons/icon-192.png
rsvg-convert -w 512 -h 512 public/icons/icon-512.svg -o public/icons/icon-512.png
```

Setelah membuat file PNG, tambahkan entri PNG ke array `manifest.icons` di `vite.config.ts`.
