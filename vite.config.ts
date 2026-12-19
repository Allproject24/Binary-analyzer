import { defineConfig } from 'vite';
import { VitePWA } from 'vite-plugin-pwa';

export default defineConfig({
  base: '/',
  optimizeDeps: {
    // @alexaltea/capstone-js adalah bundle CJS (Emscripten): harus ikut pre-bundling dev agar
    // dapat di-import sebagai ESM. File .wasm dimuat lewat `?url` + locateFile (lihat capstoneBridge).
    include: ['@alexaltea/capstone-js'],
  },
  worker: {
    format: 'es',
  },
  build: {
    outDir: 'dist',
    target: 'es2022',
    chunkSizeWarningLimit: 4096,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('@alexaltea/capstone-js')) {
            return 'wasm-capstone';
          }
          if (id.includes('jszip')) {
            return 'vendor-jszip';
          }
          if (id.includes('elfy')) {
            return 'vendor-elfy';
          }
          return undefined;
        },
      },
    },
  },
  plugins: [
    VitePWA({
      registerType: 'autoUpdate',
      injectRegister: 'auto',
      includeAssets: ['icons/icon-192.svg', 'icons/icon-512.svg'],
      manifest: {
        name: 'ELF ARM64 Analyzer',
        short_name: 'ELF64 Analyzer',
        description:
          'Analisis, simbolisasi stack trace, dan dokumentasi biner ELF ARM64/AArch64 (Go arm64-v8a) 100% lokal di browser.',
        start_url: '/',
        scope: '/',
        display: 'standalone',
        orientation: 'any',
        background_color: '#0f172a',
        theme_color: '#0f172a',
        lang: 'id',
        icons: [
          {
            src: '/icons/icon-192.svg',
            sizes: '192x192',
            type: 'image/svg+xml',
            purpose: 'any maskable',
          },
          {
            src: '/icons/icon-512.svg',
            sizes: '512x512',
            type: 'image/svg+xml',
            purpose: 'any maskable',
          },
        ],
      },
      workbox: {
        globPatterns: ['**/*.{js,css,html,svg,png,wasm,webmanifest}'],
        maximumFileSizeToCacheInBytes: 15 * 1024 * 1024,
        navigateFallback: '/index.html',
        cleanupOutdatedCaches: true,
        runtimeCaching: [
          {
            urlPattern: ({ request }) =>
              request.destination === 'script' ||
              request.destination === 'style' ||
              request.destination === 'worker' ||
              request.url.endsWith('.wasm'),
            handler: 'CacheFirst',
            options: {
              cacheName: 'elf64-static-assets',
              expiration: {
                maxEntries: 64,
                maxAgeSeconds: 60 * 60 * 24 * 30,
              },
              cacheableResponse: {
                statuses: [0, 200],
              },
            },
          },
          {
            urlPattern: ({ request }) => request.mode === 'navigate',
            handler: 'CacheFirst',
            options: {
              cacheName: 'elf64-pages',
              expiration: {
                maxEntries: 10,
                maxAgeSeconds: 60 * 60 * 24 * 30,
              },
            },
          },
        ],
      },
    }),
  ],
});
