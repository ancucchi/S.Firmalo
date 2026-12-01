import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

function getItalianBuildDate(): string {
  return new Intl.DateTimeFormat('it-IT', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  }).format(new Date());
}

export default defineConfig(() => {
  const buildDate = getItalianBuildDate();
  return {
    base: './',
    assetsInclude: ['**/*.wasm'],
    define: {
      __APP_BUILD_DATE__: JSON.stringify(buildDate),
    },
    plugins: [
      react(),
      tailwindcss(),
      {
        name: 'serve-and-copy-sfirmalo-root-assets',
        configureServer(server) {
          server.middlewares.use((req, res, next) => {
            const rawUrl = req.url || '';
            const [urlPath, queryString = ''] = rawUrl.split('?');
            const isViteModuleQuery = /(?:^|&)(?:raw|import|url|inline)(?:=|&|$)/.test(queryString);
            if (!isViteModuleQuery && (urlPath === '/descrizione.html' || urlPath.endsWith('/descrizione.html'))) {
              const descPath = path.resolve(__dirname, 'descrizione.html');
              if (fs.existsSync(descPath)) {
                res.setHeader('Content-Type', 'text/html; charset=utf-8');
                res.end(fs.readFileSync(descPath, 'utf-8'));
                return;
              }
            }
            if (urlPath === '/wasm/7zz.wasm' || urlPath.endsWith('/wasm/7zz.wasm')) {
              const wasmPath = path.resolve(__dirname, 'node_modules/7z-wasm/7zz.wasm');
              if (fs.existsSync(wasmPath)) {
                res.setHeader('Content-Type', 'application/wasm');
                res.end(fs.readFileSync(wasmPath));
                return;
              }
            }
            if (urlPath === '/wasm/unrar.wasm' || urlPath.endsWith('/wasm/unrar.wasm')) {
              const wasmPath = path.resolve(
                __dirname,
                'node_modules/node-unrar-js/esm/js/unrar.wasm'
              );
              if (fs.existsSync(wasmPath)) {
                res.setHeader('Content-Type', 'application/wasm');
                res.end(fs.readFileSync(wasmPath));
                return;
              }
            }
            next();
          });
        },
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(__dirname, 'dist');
          if (!fs.existsSync(distDir)) {
            return;
          }

          // Copy src/assets into dist/src/assets if present
          const srcAssets = path.resolve(__dirname, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }

          // Copy root descrizione.html into dist/descrizione.html so it can be edited post-build on IIS
          const rootDescrizione = path.resolve(__dirname, 'descrizione.html');
          if (fs.existsSync(rootDescrizione)) {
            fs.copyFileSync(rootDescrizione, path.resolve(distDir, 'descrizione.html'));
          }

          // Copy WASM decoders for .7z and .rar into dist/wasm/
          const distWasmDir = path.resolve(distDir, 'wasm');
          const sevenZipWasm = path.resolve(__dirname, 'node_modules/7z-wasm/7zz.wasm');
          const unrarWasm = path.resolve(__dirname, 'node_modules/node-unrar-js/esm/js/unrar.wasm');
          if (fs.existsSync(sevenZipWasm) || fs.existsSync(unrarWasm)) {
            fs.mkdirSync(distWasmDir, {recursive: true});
          }
          if (fs.existsSync(sevenZipWasm)) {
            fs.copyFileSync(sevenZipWasm, path.resolve(distWasmDir, '7zz.wasm'));
          }
          if (fs.existsSync(unrarWasm)) {
            fs.copyFileSync(unrarWasm, path.resolve(distWasmDir, 'unrar.wasm'));
          }
        },
      },
    ],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    server: {
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
