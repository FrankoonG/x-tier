import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';
import { Agent } from 'node:https';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { proxyAuthority, rewriteProxyAuthority } from './viteProxyAuthority.ts';
import { devTLS } from '../devTls.ts';

const controlTarget = process.env.XTIER_CONTROL_TARGET ?? 'https://127.0.0.1:19091';
if (new URL(controlTarget).protocol !== 'https:') throw new Error('The control bridge requires HTTPS.');
const controlAuthority = proxyAuthority(controlTarget);

export default defineConfig(({ command }) => ({
  plugins: [react()],
  resolve: {
    alias: {
      // Source, not dist, so framework edits hot-reload without a rebuild.
      '@stratum/ui/data-table': resolve(import.meta.dirname, '../ui-framework/src/data-table.ts'),
      '@stratum/ui': resolve(import.meta.dirname, '../ui-framework/src/index.ts'),
      '@': resolve(import.meta.dirname, 'src'),
    },
  },
  server: {
    https: command === 'serve' ? devTLS(true) : undefined,
    host: '127.0.0.1',
    port: 5190,
    strictPort: false,
    // The control plane is same-origin in production. During development the
    // app reaches the real local web bridge through this proxy as well.
    proxy: {
      '/v1': {
        target: controlTarget,
        changeOrigin: true,
        agent: process.env.XTIER_CONTROL_CA
          ? new Agent({ ca: readFileSync(process.env.XTIER_CONTROL_CA) })
          : undefined,
        configure(proxy) {
          proxy.on('proxyReq', (proxyRequest) => {
            rewriteProxyAuthority(proxyRequest, controlAuthority);
          });
        },
      },
    },
  },
}));
