import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vitest/config';
import { app } from './vite-plugin-app';
import { integrity } from './vite-plugin-integrity';

const wasm = fileURLToPath(new URL('./src/lib/wasm/sigylo_wasm_bg.wasm', import.meta.url));

// The version the app shows is the one its installers carry.
const { version } = JSON.parse(readFileSync(new URL('../app/tauri.conf.json', import.meta.url), 'utf8')) as { version: string };

export default defineConfig(({ mode }) => ({
  define: { 'import.meta.env.APP_VERSION': JSON.stringify(mode === 'app' ? version : '') },
  plugins: [svelte(), app(), integrity(wasm)],
  build: {
    target: 'es2022',
    // The polyfill would be an inline script, which the CSP forbids.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  server: {
    proxy: { '/api': 'http://127.0.0.1:8787' },
  },
  test: {
    include: ['tests/**/*.test.ts'],
  },
}));
