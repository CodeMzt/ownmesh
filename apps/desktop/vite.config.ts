import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';
import metadata from './package.json';

const path = (name: string) => fileURLToPath(new URL(name, import.meta.url));

export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(metadata.version), __BUILD_TARGET__: '"desktop"' },
  resolve: {
    dedupe: ['react', 'react-dom'],
    alias: [
      { find: /^@\/pages\/DesktopOnlyPage$/, replacement: path('./src/Devices.tsx') },
      { find: /^@\/pages\/OverviewPage$/, replacement: path('./src/Overview.tsx') },
      { find: /^@\/app\/layout\/AppShell$/, replacement: path('./src/Shell.tsx') },
      { find: '@', replacement: path('../web/src') },
    ],
  },
  server: { port: 5173, strictPort: true, fs: { allow: [path('.'), path('../web'), path('../../contracts')] } },
  build: { target: 'es2022', sourcemap: false, modulePreload: { polyfill: false } },
  test: { environment: 'jsdom', include: ['src/**/*.test.{ts,tsx}'], restoreMocks: true },
});
