import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// Around every late import(), Vite puts a helper of about 1 kB that preloads the chunk's own files.
// Here such a chunk needs no other file, so a plain import() is enough. This keeps the first
// paint inside its 28 kB (scripts/bundle-budget.mjs, which fails if the helper comes back).
const preloadHelper = '\0vite/preload-helper.js';
const plainLateImports: Plugin = {
  name: 'plain-late-imports',
  enforce: 'pre',
  resolveId: (id) => (id === preloadHelper ? id : undefined),
  load: (id) => (id === preloadHelper ? 'export const __vitePreload = (load) => load();' : undefined),
};

// Real repo name — deployed under this GitHub Pages subpath. Root-absolute
// asset paths 404 under a project subpath, so all in-page assets use `./` or
// data: URIs (see index.html favicon).
export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    plainLateImports,
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'kem-trap-python-kit.zip', prefix: 'kem-trap-python-kit' }),
  ],
  build: { target: 'es2022', modulePreload: false },
  base: process.env.VITE_BASE_PATH ?? '/crypto-lab-kem-trap/',
  test: {
    // Playwright specs live in e2e/ — keep them out of the Vitest run.
    include: ['src/**/*.test.ts'],
    environment: 'happy-dom',
    coverage: {
      provider: 'v8',
      // Gate coverage on the cryptographic layer — where correctness is the
      // whole point. The UI (src/ui, main.ts) is exercised by the Playwright
      // a11y + smoke suites instead, so it is excluded from the unit-coverage bar.
      include: ['src/kem/**/*.ts'],
      exclude: ['src/kem/types.ts', 'src/kem/vectors.ts'],
      thresholds: {
        statements: 95,
        functions: 95,
        lines: 95,
        branches: 90,
      },
      reporter: ['text-summary', 'html'],
    },
  },
});
