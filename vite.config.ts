import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    // The Challenge runs student Python in the page. Both files it needs are served
    // from this site: the Python runtime and the take-home kit built from python/.
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'world-hashes-python-kit.zip', prefix: 'world-hashes-python-kit' }),
  ],
  base: '/crypto-lab-world-hashes/',
  build: { target: 'es2022' },
  // Scope vitest to unit tests; e2e/*.spec.ts belongs to Playwright, which
  // would otherwise be swept up by vitest's default include glob.
  test: {
    include: ['src/**/*.test.ts'],
  },
});
