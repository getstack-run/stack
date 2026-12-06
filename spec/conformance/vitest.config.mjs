import { defineConfig } from 'vitest/config';

// The reference implementations of this repository run the conformance suites
// here, in CI.
export default defineConfig({
  test: {
    include: ['reference/**/*.test.{mjs,ts}'],
    exclude: ['**/node_modules/**', '**/dist/**'],
    testTimeout: 30_000,
    passWithNoTests: true,
    // The built workspace packages are plain ES modules: Node loads them as they are. Left to vitest they are inlined, and the transform of the
    // whole vault and shared builds (a minute or more, more on a busy machine, with the worker's memory) is what ended a run with no result.
    server: { deps: { external: [/[/\\]packages[/\\](vault|shared)[/\\]dist[/\\]/] } },
  },
});
