// Bun test preload of the vault: what vitest itself sets.
//
// VITEST: vitest sets it, and the code that accepts a test-only seam (the sandbox provider an end-to-end harness injects for its
// tests, azure-sandbox-client.ts) accepts nothing else as proof of a test runner. Bun sets VITEST_WORKER_ID and VITEST_POOL_ID
// but not this one, so the preload says what vitest says.
process.env['VITEST'] = 'true';
