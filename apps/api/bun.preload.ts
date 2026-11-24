// Bun test preload of the API: what apps/api/vitest.config.ts and vitest itself set.
//
// NODE_ENV=development: workload.test.ts boots full services via createServices(), which throws
// unless isDev or a signing key is set. Bun, like vitest, otherwise runs tests with NODE_ENV=test
// (isDev=false). Set here, before any test file imports the code that snapshots the environment, it
// lets the integration suite boot with an ephemeral dev signing key and the dev KMS mock, as in local dev.
process.env['NODE_ENV'] = 'development';

// VITEST: vitest sets it, and the code that accepts a test-only seam (the sandbox provider the end-to-end
// harness injects for its tests) accepts nothing else as proof of a test runner. Bun sets
// VITEST_WORKER_ID and VITEST_POOL_ID but not this one, so the preload says what vitest says.
process.env['VITEST'] = 'true';
