import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { CmekMigrationWorker } from './cmek-migration-worker.js';

beforeEach(() => {
  vi.clearAllMocks();
});

it('re-encrypts every retained proxy payload, including pending post-response work', () => {
  const source = readFileSync(new URL('./cmek-migration-worker.ts', import.meta.url), 'utf8');
  expect(source).toContain('post_response_context_encrypted: proxyOperations.post_response_context_encrypted');
  expect(source).toContain("purpose: 'proxy_post_response_work'");
  expect(source).toContain('update.post_response_context_key_ref = encrypted.keyRef');
});

describe('CmekMigrationWorker — dogfood carve-out (op_stack_system)', () => {
  it('skips op_stack_system even if its status is migrating', async () => {
    const findByCmekStatus = vi.fn(async () => [
      { id: 'op_stack_system', cmek_status: 'migrating' as const },
    ]);
    const migrationRepo = {
      listByOperatorAndDirection: vi.fn(async () => []),
    };
    const consoleSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);

    const worker = new CmekMigrationWorker({
      db: {},
      kms: {},
      operatorRepo: { findByCmekStatus },
      migrationRepo,
      stackSystemOperatorId: 'op_stack_system',
    } as unknown as ConstructorParameters<typeof CmekMigrationWorker>[0]);

    await worker.tick();

    // The defensive skip means listByOperatorAndDirection is NEVER called for
    // op_stack_system — the carve-out short-circuits before any per-operator
    // work begins.
    expect(migrationRepo.listByOperatorAndDirection).not.toHaveBeenCalled();
    expect(consoleSpy).toHaveBeenCalledWith(
      expect.stringContaining('refusing to migrate op_stack_system'),
      'migrating',
    );

    consoleSpy.mockRestore();
  });

  it('skips op_stack_system even if its status is revoking', async () => {
    const findByCmekStatus = vi.fn(async () => [
      { id: 'op_stack_system', cmek_status: 'revoking' as const },
    ]);
    const migrationRepo = {
      listByOperatorAndDirection: vi.fn(async () => []),
    };
    const consoleSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);

    const worker = new CmekMigrationWorker({
      db: {},
      kms: {},
      operatorRepo: { findByCmekStatus },
      migrationRepo,
      stackSystemOperatorId: 'op_stack_system',
    } as unknown as ConstructorParameters<typeof CmekMigrationWorker>[0]);

    await worker.tick();

    expect(migrationRepo.listByOperatorAndDirection).not.toHaveBeenCalled();
    expect(consoleSpy).toHaveBeenCalledWith(expect.stringContaining('op_stack_system'), 'revoking');

    consoleSpy.mockRestore();
  });

  it('still processes non-stack-system operators when the carve-out is configured', async () => {
    const findByCmekStatus = vi.fn(async () => [
      { id: 'op_stack_system', cmek_status: 'migrating' as const },
      { id: 'op_real_customer', cmek_status: 'migrating' as const },
    ]);
    const migrationRepo = {
      listByOperatorAndDirection: vi.fn(async () => []),
    };

    const worker = new CmekMigrationWorker({
      db: {},
      kms: {},
      operatorRepo: { findByCmekStatus },
      migrationRepo,
      stackSystemOperatorId: 'op_stack_system',
    } as unknown as ConstructorParameters<typeof CmekMigrationWorker>[0]);

    await worker.tick();

    // Real customer DOES get processed. processOperator calls
    // listByOperatorAndDirection twice — once at start, once on the "all
    // done" recheck. So 2 calls total, both for op_real_customer. The
    // carve-out's signature is the ABSENCE of any call for op_stack_system.
    expect(migrationRepo.listByOperatorAndDirection).toHaveBeenCalledTimes(2);
    expect(migrationRepo.listByOperatorAndDirection).toHaveBeenCalledWith('op_real_customer', 'enable');
    expect(migrationRepo.listByOperatorAndDirection).not.toHaveBeenCalledWith('op_stack_system', expect.anything());
  });

  it('does not short-circuit anything when stackSystemOperatorId is unset (dev/test mode)', async () => {
    const findByCmekStatus = vi.fn(async () => [
      { id: 'op_stack_system', cmek_status: 'migrating' as const },
    ]);
    const migrationRepo = {
      listByOperatorAndDirection: vi.fn(async () => []),
    };

    const worker = new CmekMigrationWorker({
      db: {},
      kms: {},
      operatorRepo: { findByCmekStatus },
      migrationRepo,
      stackSystemOperatorId: '',
    } as unknown as ConstructorParameters<typeof CmekMigrationWorker>[0]);

    await worker.tick();

    // Carve-out off — op_stack_system gets processed like any other
    // operator. processOperator calls listByOperatorAndDirection twice.
    expect(migrationRepo.listByOperatorAndDirection).toHaveBeenCalledTimes(2);
    expect(migrationRepo.listByOperatorAndDirection).toHaveBeenCalledWith('op_stack_system', 'enable');
  });
});

describe('the CMEK migration\'s retries', () => {
  it('waits longer after each failure, up to an hour', async () => {
    const { cmekRetryAt, CMEK_RETRY_BASE_MS, CMEK_RETRY_MAX_MS } = await import('./cmek-migration-worker.js');
    expect(cmekRetryAt(0, 0).getTime()).toBe(CMEK_RETRY_BASE_MS);
    expect(cmekRetryAt(1, 0).getTime()).toBe(2 * CMEK_RETRY_BASE_MS);
    expect(cmekRetryAt(3, 0).getTime()).toBe(8 * CMEK_RETRY_BASE_MS);
    expect(cmekRetryAt(50, 0).getTime()).toBe(CMEK_RETRY_MAX_MS);
  });

  it('treats only an unreachable customer key as final', async () => {
    const { isPermanentCmekFailure } = await import('./cmek-migration-worker.js');
    const { CmekRevokedError } = await import('@stack/shared');
    expect(isPermanentCmekFailure(new CmekRevokedError('op_a'))).toBe(true);
    expect(isPermanentCmekFailure(Object.assign(new Error('x'), { code: 'CMEK_REVOKED' }))).toBe(true);
    expect(isPermanentCmekFailure(new Error('KMS throttled'))).toBe(false);
    expect(isPermanentCmekFailure(undefined)).toBe(false);
  });

  it('skips a failed store whose retry is not due, and a final one, and marks a new failure with its retry time', async () => {
    const now = 10_000_000;
    const rows = [
      { id: 'cmkm_wait', table_name: 'operator_oauth_apps', status: 'failed', attempts: 1, next_attempt_at: new Date(now + 1) },
      { id: 'cmkm_final', table_name: 'oidc_idp_configs', status: 'failed', attempts: 1, next_attempt_at: null },
      { id: 'cmkm_due', table_name: 'identity_claims', status: 'failed', attempts: 2, next_attempt_at: new Date(now), resume_after: 'idc_9' },
    ];
    const migrationRepo = {
      listByOperatorAndDirection: vi.fn(async () => rows),
      upsertPending: vi.fn(async (id: string, _o: string, _d: string, table: string) => ({ id, table_name: table, status: 'completed' })),
      resumeRunning: vi.fn(async () => undefined),
      markFailed: vi.fn(async () => undefined),
    };
    const db = { select: () => { throw new Error('database down'); } };
    const worker = new CmekMigrationWorker({
      db, kms: {}, migrationRepo, stackSystemOperatorId: '', now: () => now,
      operatorRepo: { findByCmekStatus: async () => [{ id: 'op_a', cmek_status: 'migrating' }], setCmekConfig: vi.fn() },
    } as unknown as ConstructorParameters<typeof CmekMigrationWorker>[0]);
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await worker.tick();
    expect(migrationRepo.resumeRunning).toHaveBeenCalledTimes(1);
    expect(migrationRepo.resumeRunning).toHaveBeenCalledWith('cmkm_due');
    expect(migrationRepo.markFailed).toHaveBeenCalledTimes(1);
    // Third failure: the wait is four times the first.
    expect(migrationRepo.markFailed).toHaveBeenCalledWith('cmkm_due', 'database down', new Date(now + 4 * 60_000));
  });
});
