// The CMEK migration worker against PostgreSQL: a store is walked in key order a page at a time, resumed from the key
// kept on its migration row, completed only by a pass that finds every row under the target key, and a failure is
// retried with backoff unless the customer's key is unreachable.

import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { and, eq, like } from 'drizzle-orm';
import { CmekRevokedError, cmekMigrations, createDb, operatorOauthApps, operators, type Database } from '@stack/shared';
import { CmekMigrationRepository } from '../repositories/cmek-migration-repo.js';
import { CMEK_RETRY_BASE_MS, CmekMigrationWorker } from './cmek-migration-worker.js';
import { resolveVaultFixtureDatabaseUrl } from '../test/dedicated-test-database.js';

const fixtureUrl = resolveVaultFixtureDatabaseUrl();
const STORE = 'operator_oauth_apps';

describe.runIf(Boolean(fixtureUrl))('the CMEK migration worker in PostgreSQL', () => {
  const suffix = Math.random().toString(36).slice(2);
  const operatorId = `op_cmek_worker_${suffix}`;
  let db: Database;
  let repo: CmekMigrationRepository;
  let clock: number;
  let target: string;
  let failNext: Error | null;

  // A key service whose ciphertext names its key: `<key>:<base64>`. Every encrypt moves the clock one tick, so a tick's
  // budget can end part-way through a store.
  const kms = {
    encrypt: vi.fn(async (plaintext: string) => {
      clock += 1;
      return { ciphertext: `${target}:${Buffer.from(plaintext).toString('base64')}`, keyRef: target };
    }),
    decrypt: vi.fn(async (ciphertext: string) => {
      if (failNext) {
        const error = failNext;
        failNext = null;
        throw error;
      }
      return Buffer.from(ciphertext.slice(ciphertext.indexOf(':') + 1), 'base64').toString();
    }),
    isUnderCurrentKey: vi.fn(async (_operator: string, ciphertext: string) => ciphertext.startsWith(`${target}:`)),
  };
  const operatorRepo = {
    findByCmekStatus: vi.fn(async () => [{ id: operatorId, cmek_status: 'migrating' as const }]),
    setCmekConfig: vi.fn(async () => undefined),
  };

  function worker(tickBudgetMs = 1_000_000) {
    return new CmekMigrationWorker({
      db, kms, operatorRepo, migrationRepo: repo, stackSystemOperatorId: '', tickBudgetMs, now: () => clock,
    } as unknown as ConstructorParameters<typeof CmekMigrationWorker>[0]);
  }
  const appId = (i: number) => `oapp_${suffix}_${String(i).padStart(4, '0')}`;
  async function seed(ids: number[], key: string) {
    await db.insert(operatorOauthApps).values(ids.map((i) => ({
      id: appId(i), operator_id: operatorId, provider: `p${i}`, client_id: `c${i}`,
      client_secret_encrypted: `${key}:${Buffer.from(`secret-${i}`).toString('base64')}`,
    })));
  }
  async function stored() {
    return db.select().from(operatorOauthApps).where(eq(operatorOauthApps.operator_id, operatorId));
  }
  async function row() {
    const [found] = await db.select().from(cmekMigrations)
      .where(and(eq(cmekMigrations.operator_id, operatorId), eq(cmekMigrations.table_name, STORE)));
    return found!;
  }

  beforeAll(async () => {
    db = createDb(fixtureUrl!);
    repo = new CmekMigrationRepository(db);
    await db.insert(operators).values({ id: operatorId, email: `${operatorId}@example.test`, api_key_hash: `hash_${operatorId}` });
  });
  beforeEach(async () => {
    await db.delete(operatorOauthApps).where(like(operatorOauthApps.id, `oapp_${suffix}_%`));
    await db.delete(cmekMigrations).where(eq(cmekMigrations.operator_id, operatorId));
    await repo.upsertPending(`cmkm_${suffix}`, operatorId, 'enable', STORE);
    clock = 1_000;
    target = 'customer-key';
    failNext = null;
    vi.clearAllMocks();
  });
  afterAll(async () => {
    await db.delete(operatorOauthApps).where(like(operatorOauthApps.id, `oapp_${suffix}_%`));
    await db.delete(operators).where(eq(operators.id, operatorId));
  });

  it('re-encrypts every row once across pages, verifies with a second pass and completes', async () => {
    await seed(Array.from({ length: 250 }, (_, i) => i), 'platform-key');
    await worker().tick();
    const rows = await stored();
    expect(rows).toHaveLength(250);
    expect(rows.every((r) => r.client_secret_encrypted.startsWith('customer-key:'))).toBe(true);
    expect(kms.encrypt).toHaveBeenCalledTimes(250);
    const done = await row();
    expect(done).toMatchObject({ status: 'completed', rows_total: 250, rows_done: 250, pass_rewritten: 0, resume_after: null });
    // Every engine store completed (the others hold nothing for this operator): the operator flips to active.
    expect(operatorRepo.setCmekConfig).toHaveBeenCalledWith(operatorId, expect.objectContaining({ cmek_status: 'active' }));
  });

  it('stops when the tick\'s time is spent and resumes after the last key done, redoing no row', async () => {
    await seed(Array.from({ length: 250 }, (_, i) => i), 'platform-key');
    await worker(150).tick();
    const partway = await row();
    expect(partway).toMatchObject({ status: 'running', rows_done: 200, pass_rewritten: 200, resume_after: appId(199) });
    expect(operatorRepo.setCmekConfig).not.toHaveBeenCalled();

    await worker().tick();
    expect(kms.encrypt).toHaveBeenCalledTimes(250);
    expect((await stored()).every((r) => r.client_secret_encrypted.startsWith('customer-key:'))).toBe(true);
    expect(await row()).toMatchObject({ status: 'completed', resume_after: null });
  });

  it('does not complete while a row behind the cursor is under the old key: the verification pass catches it', async () => {
    await seed(Array.from({ length: 150 }, (_, i) => i + 10), 'platform-key');
    await worker(50).tick();
    expect((await row()).resume_after).toBe(appId(109));
    // A row written under the old key behind the cursor (a restore, a writer that read the old status).
    await seed([5], 'platform-key');
    await worker().tick();
    const late = (await stored()).find((r) => r.id === appId(5))!;
    expect(late.client_secret_encrypted.startsWith('customer-key:')).toBe(true);
    expect(await row()).toMatchObject({ status: 'completed', rows_total: 151 });
  });

  it('retries a failed store after its backoff, from where it stopped', async () => {
    await seed(Array.from({ length: 120 }, (_, i) => i), 'platform-key');
    await worker(50).tick();
    expect((await row()).resume_after).toBe(appId(99));
    failNext = new Error('KMS throttled');
    await worker().tick();
    const failed = await row();
    expect(failed).toMatchObject({ status: 'failed', attempts: 1, resume_after: appId(99), error: 'KMS throttled' });
    expect(failed.next_attempt_at!.getTime()).toBe(clock + CMEK_RETRY_BASE_MS);

    // Not before its time.
    await worker().tick();
    expect((await row()).status).toBe('failed');
    expect(kms.encrypt).toHaveBeenCalledTimes(100);

    clock += CMEK_RETRY_BASE_MS;
    await worker().tick();
    expect(kms.encrypt).toHaveBeenCalledTimes(120);
    expect(await row()).toMatchObject({ status: 'completed', error: null, next_attempt_at: null });
  });

  it('makes an unreachable customer key final until the migration is asked for again', async () => {
    await seed([1, 2], 'platform-key');
    failNext = new CmekRevokedError(operatorId);
    await worker().tick();
    const failed = await row();
    expect(failed).toMatchObject({ status: 'failed', attempts: 1, next_attempt_at: null });

    clock += 365 * 24 * 60 * 60_000;
    await worker().tick();
    expect(kms.decrypt).toHaveBeenCalledTimes(1);

    // Asked again: the store starts over, its attempts cleared.
    await repo.upsertPending(`cmkm_again_${suffix}`, operatorId, 'enable', STORE);
    expect(await row()).toMatchObject({ id: `cmkm_${suffix}`, status: 'pending', rows_done: 0, error: null, attempts: 0, resume_after: null });
    await worker().tick();
    expect(await row()).toMatchObject({ status: 'completed' });
  });

  it('asking again leaves a running or completed store as it is', async () => {
    await seed(Array.from({ length: 150 }, (_, i) => i), 'platform-key');
    await worker(50).tick();
    const running = await row();
    await repo.upsertPending(`cmkm_again_${suffix}`, operatorId, 'enable', STORE);
    expect(await row()).toMatchObject({ status: 'running', rows_done: running.rows_done, resume_after: running.resume_after });

    await worker().tick();
    const completed = await row();
    expect(completed.status).toBe('completed');
    await repo.upsertPending(`cmkm_again_${suffix}`, operatorId, 'enable', STORE);
    expect(await row()).toMatchObject({ status: 'completed', rows_done: completed.rows_done });
  });
});
