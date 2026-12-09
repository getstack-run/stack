import { and, asc, eq, gt, sql, type AnyColumn, type SQL } from 'drizzle-orm';
import { Buffer } from 'node:buffer';
import { randomUUID } from 'node:crypto';
import { CmekRevokedError, safeErrorSummary } from '@stack/shared';
import {
  type Database,
  serviceConnections,
  identityClaims,
  oidcIdpConfigs,
  operatorOauthApps,
  inboundWebhooks,
  notificationDestinations,
  notificationChannels,
  proxyOperations,
  missionOutputs,
  intentApprovals,
} from '@stack/shared';
import type { KmsService } from '../crypto/kms.js';
import { openDownstreamSecret, webhookSecretContext } from './inbound-webhook-secret.js';
import type { OperatorRepository } from '../repositories/operator-repo.js';
import type { CmekMigrationRepository, CmekMigrationRow, MigrationDirection } from '../repositories/cmek-migration-repo.js';
import { CMEK_LONG_LIVED_STORES } from './cmek-service.js';
import { ServiceRepository } from '../repositories/service-repo.js';

const PAGE_SIZE = 100;

/** How long one tick works before it stops starting new pages; the worker's watchdog kills a tick at 600 s. */
export const CMEK_TICK_BUDGET_MS = 240_000;
/** The first wait before a store whose migration failed is tried again; it doubles per attempt up to the cap. */
export const CMEK_RETRY_BASE_MS = 60_000;
export const CMEK_RETRY_MAX_MS = 60 * 60_000;

/** When a store that failed for the `attempts`-th time is tried again. */
export function cmekRetryAt(attempts: number, now = Date.now()): Date {
  const wait = Math.min(CMEK_RETRY_BASE_MS * 2 ** Math.max(0, Math.min(attempts, 20)), CMEK_RETRY_MAX_MS);
  return new Date(now + wait);
}

/**
 * A failure no retry can fix on its own: the customer's key is unreachable (CMEK_REVOKED). The store's row stays failed
 * until the operator asks again (enable or disable), which resets it. Every other failure is retried with backoff.
 */
export function isPermanentCmekFailure(error: unknown): boolean {
  if (error instanceof CmekRevokedError) return true;
  return typeof error === 'object' && error !== null && (error as { code?: unknown }).code === 'CMEK_REVOKED';
}

/**
 * A store of ciphertext a deployment adds to the engine's. The migration row of
 * the store names it; the step re-encrypts one operator's rows of it and marks
 * the row's progress (running, bumped, completed) like the engine's own do.
 */
export interface CmekMigrationStep {
  table: string;
  migrate(
    operatorId: string,
    row: CmekMigrationRow,
    context: { db: Database; kms: KmsService; migrationRepo: CmekMigrationRepository },
  ): Promise<void>;
}

/**
 * One engine store, as the resumable pass walks it: the operator's rows in key order, a page at a time after the last
 * key done, and the rewrite of one row, which re-encrypts it only when a ciphertext of it is not yet under the key the
 * operator's writes now go to, and says whether it did.
 */
interface StorePass<Row> {
  count(): Promise<number>;
  page(after: string | null, limit: number): Promise<Row[]>;
  keyOf(row: Row): string;
  rewrite(row: Row): Promise<boolean>;
}

/**
 * Per-store backfill plan. For each long-lived ciphertext column the worker
 * needs to know how to (a) find rows belonging to an operator, (b) decrypt
 * existing rows (envelope path vs direct-encrypt), (c) re-encrypt under the
 * target key (the resolver picks it from operator status), (d) write back.
 *
 * KmsService.encrypt() routes through the per-operator CMEK resolver
 * automatically based on operator.cmek_status:
 *   - migrating  → customer key (new writes target the customer key so
 *                  the worker's verifier can prove zero rows under the
 *                  source key before flipping to 'active')
 *   - revoking   → platform default key (worker re-encrypts customer-keyed
 *                  rows back to the platform key)
 *   - active     → customer key
 *   - none/revoked → platform key
 *
 * So the worker does NOT pick a key explicitly. It decrypts under whatever
 * the envelope's keyRef says (or AWS-KMS-infers for direct-encrypt rows),
 * then re-encrypts and KmsService picks the right target.
 *
 * Each store is walked in passes, in key order (keyset: `key > last key done`, never an offset, so the rows a pass
 * rewrites cannot move the rows it has not reached), a bounded number of pages per tick, with the last key done kept on
 * the store's migration row so the next tick, or the next machine after a crash, goes on from there. A row already under
 * the target key (`KmsService.isUnderCurrentKey`) is left as it is. A pass that rewrote any row is followed by another
 * (in the same tick while its time lasts); the store is completed only by a whole pass that found every row already
 * under the target key, which is the verification that nothing was skipped. A failure is retried from where it stopped,
 * the wait doubling per attempt (`cmekRetryAt`); only an unreachable customer key (CMEK_REVOKED) is final.
 *
 * dropoff_packages and a deployment's per-call stores are EPHEMERAL and handled at toggle
 * time (auto-completed in CmekService.enable/disable); only the long-lived stores are backfilled by the worker.
 */
export class CmekMigrationWorker {
  constructor(
    private deps: {
      db: Database;
      kms: KmsService;
      operatorRepo: OperatorRepository;
      migrationRepo: CmekMigrationRepository;
      stackSystemOperatorId: string;
      /** Redis publish hook so peer machines invalidate their per-operator
       * cache when an operator's status flips. */
      publishCmekUpdated?: (operatorId: string) => Promise<void> | void;
      /** Redis SETNX-lock primitive so two worker machines don't both
       * process the same (operator, table) row. Returns true if lock
       * was acquired. `releaseLock` must delete the key only while it
       * still holds this machine's own token (the lock may have expired
       * and been taken by another). */
      acquireLock?: (key: string, ttlSeconds: number) => Promise<boolean>;
      releaseLock?: (key: string) => Promise<void>;
      /** Stores of ciphertext the deployment adds to the engine's (its skills). */
      extraSteps?: readonly CmekMigrationStep[];
      /** How long one tick works before it stops starting new pages (default `CMEK_TICK_BUDGET_MS`). */
      tickBudgetMs?: number;
      now?: () => number;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  /** Every store the backfill covers: the engine's, then the deployment's. */
  private longLivedStores(): readonly string[] {
    return [...CMEK_LONG_LIVED_STORES, ...(this.deps.extraSteps ?? []).map((step) => step.table)];
  }

  /**
   * Run one tick of CMEK migration work across all operators that need it.
   * Designed to be called from a polling worker on a 10-second cadence;
   * each tick works for at most the tick budget and returns. The
   * next tick picks up where it left off.
   */
  async tick(): Promise<void> {
    const deadline = this.now() + (this.deps.tickBudgetMs ?? CMEK_TICK_BUDGET_MS);
    const ops = await this.deps.operatorRepo.findByCmekStatus(['migrating', 'revoking']);
    for (const op of ops) {
      // Defense in depth — operator_id was asserted at toggle-on time, but
      // we re-assert here so a direct DB mutation or a future code path
      // that bypasses CmekService.enable doesn't slip the dogfood operator
      // into a customer-managed key.
      if (this.deps.stackSystemOperatorId && op.id === this.deps.stackSystemOperatorId) {
        console.warn('[CMEK] refusing to migrate op_stack_system as dogfood carve-out:', op.cmek_status);
        continue;
      }
      try {
        await this.processOperator(op.id, (op.cmek_status as 'migrating' | 'revoking'), deadline);
      } catch (err) {
        console.error('[CMEK] operator tick failed:', op.id, safeErrorSummary(err));
      }
    }
  }

  /** Whether a store's row has work this tick: not completed, and not a failure that is final or still waiting. */
  private isDue(row: CmekMigrationRow): boolean {
    if (row.status === 'completed') return false;
    if (row.status !== 'failed') return true;
    // A failed row with no retry time is final (CMEK_REVOKED, or a failure from before retries were kept); asking for
    // the migration again resets it.
    if (!row.next_attempt_at) return false;
    return new Date(row.next_attempt_at).getTime() <= this.now();
  }

  private async processOperator(operatorId: string, status: 'migrating' | 'revoking', deadline: number): Promise<void> {
    const direction: MigrationDirection = status === 'migrating' ? 'enable' : 'disable';
    const rows = await this.deps.migrationRepo.listByOperatorAndDirection(operatorId, direction);
    // A deployment can add an encrypted store while a migration is running.
    // Its ciphertext must participate before the operator can leave migration.
    const stores = this.longLivedStores();
    if (rows.length > 0) {
      for (const table of stores) {
        if (!rows.some(row => row.table_name === table)) {
          rows.push(await this.deps.migrationRepo.upsertPending(`cmkm_${randomUUID().replaceAll('-', '')}`, operatorId, direction, table));
        }
      }
    }

    // Process each LONG_LIVED store. Ephemeral stores are auto-completed in
    // CmekService.enable/disable; we skip them here.
    for (const row of rows) {
      if (!this.isDue(row)) continue;
      if (!stores.includes(row.table_name)) continue;
      if (this.now() >= deadline) break;

      const lockKey = `cmek_migration:lock:${operatorId}:${row.table_name}:${direction}`;
      const got = this.deps.acquireLock ? await this.deps.acquireLock(lockKey, 600) : true;
      if (!got) continue; // another worker machine holds it

      try {
        // Read the row again under the lock: another machine may have moved it on (or finished it) since the list.
        const fresh = (await this.deps.migrationRepo.listByOperatorAndDirection(operatorId, direction))
          .find((candidate) => candidate.id === row.id) ?? row;
        if (!this.isDue(fresh)) continue;
        Object.assign(row, fresh);
        await this.processTable(operatorId, row, deadline);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const retryAt = isPermanentCmekFailure(err) ? null : cmekRetryAt(row.attempts ?? 0, this.now());
        await this.deps.migrationRepo.markFailed(row.id, msg, retryAt);
        console.error('[CMEK] migration failed:', row.id, row.table_name, retryAt ? 'will retry' : 'final', safeErrorSummary(err));
      } finally {
        if (this.deps.releaseLock) await this.deps.releaseLock(lockKey);
      }
    }

    // If every long-lived row is completed, flip operator status.
    const final = await this.deps.migrationRepo.listByOperatorAndDirection(operatorId, direction);
    const longLivedOnly = final.filter((r) => stores.includes(r.table_name));
    const allDone = longLivedOnly.length === stores.length && longLivedOnly.every((r) => r.status === 'completed');
    if (!allDone) return;

    if (direction === 'enable') {
      await this.deps.operatorRepo.setCmekConfig(operatorId, {
        cmek_status: 'active',
        cmek_activated_at: new Date(),
      });
    } else {
      await this.deps.operatorRepo.setCmekConfig(operatorId, {
        cmek_status: 'none',
        cmek_key_arn: null,
        cmek_activated_at: null,
      });
    }
    await this.deps.publishCmekUpdated?.(operatorId);
    console.log(`[CMEK] operator ${operatorId} migration ${direction} complete — status flipped`);
  }

  private async processTable(operatorId: string, row: CmekMigrationRow, deadline: number): Promise<void> {
    // Per-table dispatcher. Each migrator knows its column shape +
    // EncryptionContext layout (matching what chunk 3.5 set at write time).
    switch (row.table_name) {
      case 'service_connections':
        return this.runPass(row, this.serviceConnectionsPass(operatorId), deadline);
      case 'identity_claims':
        return this.runPass(row, this.identityClaimsPass(operatorId), deadline);
      case 'oidc_idp_configs':
        return this.runPass(row, this.oidcIdpConfigsPass(operatorId), deadline);
      case 'operator_oauth_apps':
        return this.runPass(row, this.operatorOauthAppsPass(operatorId), deadline);
      case 'inbound_webhooks':
        return this.runPass(row, this.inboundWebhooksPass(operatorId), deadline);
      case 'notification_destinations':
        return this.runPass(row, this.notificationSecretsPass({
          operatorId,
          table: notificationDestinations,
          purpose: 'notification_destination_webhook_secret',
        }), deadline);
      case 'notification_channels':
        return this.runPass(row, this.notificationSecretsPass({
          operatorId,
          table: notificationChannels,
          purpose: 'notification_channel_webhook_secret',
        }), deadline);
      case 'proxy_operations':
        return this.runPass(row, this.proxyOperationsPass(operatorId), deadline);
      case 'mission_outputs':
        return this.runPass(row, this.missionOutputsPass(operatorId), deadline);
      case 'intent_approvals':
        return this.runPass(row, this.fleetReviewsPass(operatorId), deadline);
      case 'identity_providers':
        // Legacy: removed from CMEK_LONG_LIVED_STORES in chunk 7. A
        // CmekMigrationRow for `identity_providers` could still exist
        // for any operator that enabled CMEK before that cleanup;
        // mark such rows completed (zero rows to migrate — the column
        // is global STACK-system state, not per-operator).
        await this.deps.migrationRepo.markRunning(row.id, 0);
        await this.deps.migrationRepo.markCompleted(row.id);
        return;
      default: {
        const step = this.deps.extraSteps?.find((candidate) => candidate.table === row.table_name);
        if (!step) throw new Error(`[CMEK] no migrator wired for table ${row.table_name}`);
        return step.migrate(operatorId, row, {
          db: this.deps.db,
          kms: this.deps.kms,
          migrationRepo: this.deps.migrationRepo,
        });
      }
    }
  }

  /**
   * Walk one store from where its row left off until the pass ends or the tick's time is spent, keeping the last key done
   * after every page. At the end of a pass: completed when the pass rewrote nothing (every row was found under the target
   * key), else a new pass starts, on the next tick, to verify.
   */
  private async runPass<Row>(mrow: CmekMigrationRow, pass: StorePass<Row>, deadline: number): Promise<void> {
    const repo = this.deps.migrationRepo;
    let after: string | null;
    let rewrittenInPass: number;
    if (mrow.status === 'pending') {
      await repo.startPass(mrow.id, await pass.count());
      after = null;
      rewrittenInPass = 0;
    } else {
      // A running row a crash or the last tick's budget left, or a failed row whose retry is due: on from its cursor.
      if (mrow.status === 'failed') await repo.resumeRunning(mrow.id);
      after = mrow.resume_after ?? null;
      rewrittenInPass = mrow.pass_rewritten ?? 0;
    }
    for (;;) {
      if (this.now() >= deadline) return;
      const rows = await pass.page(after, PAGE_SIZE);
      if (rows.length === 0) {
        if (rewrittenInPass === 0) {
          await repo.markCompleted(mrow.id);
          return;
        }
        // The pass re-encrypted rows: walk the store again to verify, now or on the next tick.
        await repo.startPass(mrow.id, await pass.count());
        after = null;
        rewrittenInPass = 0;
        continue;
      }
      let rewritten = 0;
      for (const row of rows) {
        if (await pass.rewrite(row)) rewritten += 1;
      }
      after = pass.keyOf(rows[rows.length - 1]!);
      rewrittenInPass += rewritten;
      await repo.savePage(mrow.id, { resumeAfter: after, rows: rows.length, rewritten });
    }
  }

  /** Whether every ciphertext given is already under the key the operator's writes now go to. */
  private async allUnderTarget(
    operatorId: string,
    ciphertexts: Array<{ value: string | null | undefined; form: 'envelope' | 'direct' }>,
  ): Promise<boolean> {
    for (const { value, form } of ciphertexts) {
      if (!value) continue;
      if (!(await this.deps.kms.isUnderCurrentKey(operatorId, value, form))) return false;
    }
    return true;
  }

  /** The operator's rows of a store in key order, a page after `after`. */
  private keyset(key: AnyColumn, condition: SQL | undefined, after: string | null): SQL | undefined {
    return and(condition, after === null ? undefined : gt(key, after));
  }

  // ─── Per-store migrators ────────────────────────────────────────────

  private fleetReviewsPass(operatorId: string): StorePass<typeof intentApprovals.$inferSelect> {
    const condition = sql`${intentApprovals.operator_id} = ${operatorId} and ${intentApprovals.fleet_review_encrypted} is not null`;
    return {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(intentApprovals).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select().from(intentApprovals)
        .where(this.keyset(intentApprovals.id, condition, after)).orderBy(asc(intentApprovals.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: async (row) => {
        if (!row.fleet_review_key || !row.fleet_review_encrypted) throw new Error('Invalid input');
        if (await this.allUnderTarget(operatorId, [{ value: row.fleet_review_encrypted, form: 'envelope' }])) return false;
        const context = { operator_id: operatorId, store: 'fleet_review', review_key: row.fleet_review_key };
        const plaintext = await this.deps.kms.decrypt(row.fleet_review_encrypted, context);
        const encrypted = await this.deps.kms.encrypt(plaintext, context);
        await this.deps.db.update(intentApprovals).set({ fleet_review_encrypted: encrypted.ciphertext, fleet_review_key_ref: encrypted.keyRef })
          .where(eq(intentApprovals.id, row.id));
        return true;
      },
    };
  }

  private missionOutputsPass(operatorId: string): StorePass<typeof missionOutputs.$inferSelect> {
    const condition = eq(missionOutputs.operator_id, operatorId);
    return {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(missionOutputs).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select().from(missionOutputs)
        .where(this.keyset(missionOutputs.mission_id, condition, after)).orderBy(asc(missionOutputs.mission_id)).limit(limit),
      keyOf: (row) => row.mission_id,
      rewrite: async (row) => {
        if (await this.allUnderTarget(operatorId, [{ value: row.output_encrypted, form: 'envelope' }])) return false;
        const context = { operator_id: operatorId, mission_id: row.mission_id, store: 'mission_output' };
        const plaintext = await this.deps.kms.decrypt(row.output_encrypted, context);
        const encrypted = await this.deps.kms.encrypt(plaintext, context);
        await this.deps.db.update(missionOutputs).set({ output_encrypted: encrypted.ciphertext, key_ref: encrypted.keyRef })
          .where(eq(missionOutputs.mission_id, row.mission_id));
        return true;
      },
    };
  }

  private proxyOperationsPass(operatorId: string) {
    const condition = eq(proxyOperations.operator_id, operatorId);
    const select = {
      id: proxyOperations.id,
      prepared_request_encrypted: proxyOperations.prepared_request_encrypted,
      scope_descriptor_encrypted: proxyOperations.scope_descriptor_encrypted,
      response_encrypted: proxyOperations.response_encrypted,
      post_response_context_encrypted: proxyOperations.post_response_context_encrypted,
    };
    type Row = { id: string; prepared_request_encrypted: string | null; scope_descriptor_encrypted: string | null;
      response_encrypted: string | null; post_response_context_encrypted: string | null };
    const pass: StorePass<Row> = {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(proxyOperations).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select(select).from(proxyOperations)
        .where(this.keyset(proxyOperations.id, condition, after)).orderBy(asc(proxyOperations.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: async (r) => {
        if (await this.allUnderTarget(operatorId, [
          { value: r.prepared_request_encrypted, form: 'envelope' },
          { value: r.response_encrypted, form: 'envelope' },
          { value: r.scope_descriptor_encrypted, form: 'envelope' },
          { value: r.post_response_context_encrypted, form: 'envelope' },
        ])) return false;
        const update: {
          prepared_request_encrypted?: string;
          prepared_request_key_ref?: string;
          scope_descriptor_encrypted?: string;
          scope_descriptor_key_ref?: string;
          response_encrypted?: string;
          response_key_ref?: string;
          response_ciphertext_bytes?: number;
          capacity_reserved_bytes?: number;
          capacity_used_bytes?: number;
          post_response_context_encrypted?: string;
          post_response_context_key_ref?: string;
        } = {};
        if (r.prepared_request_encrypted) {
          const ctx = {
            operator_id: operatorId,
            proxy_operation_id: r.id,
            envelope_version: '1',
            purpose: 'proxy_prepared_request',
          };
          const plain = await this.deps.kms.decrypt(r.prepared_request_encrypted, ctx);
          const encrypted = await this.deps.kms.encrypt(plain, ctx);
          update.prepared_request_encrypted = encrypted.ciphertext;
          update.prepared_request_key_ref = encrypted.keyRef;
        }
        if (r.response_encrypted) {
          const ctx = {
            operator_id: operatorId,
            proxy_operation_id: r.id,
            envelope_version: '1',
            purpose: 'proxy_final_response',
          };
          const plain = await this.deps.kms.decrypt(r.response_encrypted, ctx);
          const encrypted = await this.deps.kms.encrypt(plain, ctx);
          update.response_encrypted = encrypted.ciphertext;
          update.response_key_ref = encrypted.keyRef;
          const ciphertextBytes = Buffer.byteLength(encrypted.ciphertext, 'utf8');
          update.response_ciphertext_bytes = ciphertextBytes;
          update.capacity_reserved_bytes = ciphertextBytes;
          update.capacity_used_bytes = ciphertextBytes;
        }
        if (r.scope_descriptor_encrypted) {
          const ctx = {
            operator_id: operatorId,
            proxy_operation_id: r.id,
            envelope_version: '1',
            purpose: 'proxy_scope_descriptor',
          };
          const plain = await this.deps.kms.decrypt(r.scope_descriptor_encrypted, ctx);
          const encrypted = await this.deps.kms.encrypt(plain, ctx);
          update.scope_descriptor_encrypted = encrypted.ciphertext;
          update.scope_descriptor_key_ref = encrypted.keyRef;
        }
        if (r.post_response_context_encrypted) {
          const ctx = {
            operator_id: operatorId,
            proxy_operation_id: r.id,
            envelope_version: '1',
            purpose: 'proxy_post_response_work',
          };
          const plain = await this.deps.kms.decrypt(r.post_response_context_encrypted, ctx);
          const encrypted = await this.deps.kms.encrypt(plain, ctx);
          update.post_response_context_encrypted = encrypted.ciphertext;
          update.post_response_context_key_ref = encrypted.keyRef;
        }
        if (Object.keys(update).length === 0) return false;
        await this.deps.db.update(proxyOperations).set(update).where(eq(proxyOperations.id, r.id));
        return true;
      },
    };
    return pass;
  }

  private serviceConnectionsPass(operatorId: string): StorePass<{ id: string }> {
    const condition = eq(serviceConnections.operator_id, operatorId);
    return {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(serviceConnections).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select({ id: serviceConnections.id }).from(serviceConnections)
        .where(this.keyset(serviceConnections.id, condition, after)).orderBy(asc(serviceConnections.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: (r) => new ServiceRepository(this.deps.db).withCredentialLock(r.id, operatorId, async (current, tx) => {
        // OAuth rotation owns the same row lock. Re-read only after acquiring it.
        if (!current) return false;
        if (await this.allUnderTarget(operatorId, [{ value: current.credential_encrypted, form: 'envelope' }])) return false;
        const ctx = { operator_id: operatorId, provider: current.provider };
        const plaintext = await this.deps.kms.decrypt(current.credential_encrypted, ctx);
        const { ciphertext } = await this.deps.kms.encrypt(plaintext, ctx);
        await tx.update(serviceConnections).set({ credential_encrypted: ciphertext }).where(eq(serviceConnections.id, current.id));
        return true;
      }),
    };
  }

  private identityClaimsPass(operatorId: string) {
    const condition = eq(identityClaims.operator_id, operatorId);
    const pass: StorePass<{ id: string; assertion_encrypted: string; payload_encrypted: string | null }> = {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(identityClaims).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select({
        id: identityClaims.id,
        assertion_encrypted: identityClaims.assertion_encrypted,
        payload_encrypted: identityClaims.payload_encrypted,
      }).from(identityClaims).where(this.keyset(identityClaims.id, condition, after)).orderBy(asc(identityClaims.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: async (r) => {
        if (await this.allUnderTarget(operatorId, [
          { value: r.assertion_encrypted, form: 'envelope' },
          { value: r.payload_encrypted, form: 'envelope' },
        ])) return false;
        const update: { assertion_encrypted?: string; payload_encrypted?: string } = {};

        // assertion_encrypted is always present.
        const assertionCtx = { operator_id: operatorId, store: 'identity_claim_assertion' };
        const assertionPlain = await this.deps.kms.decrypt(r.assertion_encrypted, assertionCtx);
        const { ciphertext: assertionCt } = await this.deps.kms.encrypt(assertionPlain, assertionCtx);
        update.assertion_encrypted = assertionCt;

        // payload_encrypted only for L2 PII claims.
        if (r.payload_encrypted) {
          const piiCtx = { operator_id: operatorId, store: 'identity_claim_pii' };
          const piiPlain = await this.deps.kms.decrypt(r.payload_encrypted, piiCtx);
          const { ciphertext: piiCt } = await this.deps.kms.encrypt(piiPlain, piiCtx);
          update.payload_encrypted = piiCt;
        }

        // identity_claims has no updated_at column (immutable except for
        // revoked_at) — so we just update the ciphertext columns. The
        // re-encryption is a content-preserving rewrite, not a semantic
        // change, so the "updated" timestamp gap is intentional.
        await this.deps.db.update(identityClaims).set(update).where(eq(identityClaims.id, r.id));
        return true;
      },
    };
    return pass;
  }

  private oidcIdpConfigsPass(operatorId: string): StorePass<{ id: string; client_secret_encrypted: string }> {
    const condition = eq(oidcIdpConfigs.operator_id, operatorId);
    return {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(oidcIdpConfigs).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select({
        id: oidcIdpConfigs.id,
        client_secret_encrypted: oidcIdpConfigs.client_secret_encrypted,
      }).from(oidcIdpConfigs).where(this.keyset(oidcIdpConfigs.id, condition, after)).orderBy(asc(oidcIdpConfigs.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: async (r) => {
        if (await this.allUnderTarget(operatorId, [{ value: r.client_secret_encrypted, form: 'envelope' }])) return false;
        const ctx = { operator_id: operatorId, provider: 'oidc' };
        const plaintext = await this.deps.kms.decrypt(r.client_secret_encrypted, ctx);
        const { ciphertext } = await this.deps.kms.encrypt(plaintext, ctx);
        await this.deps.db
          .update(oidcIdpConfigs)
          .set({ client_secret_encrypted: ciphertext, updated_at: new Date() })
          .where(eq(oidcIdpConfigs.id, r.id));
        return true;
      },
    };
  }

  private operatorOauthAppsPass(operatorId: string): StorePass<{ id: string; provider: string; client_secret_encrypted: string }> {
    const condition = eq(operatorOauthApps.operator_id, operatorId);
    return {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(operatorOauthApps).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select({
        id: operatorOauthApps.id,
        provider: operatorOauthApps.provider,
        client_secret_encrypted: operatorOauthApps.client_secret_encrypted,
      }).from(operatorOauthApps).where(this.keyset(operatorOauthApps.id, condition, after)).orderBy(asc(operatorOauthApps.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: async (r) => {
        if (await this.allUnderTarget(operatorId, [{ value: r.client_secret_encrypted, form: 'envelope' }])) return false;
        const ctx = { operator_id: operatorId, provider: r.provider, kind: 'oauth_app' };
        const plaintext = await this.deps.kms.decrypt(r.client_secret_encrypted, ctx);
        const { ciphertext } = await this.deps.kms.encrypt(plaintext, ctx);
        await this.deps.db
          .update(operatorOauthApps)
          .set({ client_secret_encrypted: ciphertext, updated_at: new Date() })
          .where(eq(operatorOauthApps.id, r.id));
        return true;
      },
    };
  }

  // hardening — inbound_webhooks.webhook_secret_encrypted, its previous secret and the incoming provider secret.
  // Distinct from the other migrators in that the secrets are stored via
  // KmsService.encryptDirect (DIRECT_WRAP_MAGIC base64-encoded), not the
  // envelope path. AAD is {operator_id, webhook_id, purpose} — re-encryption MUST use the same AAD or
  // the receiver's decrypt path fails. The downstream secret's purpose is `inbound_webhook_downstream_secret`
  // for every row made since the keys were separated and `inbound_webhook_secret` for rows made before; a row
  // is opened under whichever it carries and written back under that one (`openDownstreamSecret`), and a row
  // that opens under neither stops the migration with its error rather than being overwritten.
  // `provider_signing_secret_encrypted` is sealed under `inbound_provider_signing_secret`.
  private inboundWebhooksPass(operatorId: string) {
    const condition = eq(inboundWebhooks.operator_id, operatorId);
    type Row = { id: string; webhook_secret_encrypted: string; webhook_secret_previous_encrypted: string | null;
      provider_signing_secret_encrypted: string | null };
    const pass: StorePass<Row> = {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(inboundWebhooks).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select({
        id: inboundWebhooks.id,
        webhook_secret_encrypted: inboundWebhooks.webhook_secret_encrypted,
        webhook_secret_previous_encrypted: inboundWebhooks.webhook_secret_previous_encrypted,
        provider_signing_secret_encrypted: inboundWebhooks.provider_signing_secret_encrypted,
      }).from(inboundWebhooks).where(this.keyset(inboundWebhooks.id, condition, after)).orderBy(asc(inboundWebhooks.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: async (r) => {
        if (await this.allUnderTarget(operatorId, [
          { value: r.webhook_secret_encrypted, form: 'direct' },
          { value: r.webhook_secret_previous_encrypted, form: 'direct' },
          { value: r.provider_signing_secret_encrypted, form: 'direct' },
        ])) return false;
        const current = await openDownstreamSecret(this.deps.kms, {
          operatorId,
          webhookId: r.id,
          sealed: r.webhook_secret_encrypted,
          allowLegacy: true,
        });
        const reWrapped = await this.deps.kms.encryptDirect(current.plain, {
          operatorId,
          context: webhookSecretContext(operatorId, r.id, current.purpose),
        });
        await this.deps.db
          .update(inboundWebhooks)
          .set({ webhook_secret_encrypted: reWrapped.toString('base64') })
          .where(eq(inboundWebhooks.id, r.id));
        // The downstream secret a rotation replaced is still a live secret for 24 hours.
        if (r.webhook_secret_previous_encrypted) {
          const previous = await openDownstreamSecret(this.deps.kms, {
            operatorId,
            webhookId: r.id,
            sealed: r.webhook_secret_previous_encrypted,
            allowLegacy: true,
          });
          const rewrappedPrevious = await this.deps.kms.encryptDirect(previous.plain, {
            operatorId,
            context: webhookSecretContext(operatorId, r.id, previous.purpose),
          });
          await this.deps.db
            .update(inboundWebhooks)
            .set({ webhook_secret_previous_encrypted: rewrappedPrevious.toString('base64') })
            .where(eq(inboundWebhooks.id, r.id));
        }
        // The secret the provider signs its deliveries with, kept for a row that has one.
        if (r.provider_signing_secret_encrypted) {
          const providerContext = { operator_id: operatorId, webhook_id: r.id, purpose: 'inbound_provider_signing_secret' };
          const provider = await this.deps.kms.decryptDirect(Buffer.from(r.provider_signing_secret_encrypted, 'base64'), {
            operatorId,
            expectedContext: providerContext,
          });
          const rewrappedProvider = await this.deps.kms.encryptDirect(provider, { operatorId, context: providerContext });
          await this.deps.db
            .update(inboundWebhooks)
            .set({ provider_signing_secret_encrypted: rewrappedProvider.toString('base64') })
            .where(eq(inboundWebhooks.id, r.id));
        }
        return true;
      },
    };
    return pass;
  }

  private notificationSecretsPass(args: {
    operatorId: string;
    table: typeof notificationDestinations | typeof notificationChannels;
    purpose: 'notification_destination_webhook_secret' | 'notification_channel_webhook_secret';
  }): StorePass<{ id: string; webhook_secret_encrypted: string | null }> {
    const condition = sql`${args.table.operator_id} = ${args.operatorId} and ${args.table.webhook_secret_encrypted} is not null`;
    return {
      count: async () => (await this.deps.db.select({ count: sql<number>`count(*)::int` }).from(args.table).where(condition))[0]?.count ?? 0,
      page: (after, limit) => this.deps.db.select({
        id: args.table.id,
        webhook_secret_encrypted: args.table.webhook_secret_encrypted,
      }).from(args.table).where(this.keyset(args.table.id, condition, after)).orderBy(asc(args.table.id)).limit(limit),
      keyOf: (row) => row.id,
      rewrite: async (row) => {
        if (!row.webhook_secret_encrypted) return false;
        // A destination keeps the secret a rotation replaced for 24 hours; it moves to the new key too.
        const held = args.table === notificationDestinations
          ? (await this.deps.db
            .select({ previous: notificationDestinations.webhook_secret_previous_encrypted })
            .from(notificationDestinations)
            .where(eq(notificationDestinations.id, row.id)))[0]
          : undefined;
        if (await this.allUnderTarget(args.operatorId, [
          { value: row.webhook_secret_encrypted, form: 'direct' },
          { value: held?.previous, form: 'direct' },
        ])) return false;
        const context = {
          operator_id: args.operatorId,
          notification_resource_id: row.id,
          purpose: args.purpose,
        };
        const plaintext = await this.deps.kms.decryptDirect(
          Buffer.from(row.webhook_secret_encrypted, 'base64'),
          { operatorId: args.operatorId, expectedContext: context },
        );
        const encrypted = await this.deps.kms.encryptDirect(plaintext, {
          operatorId: args.operatorId,
          context,
        });
        await this.deps.db
          .update(args.table)
          .set({ webhook_secret_encrypted: encrypted.toString('base64') })
          .where(eq(args.table.id, row.id));
        if (held?.previous) {
          const previous = await this.deps.kms.decryptDirect(Buffer.from(held.previous, 'base64'), {
            operatorId: args.operatorId,
            expectedContext: context,
          });
          const rewrapped = await this.deps.kms.encryptDirect(previous, { operatorId: args.operatorId, context });
          await this.deps.db
            .update(notificationDestinations)
            .set({ webhook_secret_previous_encrypted: rewrapped.toString('base64') })
            .where(eq(notificationDestinations.id, row.id));
        }
        return true;
      },
    };
  }
}
