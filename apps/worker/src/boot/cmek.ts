import * as Sentry from '@sentry/node';
import { safeErrorSummary } from '@stack/shared';
import {
  CmekMigrationRepository,
  CmekMigrationWorker,
  KmsService,
  type CmekMigrationStep,
  type OperatorRepository,
} from '@stack/vault';
import { chooseCmekKmsForWorker } from '../cmek-kms-selector.js';
import type { WorkerDb, WorkerRedis } from '../redis.js';
import { acquireTokenLock, type HeldLock, type TokenLockRedis } from '../redis-lock.js';

/**
 * The migration worker's per-store locks. Each is taken with a random token and renewed while held, and released only
 * while it still holds that token (`LOCK_RELEASE_SCRIPT`): a lock that expired under a slow run and was taken by another
 * machine is never deleted from under it.
 */
export function cmekMigrationLocks(redis: TokenLockRedis): {
  acquireLock: (key: string, ttlSeconds: number) => Promise<boolean>;
  releaseLock: (key: string) => Promise<void>;
} {
  const held = new Map<string, { lock: HeldLock; stop: () => void }>();
  return {
    acquireLock: async (key, ttlSeconds) => {
      if (held.has(key)) return false;
      const lock = await acquireTokenLock(redis, key, ttlSeconds * 1000);
      if (!lock) return false;
      held.set(key, { lock, stop: lock.keepAlive() });
      return true;
    },
    releaseLock: async (key) => {
      const entry = held.get(key);
      if (!entry) return;
      held.delete(key);
      entry.stop();
      await entry.lock.release();
    },
  };
}

/**
 * CMEK migration tick (the worker re-encrypts operator ciphertext page by page).
 *
 * Real AWS KMS is required for the migration tick: the worker re-encrypts
 * customer ciphertext page-by-page, and silently using a base64 dev mock
 * would be a confidentiality regression. `chooseCmekKmsForWorker` enforces
 * this: it hard-fails boot when prod-shaped but env-missing, and skips the tick
 * in dev (returns null). Other worker paths (drop-off, invocation, skill
 * review) use the dev KMS (`dev-kms.ts`) for data they only ever delete, never
 * surface.
 */
export async function startCmekMigration(deps: {
  db: WorkerDb;
  redis: WorkerRedis;
  operatorRepo: OperatorRepository;
  /** Stores of ciphertext the deployment adds to the engine's (its skills). */
  extraSteps?: readonly CmekMigrationStep[];
}): Promise<CmekMigrationWorker | null> {
  const { db, redis, operatorRepo, extraSteps } = deps;
  const cmekKmsSelection = chooseCmekKmsForWorker(process.env);
  let cmekMigrationWorker: CmekMigrationWorker | null = null;
  if (cmekKmsSelection.kind === 'real') {
    const cmekKms = new KmsService(cmekKmsSelection.config);
    const cmekMigrationRepo = new CmekMigrationRepository(db);

    // Per-operator resolver cache, same shape as the API's in `apps/api/src/config/wiring/`.
    // 5-minute TTL, Redis-pub/sub-invalidated on `stack:cmek-updated`, locally
    // evicted on KMS AccessDenied. Worker keeps its OWN
    // cache because the API's cache lives in a different process; pub/sub is
    // the only shared coherence channel.
    const cmekResolverCache = new Map<
      string,
      {
        state: {
          keyArn: string | null;
          status: 'none' | 'migrating' | 'active' | 'revoking' | 'revoked';
        };
        expiresAt: number;
      }
    >();
    const CMEK_CACHE_TTL_MS = 5 * 60 * 1000;
    cmekKms.setOperatorKeyHandlers({
      resolve: async (operatorId: string) => {
        const hit = cmekResolverCache.get(operatorId);
        const now = Date.now();
        if (hit && hit.expiresAt > now) return hit.state;
        const state = await operatorRepo.getCmekState(operatorId);
        cmekResolverCache.set(operatorId, { state, expiresAt: now + CMEK_CACHE_TTL_MS });
        return state;
      },
      evict: (operatorId: string) => {
        cmekResolverCache.delete(operatorId);
      },
      onLegacyFallback: () => {
        Sentry.addBreadcrumb({
          category: 'kms.legacy-fallback',
          message: 'decryptDirect succeeded without context after context-mismatch (worker)',
          level: 'info',
        });
      },
    });

    // pub/sub invalidation. The duplicate Redis connection is required —
    // ioredis subscribe-mode prohibits regular commands on the same client.
    const cmekSubscriber = redis.duplicate();
    await cmekSubscriber.subscribe('stack:cmek-updated');
    cmekSubscriber.on('message', (channel: string, message: string) => {
      if (channel === 'stack:cmek-updated' && message) {
        cmekResolverCache.delete(message);
        cmekKms.forgetOperator(message);
      }
    });

    cmekMigrationWorker = new CmekMigrationWorker({
      db,
      kms: cmekKms,
      operatorRepo,
      migrationRepo: cmekMigrationRepo,
      stackSystemOperatorId: process.env['STACK_SYSTEM_OPERATOR_ID'] ?? '',
      ...(extraSteps ? { extraSteps } : {}),
      publishCmekUpdated: async (operatorId) => {
        try {
          await redis.publish('stack:cmek-updated', operatorId);
        } catch (err) {
          console.warn('[CMEK] publish stack:cmek-updated failed', safeErrorSummary(err));
        }
      },
      ...cmekMigrationLocks(redis),
    });
    console.log(`Worker: CMEK migration tick enabled (region=${cmekKmsSelection.config.region}).`);
  } else {
    console.log(`Worker: ${cmekKmsSelection.reason}`);
  }

  return cmekMigrationWorker;
}
