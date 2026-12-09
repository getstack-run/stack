import { and, asc, eq, isNotNull, isNull, lt } from 'drizzle-orm';
import { identityClaims, ids, operators, safeErrorSummary } from '@stack/shared';
import { revokePassportsByCarriedClaim } from '@stack/vault';
import type { AuditService, PassportRepository } from '@stack/vault';
import type { WorkerDb } from '../redis.js';

/** Claims taken into one pass, so a backlog is worked through over several ticks instead of in one. */
export const AUTO_REVOKE_BATCH = 200;

const REASON = 'Claim expired (auto-revoke)';

/** One or more claims did not finish this pass; each is still marked and is taken again on the next. */
export class AutoRevokeIncompleteError extends Error {
  constructor(readonly failed: number) {
    super(`identity auto-revoke left ${failed} claim(s) pending for the next pass`);
    this.name = 'AutoRevokeIncompleteError';
  }
}

/**
 * Auto-revoke: expired, non-revoked claims of operators with identity_auto_revoke = true are revoked, and every active
 * Passport carrying one is revoked with them.
 *
 * The steps are not one transaction (Redis and the event are outside the database), so the claim carries a mark,
 * `auto_revoke_pending_at`, from the moment it is revoked until the last step. The mark is set in the same statement as
 * `revoked_at`, and cleared in the transaction that writes the audit row. Each pass first takes every claim still marked
 * (a pass that failed part-way, on any machine) and runs the steps again: revoking the carried Passports, their flags and
 * the event are all safe to repeat, and the audit row and the clearing commit together, so a claim is audited once. A
 * revocation that began is therefore never lost, and the operator's setting is not read again for a claim already revoked.
 */
export async function autoRevokeExpiredClaims(
  db: WorkerDb,
  deps: {
    passportRepo: PassportRepository;
    redis: import('ioredis').Redis;
    audit: AuditService;
    now?: Date;
  },
) {
  const now = deps.now ?? new Date();

  // Claims revoked by an earlier pass whose Passports, flags, event or audit row did not all land.
  const pending = await db
    .select({ id: identityClaims.id, operator_id: identityClaims.operator_id })
    .from(identityClaims)
    .where(isNotNull(identityClaims.auto_revoke_pending_at))
    .orderBy(asc(identityClaims.auto_revoke_pending_at))
    .limit(AUTO_REVOKE_BATCH);

  // Expired claims belonging to operators with auto-revoke enabled, not yet revoked.
  const expired = await db
    .select({ id: identityClaims.id, operator_id: identityClaims.operator_id })
    .from(identityClaims)
    .innerJoin(operators, eq(identityClaims.operator_id, operators.id))
    .where(
      and(
        eq(operators.identity_auto_revoke, true),
        lt(identityClaims.expires_at, now),
        isNull(identityClaims.revoked_at),
      ),
    )
    .orderBy(asc(identityClaims.expires_at))
    .limit(AUTO_REVOKE_BATCH);

  let failed = 0;

  for (const claim of pending) {
    try {
      await propagate(db, deps, claim);
    } catch (error) {
      failed += 1;
      console.error('[IDENTITY_AUTO_REVOKE] retry did not finish and is still pending:', safeErrorSummary(error));
    }
  }

  for (const claim of expired) {
    try {
      // Take the claim atomically, revoking it and marking it pending in one statement: only one worker revokes it, and
      // if any later step fails the mark makes the next pass finish it.
      const [revoked] = await db
        .update(identityClaims)
        .set({ revoked_at: now, auto_revoke_pending_at: now })
        .where(and(eq(identityClaims.id, claim.id), isNull(identityClaims.revoked_at)))
        .returning({ id: identityClaims.id, operator_id: identityClaims.operator_id });
      if (!revoked) continue;
      await propagate(db, deps, revoked);
    } catch (error) {
      failed += 1;
      console.error('[IDENTITY_AUTO_REVOKE] revoke did not finish and is left pending:', safeErrorSummary(error));
    }
  }

  if (failed > 0) throw new AutoRevokeIncompleteError(failed);
}

/**
 * Every step after the claim's own revocation. Safe to run again for the same claim: the Passport revoke only touches
 * rows not yet revoked, the flags are idempotent SETs, and the event names the claim. The audit row and the clearing of
 * the mark are one transaction, and the clearing is conditional on the mark (its row lock is held to the commit), so
 * when two machines finish the same claim at once only the one that clears the mark writes the audit row.
 */
async function propagate(
  db: WorkerDb,
  deps: { passportRepo: PassportRepository; redis: import('ioredis').Redis; audit: AuditService },
  claim: { id: string; operator_id: string },
): Promise<void> {
  const start = Date.now();
  const result = await revokePassportsByCarriedClaim({
    passportRepo: deps.passportRepo,
    redis: deps.redis,
    operatorId: claim.operator_id,
    claimId: claim.id,
    reason: REASON,
  });

  await db.transaction(async (tx) => {
    const [cleared] = await tx
      .update(identityClaims)
      .set({ auto_revoke_pending_at: null })
      .where(and(eq(identityClaims.id, claim.id), isNotNull(identityClaims.auto_revoke_pending_at)))
      .returning({ id: identityClaims.id });
    // Another machine finished it first: its audit row stands, and this one writes none.
    if (!cleared) return;
    await deps.audit.write(
      {
        ctx: {
          trace_id: ids.session(),
          span_id: ids.session(),
          operator_id: claim.operator_id,
          agent_id: 'system',
          passport_jti: 'none',
        },
        layer: 'vault',
        action: 'identity.claim.auto_revoke',
        outcome: 'success',
        duration_ms: Date.now() - start,
        payload_hash: claim.id,
      },
      tx,
    );
  });

  console.log(`Auto-revoke: claim ${claim.id} expired, revoked ${result.revoked_count} passports`);
}
