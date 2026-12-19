import {
  acquireOAuthOperatorLock,
  PASSPORT_MAX_DELEGATION_DEPTH,
  PASSPORT_ROTATION_OVERLAP_SECONDS,
  PassportExpiredError,
  PassportRevokedError,
  ServiceUnavailableError,
  isRedisUnavailableError,
} from '@stack/shared';
import type { PassportRepository } from '../../repositories/passport-repo.js';
import type { OperatorRepository } from '../../repositories/operator-repo.js';
import {
  DEFAULT_PASSPORT_ROTATION,
  type PassportAuthorityTransaction,
  type PassportContext,
  type PassportJWTPayload,
  type PassportServiceDependencies,
} from './types.js';

const REQUIRED_DEPENDENCIES: ReadonlyArray<{
  key: keyof PassportServiceDependencies;
  kind: 'object' | 'function';
}> = [
  { key: 'identityVerification', kind: 'object' },
  { key: 'claimMatcher', kind: 'object' },
  { key: 'identityRepo', kind: 'object' },
  { key: 'passportClaimsRepo', kind: 'object' },
  { key: 'missionLookup', kind: 'function' },
  { key: 'securityEvent', kind: 'function' },
  { key: 'authorityLookup', kind: 'function' },
  { key: 'fleetLookup', kind: 'function' },
];

/**
 * Refuse to build a PassportService that is missing a dependency. The types
 * already require each one; this covers a caller that casts around them, so a
 * half-wired service fails at boot instead of skipping a check at request time.
 */
export function assertPassportDependencies(dependencies: PassportServiceDependencies): void {
  for (const { key, kind } of REQUIRED_DEPENDENCIES) {
    const value: unknown = dependencies?.[key];
    const present =
      kind === 'function' ? typeof value === 'function' : typeof value === 'object' && value !== null;
    if (!present) {
      throw new Error(`PassportService requires its ${key} dependency at construction`);
    }
  }
}

type ActiveOperator = NonNullable<Awaited<ReturnType<OperatorRepository['findById']>>>;

/** Run `work` in a transaction holding the operator lock, with the operator known to be active. */
export async function withActiveOperatorLock<T>(
  ctx: PassportContext,
  operatorId: string,
  work: (tx: PassportAuthorityTransaction, operator: ActiveOperator) => Promise<T>,
): Promise<T> {
  return ctx.db.transaction(async (tx) => {
    await acquireOAuthOperatorLock(tx, operatorId);
    const operator = await ctx.operatorRepo.findById(operatorId, tx);
    if (!operator || operator.status !== 'active') {
      throw new PassportRevokedError();
    }
    return work(tx, operator);
  });
}

/** Run `work` in a transaction holding the operator lock. */
export async function withOperatorLock<T>(
  ctx: PassportContext,
  operatorId: string,
  work: (tx: PassportAuthorityTransaction) => Promise<T>,
): Promise<T> {
  return ctx.db.transaction(async (tx) => {
    await acquireOAuthOperatorLock(tx, operatorId);
    return work(tx);
  });
}

export async function requireActiveAgent(
  ctx: PassportContext,
  operatorId: string,
  agentId: string,
  tx?: PassportAuthorityTransaction,
) {
  const agent = await ctx.agentRepo.findById(agentId, tx);
  if (
    !agent ||
    agent.operator_id !== operatorId ||
    agent.status !== 'active' ||
    agent.passport_blocked
  ) {
    throw new PassportRevokedError();
  }
  return agent;
}

/** Recheck persisted authority; admission callers hold the lifecycle lock. */
export async function loadPassportLineage(
  ctx: PassportContext,
  claims: PassportJWTPayload,
  tx?: PassportAuthorityTransaction,
  allowExpiredSource = false,
) {
  const lineage: NonNullable<Awaited<ReturnType<PassportRepository['findByJti']>>>[] = [];
  const seen = new Set<string>();
  let jti: string | null = claims.jti;
  let expectedDepth = claims.stk.delegation_depth;
  while (jti) {
    if (seen.has(jti) || lineage.length > PASSPORT_MAX_DELEGATION_DEPTH)
      throw new PassportRevokedError();
    seen.add(jti);
    const record = await ctx.passportRepo.findByJti(jti, tx);
    if (
      !record ||
      record.operator_id !== claims.stk.operator_id ||
      record.revoked_at ||
      record.session_id !== claims.stk.session_id ||
      record.delegation_depth !== expectedDepth ||
      (lineage.length === 0 &&
        (record.agent_id !== claims.stk.agent_id ||
          (record.parent_passport_id ?? null) !== (claims.stk.parent_passport_id ?? null)))
    ) {
      throw new PassportRevokedError();
    }
    if (
      (!allowExpiredSource || lineage.length > 0) &&
      record.expires_at.getTime() <= Date.now()
    ) {
      throw new PassportExpiredError();
    }
    if (lineage.length === 0 && !allowExpiredSource) assertNotSuperseded(ctx, record);
    await requireActiveAgent(ctx, claims.stk.operator_id, record.agent_id, tx);
    lineage.push(record);
    jti = record.parent_passport_id;
    expectedDepth -= 1;
  }
  if (expectedDepth !== -1) throw new PassportRevokedError();
  return lineage;
}

const SUPERSEDED_USE_NOTED = new Map<string, number>();
const SUPERSEDED_USE_NOTED_MAX = 10_000;
const SUPERSEDED_USE_NOTE_MS = 24 * 60 * 60 * 1000;

/** True the first time a replaced Passport's late use is seen in this process in a day. Bounded: the oldest go first. */
export function firstSupersededUseToday(jti: string, now: number = Date.now()): boolean {
  const noted = SUPERSEDED_USE_NOTED.get(jti);
  if (noted !== undefined && now - noted < SUPERSEDED_USE_NOTE_MS) return false;
  SUPERSEDED_USE_NOTED.delete(jti);
  if (SUPERSEDED_USE_NOTED.size >= SUPERSEDED_USE_NOTED_MAX) {
    const oldest = SUPERSEDED_USE_NOTED.keys().next().value;
    if (oldest !== undefined) SUPERSEDED_USE_NOTED.delete(oldest);
  }
  SUPERSEDED_USE_NOTED.set(jti, now);
  return true;
}

/**
 * The Passport presented (never an ancestor: a delegated child keeps working under a parent that was refreshed) may be
 * used for `PASSPORT_ROTATION_OVERLAP_SECONDS` after a refresh replaced it. Later, enforced rotation refuses it and
 * observed rotation lets it through with a warning. A refresh reads its own source with `allowExpiredSource` and decides
 * about a replaced source itself.
 */
function assertNotSuperseded(
  ctx: PassportContext,
  record: { jti: string; operator_id: string; agent_id: string; superseded_at: Date | null },
): void {
  if (!record.superseded_at) return;
  if (record.superseded_at.getTime() + PASSPORT_ROTATION_OVERLAP_SECONDS * 1000 > Date.now()) return;
  if ((ctx.rotation ?? DEFAULT_PASSPORT_ROTATION).mode === 'enforce') throw new PassportRevokedError();
  // A client that keeps an old bearer uses it on every call; the note is asked for once a day per Passport and process,
  // so those calls cost nothing more.
  if (!firstSupersededUseToday(record.jti)) return;
  // Observe: recorded once a day per Passport as a quiet note, never awaited on the request and never failing it.
  void Promise.resolve()
    .then(() =>
      ctx.securityEvent().record({
        operatorId: record.operator_id,
        agentId: record.agent_id,
        passportJti: record.jti,
        signalType: 'passport_rotation_observed',
        // Information: a checkout review counts no info flag, so the note never flags or blocks the agent.
        severity: 'info',
        message:
          'A Passport a refresh had replaced was used after the overlap. Allowed while rotation is observed; refused once it is enforced.',
        metadata: { finding: 'superseded_use' },
        dedupKey: `passport_rotation:superseded_use:${record.jti}`,
        dedupWindowSeconds: 24 * 60 * 60,
        // Measurement for STACK while rotation is observed: shown with the account's events, told to nobody.
        quiet: true,
      }),
    )
    .catch(() => undefined);
}

/**
 * The Redis revocation flag. A Redis outage fails closed and retriable: the
 * flag is not readable, so the Passport is neither accepted nor reported
 * revoked, and the caller gets a 503 it can retry.
 */
export async function isFlaggedRevoked(ctx: PassportContext, jti: string): Promise<boolean> {
  let cached: string | null;
  try {
    cached = await ctx.redis.get(`revoked:${jti}`);
  } catch (err) {
    if (isRedisUnavailableError(err)) {
      throw new ServiceUnavailableError('Revocation check temporarily unavailable, please retry');
    }
    throw err;
  }
  return cached === '1';
}

/** Redis revocation flag first (fast), then the database. */
export async function isRevoked(ctx: PassportContext, jti: string): Promise<boolean> {
  if (await isFlaggedRevoked(ctx, jti)) return true;
  return ctx.passportRepo.isRevoked(jti);
}

/**
 * Run `work` in one read-only transaction on a single snapshot, and no lock.
 *
 * Verification only reads. What it needs is that the Passport's row, its
 * ancestors, their agents and the grants are one consistent state, so a writer
 * that revokes a Passport and replaces its grants in one transaction is seen
 * either wholly or not at all. A repeatable-read snapshot gives that without
 * the per-operator advisory lock the writers hold among themselves: the lock
 * only made a verification wait behind an in-flight writer, and a verification
 * that runs just before the writer commits is indistinguishable from one that
 * finished a moment earlier. Taking the lock also made every verification of
 * one operator wait for every other.
 */
export async function withReadSnapshot<T>(
  ctx: PassportContext,
  work: (tx: PassportAuthorityTransaction) => Promise<T>,
): Promise<T> {
  return ctx.db.transaction(work, { isolationLevel: 'repeatable read', accessMode: 'read only' });
}
