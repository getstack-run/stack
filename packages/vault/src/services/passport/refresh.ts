import {
  ids,
  ForbiddenError,
  PassportExpiredError,
  PassportRevokedError,
  ServiceUnavailableError,
  StackError,
  PASSPORT_DEFAULT_TTL_SECONDS,
  PASSPORT_MAX_TTL_SECONDS,
  PASSPORT_REFRESH_GRACE_SECONDS,
  PASSPORT_ROTATION_OVERLAP_SECONDS,
  CHECKPOINT_DEFAULT_INTERVAL_SECONDS,
  resolveAllowDataFromGrant,
  allowDataFromIsSubset,
} from '@stack/shared';
import { type PassportPayload } from '../../crypto/passport-signer.js';
import { linkAuthorityRefs, verifyCarriedAuthorityRefs } from './authority-refs.js';
import { loadPassportLineage, requireActiveAgent, withActiveOperatorLock } from './context.js';
import { fleetDeadline, validateFleet } from './fleet.js';
import { identityClaimIdsForRefresh } from './identity-requirements.js';
import { clampToMission, requireLiveMission } from './mission.js';
import { assertPlatformIntentRenewal } from './platform-intent.js';
import {
  DEFAULT_PASSPORT_ROTATION,
  type PassportAuthorityTransaction,
  type PassportContext,
  type PassportJWTPayload,
  type PassportRefreshCaller,
} from './types.js';

/** What a refresh found that enforce mode refuses and observe mode only reports. */
export type RotationFinding = 'other_passport' | 'key_not_proven' | 'refresh_reuse';

const FINDING_WORDS: Record<RotationFinding, string> = {
  other_passport: 'A Passport presented as the bearer renewed another Passport, not itself',
  key_not_proven:
    "A Passport of an agent with its own key was renewed without the agent's key (only the Passport was presented)",
  refresh_reuse:
    "A Passport that a refresh had already replaced was renewed again after the retry window, with the owner's credential or the agent's key",
};

type SignedPassportResult = Awaited<ReturnType<PassportContext['signer']['sign']>>;

type RefreshOutcome =
  | { kind: 'signed'; result: SignedPassportResult; findings: RotationFinding[]; chainId: string }
  | { kind: 'reuse_refused'; chainId: string; sourceJti: string };

/**
 * Refresh a passport without expanding its signed authority.
 * For zero-downtime agents: refresh proactively before expiry (e.g. at 80% TTL).
 * Root tokens have a 24h recovery grace. Delegated tokens require a fresh
 * delegation when their original signed lifetime ends.
 *
 * Every refresh replaces the Passport it came from (`superseded_at`), which keeps verifying for
 * `PASSPORT_ROTATION_OVERLAP_SECONDS`. Under `enforce` (the default), what the caller proved decides what it may renew
 * (`caller`, from the API): a Passport as the bearer renews only itself and only while it is live; the token alone (a
 * Passport bearer or the token exchange) does not renew a keyed agent's Passport; a retry
 * inside the window answers the same new Passport; and a replaced Passport presented alone after the window is refused
 * and the owner told, without ending the chain. The owner's credential or the agent's key renews a replaced Passport as
 * a new one in the chain. `observe` answers every refresh as before rotation and records quiet notes instead.
 */
export async function refreshPassport(
  ctx: PassportContext,
  operatorId: string,
  token: string,
  ttlSeconds?: number,
  caller: PassportRefreshCaller = { kind: 'owner' },
) {
  const rotation = ctx.rotation ?? DEFAULT_PASSPORT_ROTATION;
  const claims = await ctx.signer.verify(token, { ignoreExpiration: true });
  // A command's Passport is that command's credential: it ends with the command and is never renewed.
  if (claims.stk.workspace_command) throw new ForbiddenError('A workspace command Passport is not refreshed');
  // A ship Passport is renewed only by a fresh OIDC token from the promoter's machine (POST /v1/ship/passport).
  if (claims.stk.platform_intent === 'ship' || claims.stk.ship) throw new ForbiddenError('A ship Passport is not refreshed');
  await validateFleet(ctx, claims);
  if (claims.stk.operator_id !== operatorId) {
    throw new ForbiddenError('Passport belongs to a different operator');
  }
  // A platform Passport opens STACK's own admin routes: only the platform-staff owner's credential renews it (and the
  // monitoring agent the deployment names, its own monitor Passport). An agent's key or the token alone never does.
  if (claims.stk.platform_intent) {
    assertPlatformIntentRenewal(ctx, claims.stk.platform_intent, claims.stk.agent_id, caller);
  }
  const expired = Date.now() >= claims.exp * 1000;
  // Found before the lock and reported with the others once the refresh is done.
  const earlyFindings: RotationFinding[] = [];
  if (caller.kind === 'passport') {
    // A Passport as the bearer renews only itself, and only while it is live, once rotation is enforced: holding one
    // Passport of an agent must not revive another (an expired one of another session or Mission may carry wider
    // scope). Observed, renewing another is noted and goes through as before.
    if (caller.jti !== claims.jti) {
      if (rotation.mode === 'enforce') {
        throw new ForbiddenError(
          "A Passport renews only itself. Renew another Passport with the agent's key or the owner's credential",
        );
      }
      earlyFindings.push('other_passport');
    } else if (expired && rotation.mode === 'enforce') {
      throw new PassportExpiredError();
    }
  }
  if (caller.kind === 'token_exchange' && expired && rotation.tokenExchangeRefusesExpired) {
    // The token alone is no proof once it has expired: an expired Passport is renewed by the agent's key or the owner.
    throw new PassportExpiredError();
  }

  const outcome = await withActiveOperatorLock(ctx, operatorId, async (tx, operator): Promise<RefreshOutcome> => {
    const now = Date.now();
    if (now - claims.exp * 1000 > PASSPORT_REFRESH_GRACE_SECONDS * 1000) {
      throw new PassportExpiredError();
    }
    const lineage = await loadPassportLineage(ctx, claims, tx, true);
    const source = lineage[0]!;
    if (source.checked_out_at) throw new PassportRevokedError();
    const agent = await requireActiveAgent(ctx, operatorId, claims.stk.agent_id, tx);
    await validateFleet(ctx, claims);

    const findings: RotationFinding[] = [...earlyFindings];
    const chainId = source.chain_id ?? source.jti;
    if ((caller.kind === 'passport' || caller.kind === 'token_exchange') && agent.pubkey && agent.enrolled_at) {
      // Only the token was proved, and the agent has its own key: it proves the key on every refresh. An agent with no
      // key of its own renews by its Passport for as long as its Mission is live, as before rotation.
      findings.push('key_not_proven');
    }
    if (rotation.mode === 'enforce' && findings.includes('key_not_proven')) {
      throw new ForbiddenError("This agent has its own key: renew its Passport with the agent's key or the owner's credential");
    }

    let refreshedFrom: string | null = source.jti;
    if (source.superseded_at && rotation.mode === 'enforce') {
      const answer = await answerRetry(ctx, operatorId, source, tx);
      if (answer.kind === 'retry') return { kind: 'signed', result: answer.result, findings, chainId };
      if (answer.kind === 'revoked') throw new PassportRevokedError();
      if (caller.kind === 'passport' || caller.kind === 'token_exchange') {
        // A replaced Passport, past its window, renewed on the strength of the token alone: whoever holds it now is
        // either a client that lost its refresh's answer or someone who copied the token. Refused either way. The chain
        // is not ended, so that anyone who once saw an old token cannot end the chain of the agent holding the new one;
        // the owner is told after the transaction.
        return { kind: 'reuse_refused', chainId, sourceJti: source.jti };
      }
    }
    if (source.superseded_at) {
      // The owner's credential or the agent's own key renews a replaced Passport as a new Passport in the same chain
      // (its source already has its successor): those can issue a Passport anyway, so this is a lost answer retried,
      // not a theft. Observed, every caller is answered so, as before rotation. Past the window it is noted.
      if (source.superseded_at.getTime() + PASSPORT_ROTATION_OVERLAP_SECONDS * 1000 <= now) findings.push('refresh_reuse');
      refreshedFrom = null;
    }

    await verifyCarriedAuthorityRefs(ctx, claims);

    const rank = { standard: 1, logged: 2, enforced: 3 } as const;
    const currentMode =
      agent.accountability_mode === 'standard'
        ? 'standard'
        : agent.accountability_mode === 'logged'
          ? 'logged'
          : 'enforced';
    const signedMode = claims.stk.accountability ?? currentMode;
    const accountability = rank[currentMode] > rank[signedMode] ? currentMode : signedMode;
    const checkpointInterval = Math.min(
      claims.stk.checkpoint_interval ?? CHECKPOINT_DEFAULT_INTERVAL_SECONDS,
      source.checkpoint_interval_seconds ?? CHECKPOINT_DEFAULT_INTERVAL_SECONDS,
    );
    let ttl = Math.min(ttlSeconds ?? PASSPORT_DEFAULT_TTL_SECONDS, PASSPORT_MAX_TTL_SECONDS);
    if (accountability === 'enforced') ttl = Math.min(ttl, checkpointInterval);
    if (lineage.length > 1) {
      // A checkpoint can extend a parent's stored expiry without extending
      // its signed JWT. Without a fresh signed parent, renewal cannot add
      // duration to the delegated token. Re-delegate from a valid parent
      // when this signed lifetime ends.
      ttl = Math.min(
        ttl,
        Math.floor((claims.exp * 1000 - Date.now()) / 1000),
        ...lineage
          .slice(1)
          .map((parent) => Math.floor((parent.expires_at.getTime() - Date.now()) / 1000)),
      );
    }
    if (ttl <= 0) throw new PassportExpiredError();

    const originalClaimIds = identityClaimIdsForRefresh(claims.stk.identity_claims);
    const identityClaims = await ctx.identityVerification.buildPassportClaimRefs(
      operatorId,
      originalClaimIds,
    );

    // Delegation derives permission from the original granting agent. A
    // child need not have a separate standing grant, and its own broader
    // grants must never replace restrictions inherited from its parent.
    const grantOwner = lineage[lineage.length - 1]!.agent_id;
    const grants = await ctx.serviceRepo.findGrantsWithConnectionByAgent(grantOwner, tx);
    const activeProviders = grants
      .filter(({ connection }) => connection?.status === 'active')
      .map(({ connection }) => connection!.provider);
    const services: PassportPayload['services'] = [];
    for (const original of claims.stk.services) {
      const current = grants.find(
        ({ connection }) =>
          connection !== null &&
          connection.id === original.connection_id &&
          connection.status === 'active' &&
          connection.provider === original.service_name &&
          connection.service_id === original.service_id,
      );
      if (!current?.connection) continue;
      const { grant, connection } = current;
      const scopes = original.scopes.includes('*')
        ? grant.scopes
        : original.scopes.filter(
            (scope) => grant.scopes.includes('*') || grant.scopes.includes(scope),
          );
      if (scopes.length === 0) continue;
      const constraints = [
        ...new Map(
          [...(original.constraints ?? []), ...(grant.constraints ?? [])].map((constraint) => [
            JSON.stringify([constraint.path, constraint.op, constraint.value]),
            constraint,
          ]),
        ).values(),
      ];
      if (constraints.length > 32) {
        throw new ForbiddenError(
          `Too many constraints on refreshed scope for ${original.service_name} (max 32)`,
        );
      }
      const allowedFlows = resolveAllowDataFromGrant(
        grant.allow_data_from ?? [],
        activeProviders,
        connection.provider,
      );
      const { allow_data_from: _flows, allow_data_from_inherited: _inherited, ...rest } = original;
      services.push({
        ...rest,
        scopes,
        credential_ref: connection.credential_ref,
        constraints,
        ...refreshedAllowDataFrom(original, allowedFlows),
      });
    }

    const platformIntent =
      operator.is_platform_staff &&
      (claims.stk.platform_intent !== 'monitor' || operatorId === ctx.systemOperatorId)
        ? claims.stk.platform_intent
        : undefined;
    // Refresh renews a credential for a live Mission only. A Passport with no
    // Mission (or one whose platform privilege lapsed) and a Passport whose
    // Mission ended are refused. Read under the operator lock, which a
    // Mission's end also takes.
    const mission = await requireLiveMission(ctx, operatorId, claims.stk.mission_ids, platformIntent);
    const payload: PassportPayload = {
      ...claims.stk,
      agent_name: agent.name,
      services,
      identity_claims: identityClaims,
      accountability,
      ...(accountability === 'enforced' ? { checkpoint_interval: checkpointInterval } : {}),
    };
    delete payload.platform_intent;
    if (platformIntent) payload.platform_intent = platformIntent;
    const jti = ids.passport();
    // The preceding lookups can take time. Apply absolute delegated
    // deadlines at signing as well as at admission.
    if (lineage.length > 1) {
      const signingNow = Date.now();
      ttl = Math.min(
        ttl,
        Math.floor((claims.exp * 1000 - signingNow) / 1000),
        ...lineage
          .slice(1)
          .map((parent) => Math.floor((parent.expires_at.getTime() - signingNow) / 1000)),
      );
    }
    if (claims.stk.fleet) {
      ttl = Math.min(
        ttl,
        Math.floor(
          ((await fleetDeadline(ctx, operatorId, agent.id, claims.stk.fleet)) - Date.now()) / 1000,
        ),
      );
    }
    ttl = clampToMission(ttl, mission);
    if (ttl <= 0) throw new PassportExpiredError();
    const result = await ctx.signer.sign(jti, payload, ttl);
    // Enforced, the successor is sealed before anything is written, so a retry inside the window gets this same
    // Passport; a key service that cannot seal in time fails the refresh whole, since a retry would otherwise read as a
    // reuse and end the chain. Observed, nothing is sealed and the key service is not called: a retry makes a new
    // Passport, as every refresh did before rotation.
    const sealer = refreshedFrom && rotation.mode === 'enforce' ? ctx.successorSealer : undefined;
    const sealed = sealer
      ? await withinKeyServiceTime(sealer.seal({ operatorId, sourceJti: source.jti, token: result.token }))
      : null;
    await ctx.passportRepo.create(
      {
        jti,
        operator_id: operatorId,
        agent_id: agent.id,
        session_id: claims.stk.session_id,
        delegation_depth: claims.stk.delegation_depth,
        parent_passport_id: claims.stk.parent_passport_id ?? null,
        expires_at: result.expires_at,
        identity_claim_ids: identityClaims?.length
          ? identityClaims.map((claim) => claim.claim_id)
          : null,
        intent_summary: claims.stk.intent_summary ?? source.intent_summary,
        intent_services: claims.stk.intent_services ?? source.intent_services,
        intent_refs: claims.stk.intent_refs ?? source.intent_refs,
        intent_delegates: source.intent_delegates,
        estimated_duration_seconds: source.estimated_duration_seconds,
        checkpoint_interval_seconds:
          accountability === 'enforced' ? checkpointInterval : source.checkpoint_interval_seconds,
        ...(claims.stk.mission_ids ? { mission_ids: claims.stk.mission_ids } : {}),
        chain_id: chainId,
        refreshed_from: refreshedFrom,
      },
      tx,
    );
    if (refreshedFrom) {
      const supersededAt = new Date();
      const marked = await ctx.passportRepo.markSuperseded(
        source.jti,
        {
          supersededAt,
          successorEncrypted: sealed,
          successorUntil: sealed
            ? new Date(supersededAt.getTime() + PASSPORT_ROTATION_OVERLAP_SECONDS * 1000)
            : null,
        },
        tx,
      );
      // The operator lock serialises refreshes, so the source was not replaced since it was read.
      if (!marked) throw new PassportRevokedError();
    }
    if (claims.stk.authority_refs) {
      await linkAuthorityRefs(
        ctx,
        { operatorId, passportJti: jti, refs: claims.stk.authority_refs },
        tx,
      );
    }
    return { kind: 'signed', result, findings, chainId };
  });

  if (outcome.kind === 'reuse_refused') {
    await recordRotationEvent(ctx, claims, {
      signalType: 'passport_refresh_reuse',
      severity: 'warning',
      message:
        'A Passport that a refresh had already replaced was presented again to be renewed, with nothing but the token. It was refused. If the agent did not lose a refresh answer, someone else holds a copy of its Passport: revoke the agent\'s Passports.',
      metadata: { chain_id: outcome.chainId, source_jti: outcome.sourceJti, caller: caller.kind },
      // A client retrying a lost answer asks again and again: the owner is told once a day per chain.
      dedupKey: `passport_refresh_reuse:${outcome.chainId}`,
    });
    throw new PassportRevokedError();
  }
  for (const finding of outcome.findings) {
    await recordRotationEvent(ctx, claims, {
      signalType: 'passport_rotation_observed',
      // Information, not a warning: a checkout review counts no info flag, so a note never flags or blocks an agent.
      severity: 'info',
      message: `${FINDING_WORDS[finding]}. Allowed while rotation is observed; refused once it is enforced.`,
      metadata: { finding, caller: caller.kind },
      // Once a day per refresh chain: every refresh makes a new Passport, and a chain renewed every 15 minutes must not
      // leave a hundred notes a day.
      dedupKey: `passport_rotation:${finding}:${outcome.chainId}`,
      quiet: true,
    });
  }
  return outcome.result;
}

/**
 * A refresh of a source that has a successor. Inside the window, with the successor still live, the sealed successor
 * is the answer (same token, same jti, same expiry). Its successor revoked: the caller is told so and nothing else
 * happens. Anything else is a reuse.
 */
async function answerRetry(
  ctx: PassportContext,
  operatorId: string,
  source: { jti: string; successor_encrypted: string | null; successor_until: Date | null },
  tx: PassportAuthorityTransaction,
): Promise<{ kind: 'retry'; result: SignedPassportResult } | { kind: 'revoked' } | { kind: 'reuse' }> {
  const successor = await ctx.passportRepo.findSuccessor(source.jti, tx);
  if (!successor) return { kind: 'reuse' };
  if (successor.revoked_at) return { kind: 'revoked' };
  const open =
    !successor.superseded_at &&
    source.successor_encrypted !== null &&
    source.successor_until !== null &&
    source.successor_until.getTime() > Date.now() &&
    ctx.successorSealer;
  if (!open) return { kind: 'reuse' };
  // A retry the key service cannot answer in time is retried, never read as a reuse that would end the chain.
  const token = await withinKeyServiceTime(
    open.open({ operatorId, sourceJti: source.jti, sealed: source.successor_encrypted! }),
  );
  const sealedClaims = await ctx.signer.verify(token, { ignoreExpiration: true }).catch(() => null);
  if (!sealedClaims || sealedClaims.jti !== successor.jti) return { kind: 'reuse' };
  return { kind: 'retry', result: { token, jti: successor.jti, expires_at: successor.expires_at } };
}

/** How long a refresh waits on the key service. The call is made under the operator's lock, so it must not hang it. */
const KEY_SERVICE_WAIT_MS = 3_000;

/** The key service's answer, or 503 when it fails or does not answer in time. */
async function withinKeyServiceTime<T>(call: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('key service timeout')), KEY_SERVICE_WAIT_MS);
  });
  try {
    return await Promise.race([call, late]);
  } catch {
    call.catch(() => undefined);
    throw new ServiceUnavailableError('Passport refresh is temporarily unavailable, please retry');
  } finally {
    clearTimeout(timer);
  }
}

/** A rotation event never fails the refresh it describes: the refresh has already committed. */
async function recordRotationEvent(
  ctx: PassportContext,
  claims: PassportJWTPayload,
  event: {
    signalType: 'passport_refresh_reuse' | 'passport_rotation_observed';
    severity: 'warning' | 'info';
    message: string;
    metadata: Record<string, unknown>;
    dedupKey?: string;
    /** A note for STACK's measurement: recorded and shown, never notified. */
    quiet?: boolean;
  },
): Promise<void> {
  try {
    await ctx.securityEvent().record({
      operatorId: claims.stk.operator_id,
      agentId: claims.stk.agent_id,
      passportJti: claims.jti,
      signalType: event.signalType,
      severity: event.severity,
      message: event.message,
      metadata: event.metadata,
      ...(claims.stk.mission_ids ? { missionIds: claims.stk.mission_ids } : {}),
      ...(event.dedupKey ? { dedupKey: event.dedupKey, dedupWindowSeconds: 24 * 60 * 60 } : {}),
      ...(event.quiet ? { quiet: true } : {}),
    });
  } catch (error) {
    if (error instanceof StackError) return;
    console.warn('[passport-refresh] rotation event not recorded');
  }
}

/**
 * The flows a refreshed scope carries. A scope issued without its own list inherited the grant's, so it follows the
 * grant as it is now: a flow the grant gained since is carried and one it lost is dropped. A scope issued with an
 * explicit list keeps that list, narrowed to what the grant still permits. Neither can exceed the grant.
 */
function refreshedAllowDataFrom(
  original: { allow_data_from?: string[]; allow_data_from_inherited?: true },
  allowedFlows: string[],
): { allow_data_from?: string[]; allow_data_from_inherited?: true } {
  if (original.allow_data_from_inherited === true) {
    return {
      ...(allowedFlows.length > 0 ? { allow_data_from: allowedFlows } : {}),
      allow_data_from_inherited: true,
    };
  }
  return {
    allow_data_from: (original.allow_data_from ?? []).filter((flow) =>
      allowDataFromIsSubset([flow], allowedFlows),
    ),
  };
}
