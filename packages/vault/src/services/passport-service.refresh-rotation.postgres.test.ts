import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import {
  agents,
  createDb,
  ForbiddenError,
  missions,
  operators,
  passportClaims,
  passports,
  PassportExpiredError,
  PassportRevokedError,
  ServiceUnavailableError,
} from '@stack/shared';
import { AgentRepository } from '../repositories/agent-repo.js';
import { MissionRepository } from '../repositories/mission-repo.js';
import { OperatorRepository } from '../repositories/operator-repo.js';
import { PassportClaimsRepository } from '../repositories/passport-claims-repo.js';
import { PassportRepository } from '../repositories/passport-repo.js';
import { ServiceRepository } from '../repositories/service-repo.js';
import { PassportSigner } from '../crypto/passport-signer.js';
import { MissionService } from './mission-service.js';
import { createMissionPassportRevoker, PassportService } from './passport-service.js';
import type { PassportRotationSettings, PassportSuccessorSealer } from './passport/types.js';
import { passportTestWiring } from './passport-service.test-support.js';

/**
 * Refresh rotation, on PostgreSQL (skipped without DATABASE_URL), so the conditional updates, the unique index on
 * `refreshed_from` and the chain reads are the real ones.
 *
 *   R1: a refresh replaces its source; the source still verifies inside the overlap
 *   R2: enforce: a retry inside the window answers the same new Passport, and no second row is made
 *   R3: enforce: a replaced Passport renewed again after the window: by the token alone refused (owner told, chain lives),
 *       by the owner's credential or the agent's key renewed as a new Passport in the chain
 *   R4: observe: the same refresh goes through as a sibling in the chain and is noted
 *   R5: enforce: a replaced Passport used after the overlap is refused; observe lets it through
 *   R6: enforce: a Passport as the bearer renews only itself, and only while it is live
 *   R7: the token exchange renews only a live Passport
 *   R8: enforce: revoking any Passport of a chain revokes the chain
 *   R9: enforce: a retry whose successor was revoked is told so, and nothing else is revoked
 *   R10: the sweep forgets a sealed successor whose window passed
 *   R11: enforce: a keyed agent renewed by its Passport alone is refused; observe notes it
 *   R12: observe: a Passport as the bearer renews another, as before rotation, with a note
 *   R13: observe: revoking a Passport revokes it and its children only, as before rotation
 *   R14: enforce: a chain revoke keeps the other members' attached claims and leaves members dead past the grace
 *   R15: a revoke for one stale token (scope passport) never ends its chain, in either mode
 *   R16: enforce: an anonymous token exchange of a replaced Passport is refused and never ends the chain
 *   R17: observe never calls the key service; enforce refuses a failing or hung one within seconds and writes nothing
 *   R18: the notes are quiet info, once a day per chain, and a late use is noted once per process
 *   R19: observe: refreshes of one token inside the window each make their own live Passport, with no note
 *   R20: observe: a source whose successor was revoked still renews
 */

const DATABASE_URL = process.env['DATABASE_URL'];
const describeWithDb = DATABASE_URL ? describe : describe.skip;

/** A sealer that binds the sealed token to its operator and source, as the KMS context does. */
function testSealer(): PassportSuccessorSealer {
  return {
    async seal({ operatorId, sourceJti, token }) {
      return Buffer.from(JSON.stringify({ operatorId, sourceJti, token })).toString('base64');
    },
    async open({ operatorId, sourceJti, sealed }) {
      const body = JSON.parse(Buffer.from(sealed, 'base64').toString('utf8')) as Record<string, string>;
      if (body['operatorId'] !== operatorId || body['sourceJti'] !== sourceJti) throw new Error('context mismatch');
      return body['token']!;
    },
  };
}

describeWithDb('Passport refresh rotation', () => {
  const db = createDb(DATABASE_URL!);
  const suffix = randomUUID().replaceAll('-', '').slice(0, 16);
  const operatorId = `op_rotation_${suffix}`;
  const agentId = `agt_rotation_${suffix}`;
  const keyedAgentId = `agt_rotation_keyed_${suffix}`;
  const redisStore = new Map<string, string>();
  const published: unknown[] = [];
  const redis = {
    get: async (key: string) => redisStore.get(key) ?? null,
    set: async (key: string, value: string) => { redisStore.set(key, value); return 'OK'; },
    publish: async (_channel: string, message: string) => { published.push(JSON.parse(message)); return 1; },
    pipeline: () => {
      const ops: Array<[string, string]> = [];
      return {
        set: (key: string, value: string) => { ops.push([key, value]); },
        exec: async () => { for (const [k, v] of ops) redisStore.set(k, v); return ops.map(() => [null, 'OK']); },
      };
    },
  };
  let claimSeq = 0;
  const claimRegistry = {
    async registerClaim(
      input: { operatorId: string; payload: Record<string, unknown> },
      options: { persistence?: Pick<PassportClaimsRepository, 'insert'> } = {},
    ) {
      claimSeq += 1;
      const claimId = `pc_rotation_${suffix}_${claimSeq}`;
      await options.persistence!.insert({
        claim_id: claimId, operator_id: input.operatorId, type: 'mission', body_json: input.payload,
        claim_hash: `hash_${claimSeq}`, signature: 'fixture', envelope_cose: 'fixture',
      });
      return { claimId };
    },
  };
  const events: Array<{
    signalType: string;
    severity: string;
    metadata?: Record<string, unknown>;
    quiet?: boolean;
    dedupKey?: string;
  }> = [];
  const repo = new PassportRepository(db);
  let signer: PassportSigner;
  let mission: MissionService;

  function serviceWith(rotation: PassportRotationSettings, sealer: PassportSuccessorSealer = testSealer()) {
    const wiring = passportTestWiring({
      securityEvent: { record: vi.fn(async (event: (typeof events)[number]) => { events.push(event); }) },
    });
    wiring.missionLookup = { findById: (id) => mission.findById(id) };
    return new PassportService(
      repo, new AgentRepository(db), new ServiceRepository(db), signer,
      redis as never, new OperatorRepository(db), '', db,
      { ...wiring.dependencies, successorSealer: sealer, rotation },
    );
  }
  let enforce: PassportService;
  let observe: PassportService;

  beforeAll(async () => {
    signer = new PassportSigner();
    await signer.init();
    await db.insert(operators).values({ id: operatorId, email: `${operatorId}@test.invalid`, api_key_hash: `hash_${operatorId}` });
    await db.insert(agents).values([
      { id: agentId, operator_id: operatorId, name: `rotation-${suffix}`, accountability_mode: 'standard' },
      {
        id: keyedAgentId, operator_id: operatorId, name: `rotation-keyed-${suffix}`, accountability_mode: 'standard',
        pubkey: { kty: 'OKP', crv: 'Ed25519', x: 'fixture-key-not-used-for-signing' }, enrolled_at: new Date(),
      },
    ]);
    mission = new MissionService({
      repo: new MissionRepository(db),
      claimRegistry: claimRegistry as never,
      passportRevoker: createMissionPassportRevoker({ redis: redis as never, passportClaimsRepo: new PassportClaimsRepository(db) }),
    });
    enforce = serviceWith({ mode: 'enforce', tokenExchangeRefusesExpired: true });
    observe = serviceWith({ mode: 'observe', tokenExchangeRefusesExpired: true });
  });

  afterAll(async () => {
    await db.delete(missions).where(eq(missions.operator_id, operatorId)).catch(() => undefined);
    await db.delete(passportClaims).where(eq(passportClaims.operator_id, operatorId)).catch(() => undefined);
    await db.delete(passports).where(eq(passports.operator_id, operatorId)).catch(() => undefined);
    await db.delete(agents).where(eq(agents.operator_id, operatorId)).catch(() => undefined);
    await db.delete(operators).where(eq(operators.id, operatorId)).catch(() => undefined);
  });

  async function issue(service: PassportService, agent = agentId) {
    const missionId = (await mission.open({ operatorId, intent_summary: 'rotation fixture', expiresInSeconds: 3600 })).mission_id;
    return service.issue(operatorId, { agent_id: agent, mission_ids: [missionId] });
  }

  /** Move a replaced Passport's overlap and retry window into the past. */
  async function pastTheWindow(jti: string) {
    const past = new Date(Date.now() - 5 * 60 * 1000);
    await db.update(passports).set({ superseded_at: past, successor_until: past }).where(eq(passports.jti, jti));
  }

  /** The same Passport, signed again so it has expired. */
  async function expiredCopy(token: string) {
    const claims = await signer.verify(token, { ignoreExpiration: true });
    return (await signer.sign(claims.jti, claims.stk, -60)).token;
  }

  it('R1: a refresh replaces its source, which still verifies inside the overlap', async () => {
    const first = await issue(enforce);
    const second = await enforce.refresh(operatorId, first.token);
    const source = await repo.findByJti(first.jti);
    const successor = await repo.findByJti(second.jti);
    expect(source!.superseded_at).not.toBeNull();
    expect(source!.successor_encrypted).not.toBeNull();
    expect(successor!.refreshed_from).toBe(first.jti);
    expect(successor!.chain_id).toBe(first.jti);
    await expect(enforce.verify(first.token)).resolves.toBeDefined();
    await expect(enforce.verify(second.token)).resolves.toBeDefined();
  });

  it('R2: enforce: a retry inside the window answers the same new Passport', async () => {
    const first = await issue(enforce);
    const second = await enforce.refresh(operatorId, first.token);
    const retry = await enforce.refresh(operatorId, first.token);
    expect(retry.jti).toBe(second.jti);
    expect(retry.token).toBe(second.token);
    const rows = await db.select({ jti: passports.jti }).from(passports).where(eq(passports.chain_id, first.jti));
    expect(rows).toHaveLength(1);
  });

  it('R3: enforce: a replaced Passport renewed again after the window: by the token alone refused, by a credential renewed', async () => {
    events.length = 0;
    const first = await issue(enforce);
    const second = await enforce.refresh(operatorId, first.token);
    const third = await enforce.refresh(operatorId, second.token);
    await pastTheWindow(first.jti);
    // The token alone (the Passport as its own bearer): refused, the owner told, the chain lives on.
    await expect(
      enforce.refresh(operatorId, first.token, undefined, { kind: 'passport', jti: first.jti }),
    ).rejects.toBeInstanceOf(PassportRevokedError);
    for (const jti of [first.jti, second.jti, third.jti]) expect((await repo.findByJti(jti))!.revoked_at).toBeNull();
    await expect(enforce.verify(third.token)).resolves.toBeDefined();
    const reuse = events.find((e) => e.signalType === 'passport_refresh_reuse');
    expect(reuse?.severity).toBe('warning');
    expect(reuse?.quiet).toBeUndefined();
    expect(reuse?.dedupKey).toBe(`passport_refresh_reuse:${first.jti}`);
    // The owner's credential (a lost answer retried): a new Passport in the same chain, noted.
    const renewed = await enforce.refresh(operatorId, first.token);
    expect(renewed.jti).not.toBe(second.jti);
    const row = await repo.findByJti(renewed.jti);
    expect(row!.chain_id).toBe(first.jti);
    expect(row!.refreshed_from).toBeNull();
    await expect(enforce.verify(renewed.token)).resolves.toBeDefined();
    await expect(enforce.verify(third.token)).resolves.toBeDefined();
    expect(events.some((e) => e.metadata?.['finding'] === 'refresh_reuse' && e.severity === 'info')).toBe(true);
    // The agent's key renews it the same way.
    await expect(enforce.refresh(operatorId, first.token, undefined, { kind: 'agent_key' })).resolves.toBeDefined();
  });

  it('R4: observe: the same refresh goes through as a sibling and is noted', async () => {
    events.length = 0;
    const first = await issue(observe);
    const second = await observe.refresh(operatorId, first.token);
    await pastTheWindow(first.jti);
    const sibling = await observe.refresh(operatorId, first.token);
    expect(sibling.jti).not.toBe(second.jti);
    const row = await repo.findByJti(sibling.jti);
    expect(row!.refreshed_from).toBeNull();
    expect(row!.chain_id).toBe(first.jti);
    await expect(observe.verify(second.token)).resolves.toBeDefined();
    expect(events.some((e) => e.signalType === 'passport_rotation_observed' && e.metadata?.['finding'] === 'refresh_reuse')).toBe(true);
  });

  it('R5: a replaced Passport used after the overlap: enforce refuses, observe lets it through', async () => {
    const first = await issue(enforce);
    await enforce.refresh(operatorId, first.token);
    await pastTheWindow(first.jti);
    await expect(enforce.verify(first.token)).rejects.toBeInstanceOf(PassportRevokedError);
    await expect(observe.verify(first.token)).resolves.toBeDefined();
  });

  it('R6: enforce: a Passport as the bearer renews only itself, and only while it is live', async () => {
    const one = await issue(enforce);
    const other = await issue(enforce);
    await expect(
      enforce.refresh(operatorId, other.token, undefined, { kind: 'passport', jti: one.jti }),
    ).rejects.toBeInstanceOf(ForbiddenError);
    const expired = await expiredCopy(one.token);
    await expect(
      enforce.refresh(operatorId, expired, undefined, { kind: 'passport', jti: one.jti }),
    ).rejects.toBeInstanceOf(PassportExpiredError);
    await expect(enforce.refresh(operatorId, one.token, undefined, { kind: 'passport', jti: one.jti })).resolves.toBeDefined();
    // The agent's key renews an expired one within the grace.
    const another = await issue(enforce);
    await expect(
      enforce.refresh(operatorId, await expiredCopy(another.token), undefined, { kind: 'agent_key' }),
    ).resolves.toBeDefined();
  });

  it('R7: the token exchange renews only a live Passport', async () => {
    const issued = await issue(enforce);
    await expect(
      enforce.refresh(operatorId, await expiredCopy(issued.token), undefined, { kind: 'token_exchange' }),
    ).rejects.toBeInstanceOf(PassportExpiredError);
    await expect(enforce.refresh(operatorId, issued.token, undefined, { kind: 'token_exchange' })).resolves.toBeDefined();
  });

  it('R8: enforce: revoking any Passport of a chain revokes the chain', async () => {
    const first = await issue(enforce);
    const second = await enforce.refresh(operatorId, first.token);
    const third = await enforce.refresh(operatorId, second.token);
    await enforce.revoke({ jti: first.jti, operatorId, reason: 'leaked' });
    for (const jti of [first.jti, second.jti, third.jti]) {
      expect((await repo.findByJti(jti))!.revoked_at).not.toBeNull();
    }
    await expect(enforce.verify(third.token)).rejects.toBeInstanceOf(PassportRevokedError);
  });

  it('R9: enforce: a retry whose successor was revoked is told so, and the source is not revoked by it', async () => {
    const first = await issue(enforce);
    const second = await enforce.refresh(operatorId, first.token);
    await db.update(passports).set({ revoked_at: new Date(), revoked_reason: 'fixture' }).where(eq(passports.jti, second.jti));
    await expect(enforce.refresh(operatorId, first.token)).rejects.toBeInstanceOf(PassportRevokedError);
    expect((await repo.findByJti(first.jti))!.revoked_at).toBeNull();
  });

  it('R10: the sweep forgets a sealed successor whose window passed', async () => {
    const first = await issue(enforce);
    await enforce.refresh(operatorId, first.token);
    await pastTheWindow(first.jti);
    expect(await enforce.clearExpiredSuccessors()).toBeGreaterThanOrEqual(1);
    expect((await repo.findByJti(first.jti))!.successor_encrypted).toBeNull();
  });

  it('R11: a keyed agent renewed by its Passport alone: enforce refuses, observe notes it', async () => {
    events.length = 0;
    const keyed = await issue(enforce, keyedAgentId);
    await expect(
      enforce.refresh(operatorId, keyed.token, undefined, { kind: 'passport', jti: keyed.jti }),
    ).rejects.toBeInstanceOf(ForbiddenError);
    await expect(
      observe.refresh(operatorId, keyed.token, undefined, { kind: 'passport', jti: keyed.jti }),
    ).resolves.toBeDefined();
    expect(events.some((e) => e.metadata?.['finding'] === 'key_not_proven')).toBe(true);
    // The agent's key or the owner renews it in either mode.
    const again = await issue(enforce, keyedAgentId);
    await expect(enforce.refresh(operatorId, again.token, undefined, { kind: 'agent_key' })).resolves.toBeDefined();
  });

  it('R12: observe: a Passport as the bearer renews another, as before rotation, with a note', async () => {
    events.length = 0;
    const one = await issue(observe);
    const other = await issue(observe);
    const renewed = await observe.refresh(operatorId, other.token, undefined, { kind: 'passport', jti: one.jti });
    expect(renewed.jti).not.toBe(other.jti);
    const note = events.find((e) => e.metadata?.['finding'] === 'other_passport');
    expect(note?.signalType).toBe('passport_rotation_observed');
    expect(note?.severity).toBe('info');
  });

  it('R13: observe: revoking a Passport revokes it and its children only, as before rotation', async () => {
    const first = await issue(observe);
    const second = await observe.refresh(operatorId, first.token);
    await observe.revoke({ jti: first.jti, operatorId, reason: 'cleanup after a refresh' });
    expect((await repo.findByJti(first.jti))!.revoked_at).not.toBeNull();
    expect((await repo.findByJti(second.jti))!.revoked_at).toBeNull();
    await expect(observe.verify(second.token)).resolves.toBeDefined();
    // And the newest revoked leaves the replaced one as it was.
    const third = await issue(observe);
    const fourth = await observe.refresh(operatorId, third.token);
    await observe.revoke({ jti: fourth.jti, operatorId, reason: 'done' });
    expect((await repo.findByJti(third.jti))!.revoked_at).toBeNull();
  });

  it('R14: enforce: a chain revoke keeps the other members\' claims and leaves members dead past the grace', async () => {
    const first = await issue(enforce);
    const second = await enforce.refresh(operatorId, first.token);
    const third = await enforce.refresh(operatorId, second.token);
    const claimOfSecond = `pc_rotation_kept_${suffix}`;
    await db.insert(passportClaims).values({
      claim_id: claimOfSecond, operator_id: operatorId, passport_id: second.jti, type: 'intent',
      body_json: {}, claim_hash: 'a'.repeat(64), signature: 'fixture',
    });
    // The chain's first member expired two days ago: past the grace it can do nothing, and it is left alone.
    await db.update(passports).set({ expires_at: new Date(Date.now() - 2 * 24 * 60 * 60 * 1000) }).where(eq(passports.jti, first.jti));
    await enforce.revoke({ jti: third.jti, operatorId, reason: 'leaked' });
    expect((await repo.findByJti(second.jti))!.revoked_at).not.toBeNull();
    expect((await repo.findByJti(first.jti))!.revoked_at).toBeNull();
    const [kept] = await db.select().from(passportClaims).where(eq(passportClaims.claim_id, claimOfSecond));
    expect(kept!.revoked_at).toBeNull();
  });

  it('R15: a revoke for one stale token (scope passport) never ends its chain, in either mode', async () => {
    for (const service of [enforce, observe]) {
      const first = await issue(service);
      const second = await service.refresh(operatorId, first.token);
      await service.revoke({ jti: first.jti, operatorId, reason: 'Service grant changed', scope: 'passport' });
      expect((await repo.findByJti(first.jti))!.revoked_at).not.toBeNull();
      expect((await repo.findByJti(second.jti))!.revoked_at).toBeNull();
    }
  });

  it('R16: enforce: an anonymous token exchange of a replaced Passport is refused and never ends the chain', async () => {
    const first = await issue(enforce);
    const second = await enforce.refresh(operatorId, first.token);
    await pastTheWindow(first.jti);
    await expect(
      enforce.refresh(operatorId, first.token, undefined, { kind: 'token_exchange' }),
    ).rejects.toBeInstanceOf(PassportRevokedError);
    expect((await repo.findByJti(second.jti))!.revoked_at).toBeNull();
    await expect(enforce.verify(second.token)).resolves.toBeDefined();
  });

  it('R17: observe never calls the key service; enforce refuses a failing or hung one retriably and writes nothing', async () => {
    const calls = { seal: 0, open: 0 };
    const counting: PassportSuccessorSealer = {
      seal: async () => { calls.seal += 1; throw new Error('key service down'); },
      open: async () => { calls.open += 1; throw new Error('key service down'); },
    };
    const observeDown = serviceWith({ mode: 'observe', tokenExchangeRefusesExpired: true }, counting);
    const a = await issue(observeDown);
    const renewed = await observeDown.refresh(operatorId, a.token);
    const again = await observeDown.refresh(operatorId, a.token);
    expect(calls).toEqual({ seal: 0, open: 0 });
    const source = await repo.findByJti(a.jti);
    expect(source!.superseded_at).not.toBeNull();
    expect(source!.successor_encrypted).toBeNull();
    await expect(observeDown.verify(renewed.token)).resolves.toBeDefined();
    await expect(observeDown.verify(again.token)).resolves.toBeDefined();

    const enforceDown = serviceWith({ mode: 'enforce', tokenExchangeRefusesExpired: true }, counting);
    const b = await issue(enforceDown);
    await expect(enforceDown.refresh(operatorId, b.token)).rejects.toBeInstanceOf(ServiceUnavailableError);
    expect((await repo.findByJti(b.jti))!.superseded_at).toBeNull();
    expect(await db.select({ jti: passports.jti }).from(passports).where(eq(passports.chain_id, b.jti))).toHaveLength(0);

    // A key service that never answers does not hold the operator's lock: the refresh gives up within seconds.
    const hung: PassportSuccessorSealer = { seal: () => new Promise(() => undefined), open: () => new Promise(() => undefined) };
    const enforceHung = serviceWith({ mode: 'enforce', tokenExchangeRefusesExpired: true }, hung);
    const c = await issue(enforceHung);
    const started = Date.now();
    await expect(enforceHung.refresh(operatorId, c.token)).rejects.toBeInstanceOf(ServiceUnavailableError);
    expect(Date.now() - started).toBeLessThan(6_000);
    expect((await repo.findByJti(c.jti))!.superseded_at).toBeNull();
    // The operator's lock is free again: another refresh of the operator goes through.
    const d = await issue(observe);
    await expect(observe.refresh(operatorId, d.token)).resolves.toBeDefined();
  }, 20_000);

  it('R19: observe: refreshes of one token inside the window each make their own live Passport, with no note', async () => {
    events.length = 0;
    const first = await issue(observe);
    const one = await observe.refresh(operatorId, first.token);
    const two = await observe.refresh(operatorId, first.token);
    expect(two.jti).not.toBe(one.jti);
    await expect(observe.verify(one.token)).resolves.toBeDefined();
    await expect(observe.verify(two.token)).resolves.toBeDefined();
    // One holder's revoke ends only its own Passport, as before rotation.
    await observe.revoke({ jti: one.jti, operatorId, reason: 'one process done' });
    await expect(observe.verify(two.token)).resolves.toBeDefined();
    expect(events.filter((e) => e.signalType === 'passport_rotation_observed')).toHaveLength(0);
  });

  it('R20: observe: a source whose successor was revoked still renews, as before rotation', async () => {
    const first = await issue(observe);
    const second = await observe.refresh(operatorId, first.token);
    await observe.revoke({ jti: second.jti, operatorId, reason: 'successor ended' });
    const renewed = await observe.refresh(operatorId, first.token);
    expect(renewed.jti).not.toBe(second.jti);
    await expect(observe.verify(renewed.token)).resolves.toBeDefined();
    await pastTheWindow(first.jti);
    await expect(observe.refresh(operatorId, first.token)).resolves.toBeDefined();
  });

  it('R18: the notes are quiet, once a day per chain, and a late use is noted once per process', async () => {
    events.length = 0;
    const keyed = await issue(observe, keyedAgentId);
    const second = await observe.refresh(operatorId, keyed.token, undefined, { kind: 'passport', jti: keyed.jti });
    await observe.refresh(operatorId, second.token, undefined, { kind: 'passport', jti: second.jti });
    const notes = events.filter((e) => e.metadata?.['finding'] === 'key_not_proven');
    expect(notes.length).toBe(2);
    for (const note of notes) {
      expect(note.quiet).toBe(true);
      expect(note.severity).toBe('info');
      expect(note.dedupKey).toBe(`passport_rotation:key_not_proven:${keyed.jti}`);
    }

    events.length = 0;
    const first = await issue(observe);
    await observe.refresh(operatorId, first.token);
    await pastTheWindow(first.jti);
    await observe.verify(first.token);
    await observe.verify(first.token);
    await observe.verify(first.token);
    await new Promise((resolve) => setTimeout(resolve, 50));
    const late = events.filter((e) => e.metadata?.['finding'] === 'superseded_use');
    expect(late).toHaveLength(1);
    expect(late[0]!.quiet).toBe(true);
    expect(late[0]!.severity).toBe('info');
  });
});
