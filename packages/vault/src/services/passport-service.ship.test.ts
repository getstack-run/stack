import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { agents, createDb, ForbiddenError, operators, passports, PassportInvalidError, PassportRevokedError, SHIP_PASSPORT_MAX_TTL_SECONDS } from '@stack/shared';
import { AgentRepository } from '../repositories/agent-repo.js';
import { OperatorRepository } from '../repositories/operator-repo.js';
import { PassportRepository } from '../repositories/passport-repo.js';
import { ServiceRepository } from '../repositories/service-repo.js';
import { PassportSigner } from '../crypto/passport-signer.js';
import { PassportService } from './passport-service.js';
import { passportTestWiring } from './passport-service.test-support.js';

/**
 * A ship Passport (the release promoter's) is made only by issueShip, only for an operator with is_platform_staff, lives 15
 * minutes at most, carries the host machine binding, and verifies only for a caller that says it is a ship route
 * (`ship_bearer`, set by the API's auth middleware alone). It is never refreshed and never delegated.
 */

const DATABASE_URL = process.env['DATABASE_URL'];
const describeWithDb = DATABASE_URL ? describe : describe.skip;

describeWithDb('a ship Passport', { timeout: 30_000 }, () => {
  const db = createDb(DATABASE_URL!);
  const suffix = randomUUID().replaceAll('-', '').slice(0, 16);
  const systemId = `op_shipsys_${suffix}`;
  const customerId = `op_shipcust_${suffix}`;
  const agentId = `agt_ship_${suffix}`;
  const customerAgentId = `agt_shipc_${suffix}`;
  const childId = `agt_shipchild_${suffix}`;
  const store = new Map<string, string>();
  const redis = {
    get: async (key: string) => store.get(key) ?? null,
    set: async (key: string, value: string) => { store.set(key, value); return 'OK'; },
    publish: async () => 1,
    pipeline: () => {
      const ops: Array<[string, string]> = [];
      return { set: (key: string, value: string) => { ops.push([key, value]); }, exec: async () => { for (const [k, v] of ops) store.set(k, v); return []; } };
    },
  };
  const binding = { host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' };
  let signer: PassportSigner;
  let passport: PassportService;

  beforeAll(async () => {
    signer = new PassportSigner();
    await signer.init();
    await db.insert(operators).values([
      { id: systemId, email: `${systemId}@test.invalid`, api_key_hash: `hash_${systemId}`, is_platform_staff: true },
      { id: customerId, email: `${customerId}@test.invalid`, api_key_hash: `hash_${customerId}` },
    ]);
    await db.insert(agents).values([
      { id: agentId, operator_id: systemId, name: `stack-promoter-${suffix}`, accountability_mode: 'logged' },
      { id: childId, operator_id: systemId, name: `child-${suffix}`, accountability_mode: 'logged' },
      { id: customerAgentId, operator_id: customerId, name: `customer-${suffix}`, accountability_mode: 'logged' },
    ]);
    passport = new PassportService(
      new PassportRepository(db), new AgentRepository(db), new ServiceRepository(db), signer,
      redis as never, new OperatorRepository(db), systemId, db, passportTestWiring().dependencies,
    );
  });

  afterAll(async () => {
    await db.delete(passports).where(eq(passports.operator_id, systemId)).catch(() => undefined);
    await db.delete(passports).where(eq(passports.operator_id, customerId)).catch(() => undefined);
    await db.delete(agents).where(eq(agents.operator_id, systemId)).catch(() => undefined);
    await db.delete(agents).where(eq(agents.operator_id, customerId)).catch(() => undefined);
    await db.delete(operators).where(eq(operators.id, systemId)).catch(() => undefined);
    await db.delete(operators).where(eq(operators.id, customerId)).catch(() => undefined);
  });

  it('carries the intent and the Machine binding, for 15 minutes at most', async () => {
    const issued = await passport.issueShip(systemId, agentId, binding);
    const claims = await signer.verify(issued.token);
    expect(claims.stk.platform_intent).toBe('ship');
    expect(claims.stk.ship).toEqual(binding);
    expect(claims.stk.services).toEqual([]);
    expect(claims.stk.mission_ids ?? []).toEqual([]);
    expect(claims.exp - claims.iat).toBeLessThanOrEqual(SHIP_PASSPORT_MAX_TTL_SECONDS);
  });

  it('is never made for an operator that is not platform staff, nor from the public issue input', async () => {
    await expect(passport.issueShip(customerId, customerAgentId, binding)).rejects.toBeInstanceOf(ForbiddenError);
    await expect(passport.issue(systemId, { agent_id: agentId, intent: { platform_intent: 'ship', summary: 'x', services: [] } } as never)).rejects.toBeInstanceOf(ForbiddenError);
    await expect(passport.issueShip(systemId, agentId, { host_app: 'ship-promoter', host_machine_id: 'Not A Machine' })).rejects.toThrow();
  });

  it('verifies only for a ship route', async () => {
    const issued = await passport.issueShip(systemId, agentId, binding);
    await expect(passport.verify(issued.token, { check_freshness: false })).rejects.toBeInstanceOf(PassportInvalidError);
    await expect(passport.verify(issued.token)).rejects.toBeInstanceOf(PassportInvalidError);
    await expect(passport.verify(issued.token, { check_freshness: false, ship_bearer: true })).resolves.toMatchObject({ stk: { ship: binding } });
  });

  it('revoked in the middle of a release, it verifies no more: the next ship call is refused', async () => {
    const issued = await passport.issueShip(systemId, agentId, binding);
    await expect(passport.verify(issued.token, { check_freshness: false, ship_bearer: true })).resolves.toMatchObject({ stk: { ship: binding } });
    // What a freeze and a release ended by hand do.
    const revoked = await passport.revokeAllForAgent(agentId, 'Shipping to production was frozen');
    expect(revoked.revoked_count).toBeGreaterThanOrEqual(1);
    await expect(passport.verify(issued.token, { check_freshness: false, ship_bearer: true })).rejects.toBeInstanceOf(PassportRevokedError);
  });

  it('is never refreshed or delegated', async () => {
    const issued = await passport.issueShip(systemId, agentId, binding);
    await expect(passport.refresh(systemId, issued.token)).rejects.toBeInstanceOf(ForbiddenError);
    await expect(passport.delegate(systemId, { parent_passport_token: issued.token, child_agent_id: childId, scopes: [] })).rejects.toThrow();
  });
});
