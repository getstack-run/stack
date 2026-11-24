import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { eq, inArray } from 'drizzle-orm';
import { agents, agentServiceGrants, createDb, operators, serviceConnections, services, type Database } from '@stack/shared';
import { ServiceRepository } from './service-repo.js';
import { isDedicatedVaultTestDatabase } from '../test/dedicated-test-database.js';

// Against the dedicated test database: closing a connection ends its grants in the same transaction, and the scheduled
// health check finds exactly the key-based connections something depends on.
const fixtureUrl = process.env['DATABASE_URL'];
const run = isDedicatedVaultTestDatabase(fixtureUrl) ? describe : describe.skip;

run('connection lifecycle in PostgreSQL', () => {
  let db: Database;
  let repo: ServiceRepository;
  const s = Math.random().toString(36).slice(2, 10);
  const operatorId = `op_conn_life_${s}`;
  const serviceId = `svc_conn_life_${s}`;
  const agentA = `agt_conn_life_a_${s}`;
  const agentB = `agt_conn_life_b_${s}`;
  const connection = (suffix: string, overrides: Partial<typeof serviceConnections.$inferInsert> = {}) => ({
    id: `scon_life_${suffix}_${s}`,
    operator_id: operatorId,
    service_id: serviceId,
    provider: `life_${s}`,
    name: `conn ${suffix}`,
    scopes: ['*'],
    credential_ref: 'ref',
    credential_encrypted: 'enc',
    status: 'active',
    allowed_hosts: ['api.example.test'],
    ...overrides,
  });
  const grant = (agentId: string, connectionId: string) => ({
    id: `grant_${agentId}_${connectionId}`.slice(0, 60),
    agent_id: agentId,
    service_connection_id: connectionId,
    scopes: ['*'],
  });
  const now = new Date();
  const options = { recheckAfterMs: 24 * 3_600_000, usedSince: new Date(now.getTime() - 30 * 86_400_000), limit: 100 };
  const idsDue = async () =>
    (await repo.findConnectionsDueForHealthCheck(now, options)).filter((row) => row.operator_id === operatorId).map((row) => row.id);

  beforeAll(async () => {
    db = createDb(fixtureUrl!);
    repo = new ServiceRepository(db);
    await db.insert(operators).values({ id: operatorId, email: `${operatorId}@test.invalid`, api_key_hash: `h_${operatorId}` });
    await db.insert(services).values({ id: serviceId, provider: `life_${s}`, name: 'Life', description: 'x', oauth_auth_url: '', oauth_token_url: '', scopes_available: ['*'] });
    await db.insert(agents).values([
      { id: agentA, operator_id: operatorId, name: `A ${s}` },
      { id: agentB, operator_id: operatorId, name: `B ${s}` },
    ]);
  });

  afterAll(async () => {
    if (!db) return;
    const rows = await db.select({ id: serviceConnections.id }).from(serviceConnections).where(eq(serviceConnections.operator_id, operatorId));
    const ids = rows.map((row) => row.id);
    if (ids.length > 0) await db.delete(agentServiceGrants).where(inArray(agentServiceGrants.service_connection_id, ids));
    await db.delete(serviceConnections).where(eq(serviceConnections.operator_id, operatorId));
    await db.delete(agents).where(eq(agents.operator_id, operatorId));
    await db.delete(services).where(eq(services.id, serviceId));
    await db.delete(operators).where(eq(operators.id, operatorId));
    await db.$client.end();
  });

  it('closes a connection and ends every live grant on it in one transaction, running the caller\'s write inside it', async () => {
    const held = connection('held');
    const other = connection('other');
    await db.insert(serviceConnections).values([held, other]);
    await db.insert(agentServiceGrants).values([grant(agentA, held.id), grant(agentB, held.id), grant(agentA, other.id)]);

    // A failing write inside the transaction undoes the disconnect and the grants.
    await expect(repo.revokeConnectionEndingGrants(held.id, async () => { throw new Error('audit failed'); })).rejects.toThrow('audit failed');
    expect((await repo.findConnectionById(held.id))?.status).toBe('active');
    expect(await repo.findGrantsByConnection(held.id)).toHaveLength(2);

    let seen: string[] = [];
    const result = await repo.revokeConnectionEndingGrants(held.id, async (_tx, agentIds) => { seen = agentIds; });
    expect(result.connection?.status).toBe('revoked');
    expect([...result.agentIds].sort()).toEqual([agentA, agentB].sort());
    expect([...seen].sort()).toEqual([agentA, agentB].sort());
    expect(await repo.findGrantsByConnection(held.id)).toHaveLength(0);
    // Another connection's grant is untouched.
    expect(await repo.findGrantsByConnection(other.id)).toHaveLength(1);
  });

  it('finds the key-based connections a live grant depends on, not checked in the last day, oldest check first', async () => {
    const dayAgo = new Date(now.getTime() - 25 * 3_600_000);
    const stale = connection('stale', { verified_at: dayAgo });
    const never = connection('never', { verified_at: null });
    const fresh = connection('fresh', { verified_at: new Date(now.getTime() - 3_600_000) });
    const oauth = connection('oauth', { oauth_managed: true, verified_at: null });
    const noGrant = connection('nogrant', { verified_at: null });
    const closed = connection('closed', { verified_at: null, status: 'revoked' });
    await db.insert(serviceConnections).values([stale, never, fresh, oauth, noGrant, closed]);
    await db.insert(agentServiceGrants).values([stale, never, fresh, oauth, closed].map((c) => grant(agentA, c.id)));

    const due = await idsDue();
    expect(due).toContain(stale.id);
    expect(due).toContain(never.id);
    expect(due).not.toContain(fresh.id);
    expect(due).not.toContain(oauth.id);
    expect(due).not.toContain(noGrant.id);
    expect(due).not.toContain(closed.id);
    // A connection never checked comes first.
    expect(due.indexOf(never.id)).toBeLessThan(due.indexOf(stale.id));
  });

  it('leaves a connection out once its only grant is ended', async () => {
    const lone = connection('lone', { verified_at: null });
    await db.insert(serviceConnections).values(lone);
    await db.insert(agentServiceGrants).values(grant(agentB, lone.id));
    expect(await idsDue()).toContain(lone.id);
    await db.update(agentServiceGrants).set({ revoked_at: new Date() }).where(eq(agentServiceGrants.service_connection_id, lone.id));
    expect(await idsDue()).not.toContain(lone.id);
  });
});
