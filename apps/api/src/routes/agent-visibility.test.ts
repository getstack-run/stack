import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NotFoundError } from '@stack/shared';
import { errorHandler } from '../middleware/error-handler.js';

/**
 * What a watched agent may read of the account (decision of 21 November 2026): itself, its teammates' names and ids, and
 * what is scoped to it. Never the owner's profile, the account's other agents' records, Passports or usage, the
 * connections it holds no grant on. Each case is run as the owner too, which still reads everything.
 *
 * It also holds the record's two promises: a row is filed under the agent it is about (not under "system"), and it names who
 * acted.
 */

vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: Record<string, unknown>) => {
    const token = String((request['headers'] as { authorization?: string }).authorization ?? '').replace(/^Bearer /, '');
    request['operatorId'] = 'op_owner';
    if (token === 'agent') request['agentId'] = 'agt_self';
    if (token === 'member') { request['memberId'] = 'mem_1'; request['memberRole'] = 'standard'; }
  },
  createEnrollmentAuthMiddleware: () => async () => {},
}));
vi.mock('../middleware/meter.js', () => ({
  meterAction: async () => {},
  meterPassportUpkeep: async () => {},
}));

const { registerAgentRoutes } = await import('./agents.js');
const { registerOperatorRoutes } = await import('./operators.js');
const { registerPassportRoutes } = await import('./passports.js');
const { registerServiceRoutes } = await import('./services.js');
const { registerSecurityEventRoutes } = await import('./security-events.js');
const { registerMissionsRoutes } = await import('./missions.js');

const apps: ReturnType<typeof Fastify>[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

async function appWith(register: (app: ReturnType<typeof Fastify>, services: never) => void, services: object) {
  const app = Fastify();
  apps.push(app);
  app.setErrorHandler(errorHandler);
  register(app, services as never);
  await app.ready();
  return app;
}
const get = (app: ReturnType<typeof Fastify>, url: string, token: string) =>
  app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${token}` } });

const AGENTS = [
  { id: 'agt_self', name: 'self', status: 'active', operator_id: 'op_owner', pubkey: { x: 'k' }, description: 'mine' },
  { id: 'agt_mate', name: 'mate', status: 'active', operator_id: 'op_owner', pubkey: { x: 'k2' }, description: 'secret plan' },
  { id: 'agt_gone', name: 'gone', status: 'revoked', operator_id: 'op_owner', pubkey: null, description: null },
];

describe('agents', () => {
  const services = () => ({
    agent: {
      list: async () => AGENTS,
      getById: async (id: string) => {
        const found = AGENTS.find((agent) => agent.id === id);
        if (!found) throw new NotFoundError('Agent', id);
        return found;
      },
    },
    audit: { getAgentStats: async () => ({ lifetime_passports: 1, lifetime_calls: 2 }) },
  });

  it('lists an agent its own record and its live teammates by name and id only', async () => {
    const app = await appWith(registerAgentRoutes, services());
    const body = (await get(app, '/v1/agents', 'agent')).json() as Array<Record<string, unknown>>;
    expect(body).toEqual([AGENTS[0], { id: 'agt_mate', name: 'mate' }]);
  });

  it('lists the owner every agent record', async () => {
    const app = await appWith(registerAgentRoutes, services());
    expect(((await get(app, '/v1/agents', 'owner')).json() as unknown[]).length).toBe(3);
  });

  it('answers an agent a teammate by name and id, and itself in full', async () => {
    const app = await appWith(registerAgentRoutes, services());
    expect((await get(app, '/v1/agents/agt_mate', 'agent')).json()).toEqual({ id: 'agt_mate', name: 'mate' });
    expect((await get(app, '/v1/agents/agt_self', 'agent')).json()).toMatchObject({ id: 'agt_self', description: 'mine' });
    expect((await get(app, '/v1/agents/agt_mate', 'owner')).json()).toMatchObject({ description: 'secret plan' });
  });

  it('refuses an agent the counts of another agent', async () => {
    const app = await appWith(registerAgentRoutes, services());
    const refused = await get(app, '/v1/agents/agt_mate/stats', 'agent');
    expect(refused.statusCode).toBe(403);
    expect(refused.json().error.message).toMatch(/only its own records/);
    expect((await get(app, '/v1/agents/agt_self/stats', 'agent')).statusCode).toBe(200);
    expect((await get(app, '/v1/agents/agt_mate/stats', 'owner')).statusCode).toBe(200);
  });
});

describe('a retired agent', () => {
  it('is refused an edit in words, before any approval is asked', async () => {
    const app = await appWith(registerAgentRoutes, {
      agent: { getById: async () => AGENTS[2] },
      governance: {},
    });
    const res = await app.inject({ method: 'PATCH', url: '/v1/agents/agt_gone', headers: { authorization: 'Bearer owner' }, payload: { status: 'active' } });
    expect(res.statusCode).toBe(403);
    expect(res.json().error).toMatchObject({ code: 'AGENT_NOT_ACTIVE' });
    expect(res.json().error.message).toMatch(/Agent agt_gone is retired/);
  });
});

describe("the owner's profile", () => {
  it('is refused to an agent on every owner-profile read, and read by the owner', async () => {
    const getById = vi.fn(async () => ({ id: 'op_owner', email: 'owner@example.com', created_at: new Date() }));
    const app = await appWith(registerOperatorRoutes, {
      operator: { getById, getIdentitySettings: async () => ({}) },
      entitlements: { resolve: async () => ({ plan: 'platform' }) },
      audit: { write: async () => 'aud_1' },
      mcpSessions: { list: async () => [] },
    });
    for (const url of ['/v1/operators/me', '/v1/operators/me/identity-settings', '/v1/operators/me/mcp-sessions']) {
      const refused = await get(app, url, 'agent');
      expect(refused.statusCode, url).toBe(403);
      expect(JSON.stringify(refused.json())).not.toContain('owner@example.com');
    }
    expect((await get(app, '/v1/operators/me', 'owner')).json()).toMatchObject({ email: 'owner@example.com' });
  });
});

describe('Passports', () => {
  it('lists an agent only its own active Passports and refuses another agent\'s', async () => {
    const listActive = vi.fn(async () => []);
    const app = await appWith(registerPassportRoutes, {
      passport: { listActive },
      authority: { listPassportAuthorityRefsForPassports: async () => new Map() },
    });
    expect((await get(app, '/v1/passports/active', 'agent')).statusCode).toBe(200);
    expect(listActive).toHaveBeenLastCalledWith('op_owner', expect.objectContaining({ agent_id: 'agt_self' }));
    expect((await get(app, '/v1/passports/active?agent_id=agt_mate', 'agent')).statusCode).toBe(403);
    await get(app, '/v1/passports/active', 'owner');
    expect(listActive).toHaveBeenLastCalledWith('op_owner', expect.objectContaining({ agent_id: undefined }));
  });

  it('files a revoke under the agent it is about and names the owner as the actor', async () => {
    const write = vi.fn(async (_row: unknown) => 'aud_1');
    const app = await appWith(registerPassportRoutes, {
      passport: { revoke: async () => ({ operator_id: 'op_owner', agent_id: 'agt_target', cascaded: ['ppt_child'], cascaded_agent_ids: { ppt_child: 'agt_kid' }, revoked_claims: [] }) },
      audit: { write },
    });
    const res = await app.inject({ method: 'POST', url: '/v1/passports/revoke', headers: { authorization: 'Bearer owner' }, payload: { jti: 'ppt_1' } });
    expect(res.statusCode).toBe(200);
    const rows = write.mock.calls.map(([row]) => row as { action: string; ctx: { agent_id: string; actor: unknown; passport_jti: string } });
    expect(rows.map((row) => [row.action, row.ctx.agent_id, row.ctx.passport_jti, row.ctx.actor])).toEqual([
      ['passport.revoke', 'agt_target', 'ppt_1', { kind: 'owner', id: 'op_owner' }],
      ['passport.revoke_cascade', 'agt_kid', 'ppt_child', { kind: 'owner', id: 'op_owner' }],
    ]);
  });

  it('names the agent as the actor when the agent revokes its own Passport', async () => {
    const write = vi.fn(async (_row: unknown) => 'aud_1');
    const app = await appWith(registerPassportRoutes, {
      passport: { revoke: async () => ({ operator_id: 'op_owner', agent_id: 'agt_self', cascaded: [], revoked_claims: [] }) },
      audit: { write },
    });
    await app.inject({ method: 'POST', url: '/v1/passports/revoke', headers: { authorization: 'Bearer agent' }, payload: { jti: 'ppt_1' } });
    expect((write.mock.calls[0]![0] as { ctx: { actor: unknown } }).ctx.actor).toEqual({ kind: 'agent', id: 'agt_self' });
  });

  it('files a refresh under the agent of the Passport and names the member who did it', async () => {
    const write = vi.fn(async (_row: unknown) => 'aud_1');
    const app = await appWith(registerPassportRoutes, {
      signer: { verify: async () => ({ stk: { operator_id: 'op_owner', agent_id: 'agt_target' } }) },
      passport: { refresh: async () => ({ token: 't', jti: 'ppt_new', expires_at: new Date() }) },
      audit: { write },
    });
    const res = await app.inject({ method: 'POST', url: '/v1/passports/refresh', headers: { authorization: 'Bearer member' }, payload: { token: 'old' } });
    expect(res.statusCode).toBe(201);
    expect((write.mock.calls[0]![0] as { action: string; ctx: Record<string, unknown> }).ctx).toMatchObject({
      agent_id: 'agt_target', passport_jti: 'ppt_new', actor: { kind: 'member', id: 'mem_1' },
    });
  });
});

describe('connected services', () => {
  it('shows an agent only the connections it holds a grant on', async () => {
    const connections = [{ id: 'scon_a', provider: 'gmail' }, { id: 'scon_b', provider: 'github' }];
    const app = await appWith(registerServiceRoutes, {
      serviceConnection: {
        listConnectedServices: async () => connections,
        getAgentPermissions: async () => [{ service_connection_id: 'scon_b' }],
      },
    });
    expect((await get(app, '/v1/services/connected', 'agent')).json()).toEqual([{ id: 'scon_b', provider: 'github' }]);
    expect((await get(app, '/v1/services/connected', 'owner')).json()).toHaveLength(2);
  });

  it("refuses an agent another agent's permissions and the owner's service settings", async () => {
    const app = await appWith(registerServiceRoutes, {
      serviceConnection: { getAgentPermissions: async () => [], getServiceConfigurations: async () => [] },
    });
    expect((await get(app, '/v1/agents/agt_mate/permissions', 'agent')).statusCode).toBe(403);
    expect((await get(app, '/v1/agents/agt_self/permissions', 'agent')).statusCode).toBe(200);
    expect((await get(app, '/v1/services/configurations', 'agent')).statusCode).toBe(403);
    expect((await get(app, '/v1/services/configurations', 'owner')).statusCode).toBe(200);
  });
});

describe('security events', () => {
  it('refuses an agent id that is not one of the account\'s, instead of the whole account\'s open count', async () => {
    const countUnresolved = vi.fn(async () => 381);
    const app = await appWith(registerSecurityEventRoutes, {
      agent: { getById: async (id: string) => { throw new NotFoundError('Agent', id); } },
      securityEvent: { getUnresolved: async () => [], countUnresolved },
    });
    const res = await get(app, '/v1/security-events?agent_id=agt_nobody', 'owner');
    expect(res.statusCode).toBe(404);
    expect(res.json().error.message).toContain('agt_nobody');
    expect(countUnresolved).not.toHaveBeenCalled();
  });
});

describe('Missions in the record', () => {
  it('files a complete and a revoke under the Mission\'s agent, with the actor', async () => {
    const write = vi.fn(async (_row: unknown) => 'aud_1');
    const mission = { operator_id: 'op_owner', assigned_agent_id: 'agt_target' };
    const app = await appWith(registerMissionsRoutes, {
      mission: {
        findById: async () => mission,
        complete: async () => ({ mission_id: 'ms_1', claim_id: 'pc_1', terminal_state: 'completed', completed_at: new Date(), transitioned: true }),
        revoke: async () => ({ mission_id: 'ms_1', claim_id: 'pc_1', terminal_state: 'revoked', revoked_at: new Date(), revoke_reason: 'operator_initiated_clean', transitioned: true }),
      },
      audit: { write },
    });
    const post = (url: string, token: string) => app.inject({ method: 'POST', url, headers: { authorization: `Bearer ${token}` }, payload: { reason: 'operator_initiated_clean' } });
    expect((await post('/v1/missions/ms_1/complete', 'agent')).statusCode).toBe(200);
    expect((await post('/v1/missions/ms_1/revoke', 'owner')).statusCode).toBe(200);
    const rows = write.mock.calls.map(([row]) => row as { action: string; ctx: { agent_id: string; actor: unknown } });
    expect(rows.map((row) => [row.action, row.ctx.agent_id, row.ctx.actor])).toEqual([
      ['mission.complete', 'agt_target', { kind: 'agent', id: 'agt_self' }],
      ['mission.revoke', 'agt_target', { kind: 'owner', id: 'op_owner' }],
    ]);
  });
});
