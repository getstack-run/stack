import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { expectAnnouncement, redis } from './test/announcement-recorder.js';
import { announceAccessRevoked } from '@stack/vault';

// A credential of an operator that is not a Passport ends through other doors than a Passport's revocation: an OAuth token's
// family, an MCP session, an API key replaced, a member removed or changed, an account closed. A service that remembers what it
// learned about a bearer for a few seconds (the MCP server keeps the answer of GET /v1/auth/context) drops it when one of them
// is announced on `stack:revoked`. One test a path: the announcement is made, names the operator and the kind and no credential,
// and is not made when the change is refused.

vi.mock('./middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: { operatorId?: string; memberId?: string }) => {
    request.operatorId = 'op_cust';
    request.memberId = undefined;
  },
  createEnrollmentAuthMiddleware: () => async () => undefined,
}));

const apps: ReturnType<typeof Fastify>[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
  vi.clearAllMocks();
});

describe('announceAccessRevoked', () => {
  it('publishes the existing bulk_operator event, with no Passport revoked, naming the operator and the kind only', async () => {
    const r = redis();
    for (const kind of ['oauth_token', 'api_key', 'mcp_session', 'member', 'operator', 'session', 'agent'] as const) {
      r.published.length = 0;
      await announceAccessRevoked(r as never, { operatorId: 'op_x', kind });
      expectAnnouncement(r, 'op_x', kind);
    }
  });

  it('never fails the change it follows when Redis cannot be reached', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await expect(announceAccessRevoked({ publish: async () => { throw new Error('down'); } } as never, { operatorId: 'op_x', kind: 'member' })).resolves.toBeUndefined();
    expect(error).toHaveBeenCalledWith('[access-revoked] the announcement could not be published');
    error.mockRestore();
  });
});

describe('what the other readers of the channel make of it', () => {
  it('is a RevocationEvent the specification\'s own shape check accepts, so a subscriber that validates the union strictly reads it as it reads any bulk_operator', async () => {
    // @ts-expect-error the specification's own checks are plain .mjs with no declarations
    const { revocationEventProblem } = (await import('../../../spec/conformance/src/passport-online.mjs')) as { revocationEventProblem: (event: unknown) => string | undefined };
    const r = redis();
    await announceAccessRevoked(r as never, { operatorId: 'op_x', kind: 'api_key' });
    expect(revocationEventProblem(r.published[0]!.event)).toBeUndefined();
  });

  it('revokes no Passport and no cached verdict of one: it says no count, no jti, no agent and no session a subscriber could act on', async () => {
    const r = redis();
    await announceAccessRevoked(r as never, { operatorId: 'op_x', kind: 'member' });
    const event = r.published[0]!.event;
    for (const field of ['jti', 'cascaded', 'agent_id', 'session_id', 'claim_id', 'mission_id']) expect(event).not.toHaveProperty(field);
    expect(event['revoked_count']).toBe(0);
  });
});

describe('OAuth tokens', { timeout: 60_000 }, () => {
  it('announces when a refresh token is presented again after it was used (the family is revoked)', async () => {
    vi.resetModules();
    vi.doMock('./services/oauth-grant-state.js', () => ({
      rotateRefreshGrant: async () => ({ kind: 'reuse', reason: 'stale_replay', row: { operator_id: 'op_cust', token_family_id: 'fam_1' } }),
    }));
    vi.doMock('./routes/oauth-flows/records.js', () => ({ audit: async () => undefined, recordSecurityEvent: async () => undefined }));
    const { handleRefreshGrant } = await import('./routes/oauth-flows/refresh-grant.js');
    const r = redis();
    const reply = { code: vi.fn().mockReturnThis(), status: vi.fn().mockReturnThis(), header: vi.fn().mockReturnThis(), send: vi.fn().mockReturnThis() };
    await handleRefreshGrant({ redis: r, db: {}, kms: {} } as never, { ip: '127.0.0.1', headers: {} } as never, reply as never, { refresh_token: 'rt_secret', client_id: 'c' });
    expectAnnouncement(r, 'op_cust', 'oauth_token');
    // Neither the refresh token nor the family is in what was announced.
    expect(JSON.stringify(r.published)).not.toContain('rt_secret');
    expect(JSON.stringify(r.published)).not.toContain('fam_1');
    vi.doUnmock('./services/oauth-grant-state.js');
    vi.doUnmock('./routes/oauth-flows/records.js');
  });

  it('announces when a token is revoked at /oauth/revoke, and not when the token is unknown', async () => {
    vi.resetModules();
    const revokeRefreshFamilyByToken = vi.fn();
    vi.doMock('./services/oauth-grant-state.js', () => ({ revokeRefreshFamilyByToken }));
    vi.doMock('./routes/oauth-flows/records.js', () => ({ audit: async () => undefined }));
    const { handleRevocation } = await import('./routes/oauth-flows/revocation.js');
    const reply = { code: vi.fn().mockReturnThis(), send: vi.fn().mockReturnThis() };
    const r = redis();
    revokeRefreshFamilyByToken.mockResolvedValueOnce({ operator_id: 'op_cust', token_family_id: 'fam_2' });
    await handleRevocation({ services: { redis: r }, db: {} } as never, { body: { token: 'rt_secret' } } as never, reply as never);
    expectAnnouncement(r, 'op_cust', 'oauth_token');
    expect(JSON.stringify(r.published)).not.toContain('rt_secret');
    r.published.length = 0;
    revokeRefreshFamilyByToken.mockResolvedValueOnce(null);
    await handleRevocation({ services: { redis: r }, db: {} } as never, { body: { token: 'rt_unknown' } } as never, reply as never);
    expect(r.published).toEqual([]);
    vi.doUnmock('./services/oauth-grant-state.js');
    vi.doUnmock('./routes/oauth-flows/records.js');
  });
});

describe('an MCP session', { timeout: 60_000 }, () => {
  it('is announced when its owner ends it, and not when the session is not theirs', async () => {
    vi.resetModules();
    const { registerOperatorRoutes } = await import('./routes/operators.js');
    const { createErrorHandler } = await import('./middleware/error-handler.js');
    const { NotFoundError } = await import('@stack/shared');
    const r = redis();
    const revokeMcpSession = vi.fn(async (_op: string, _member: string | undefined, family: string) => {
      if (family === 'fam_other') throw new NotFoundError('McpSession', family);
      return { revoked: 1 };
    });
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(createErrorHandler());
    registerOperatorRoutes(app, { redis: r, operator: { revokeMcpSession }, audit: { write: async () => undefined } } as never);
    await app.ready();
    const done = await app.inject({ method: 'DELETE', url: '/v1/operators/me/mcp-sessions/fam_mine' });
    expect(done.statusCode).toBeLessThan(300);
    expectAnnouncement(r, 'op_cust', 'mcp_session');
    expect(JSON.stringify(r.published)).not.toContain('fam_mine');
    r.published.length = 0;
    const refused = await app.inject({ method: 'DELETE', url: '/v1/operators/me/mcp-sessions/fam_other' });
    expect(refused.statusCode).toBe(404);
    expect(r.published).toEqual([]);
  });
});

describe('the owner\'s email changed', { timeout: 60_000 }, () => {
  it('announces that the owner\'s OAuth grants ended and their sessions were rotated, and announces nothing when the confirmation is refused', async () => {
    vi.resetModules();
    const { registerOperatorEmailChangePublicRoutes } = await import('./routes/operator-email-change-public.js');
    const { createErrorHandler } = await import('./middleware/error-handler.js');
    const { ForbiddenError } = await import('@stack/shared');
    const r = redis();
    const confirm = vi.fn(async (token: string) => {
      if (token === 'bad') throw new ForbiddenError('no');
      return { operatorId: 'op_cust', email: 'new@example.test' };
    });
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(createErrorHandler());
    registerOperatorEmailChangePublicRoutes(app, { redis: r, emailChange: { confirm } } as never);
    await app.ready();
    expect((await app.inject({ method: 'POST', url: '/v1/operators/email-change/confirm', payload: { token: 'good-token' } })).statusCode).toBe(200);
    expect(r.published.map((p) => p.event['reason'])).toEqual(['access:oauth_token', 'access:session']);
    expect(r.published.every((p) => p.event['operator_id'] === 'op_cust')).toBe(true);
    expect(JSON.stringify(r.published)).not.toContain('good-token');
    r.published.length = 0;
    expect((await app.inject({ method: 'POST', url: '/v1/operators/email-change/confirm', payload: { token: 'bad' } })).statusCode).toBeGreaterThanOrEqual(400);
    expect(r.published).toEqual([]);
  });
});

describe('a team member', { timeout: 60_000 }, () => {
  async function membersApp(member: Record<string, unknown>) {
    vi.resetModules();
    const { registerMemberRoutes } = await import('./routes/members.js');
    const { createErrorHandler } = await import('./middleware/error-handler.js');
    const r = redis();
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(createErrorHandler());
    app.addHook('onRequest', async (request) => {
      request.operatorId = 'op_cust';
      request.operatorTier = 'business';
    });
    registerMemberRoutes(app, {
      redis: r,
      audit: { write: async () => undefined },
      features: { require: () => undefined },
      member,
    } as never);
    await app.ready();
    return { app, r };
  }

  it('is announced when a member is removed, and not when the removal is refused', async () => {
    const revoke = vi.fn(async (id: string) => {
      if (id === 'mem_other') throw new Error('refused');
      return { id };
    });
    const { app, r } = await membersApp({ revoke });
    expect((await app.inject({ method: 'DELETE', url: '/v1/team/members/mem_1' })).statusCode).toBe(200);
    expectAnnouncement(r, 'op_cust', 'member');
    expect(JSON.stringify(r.published)).not.toContain('mem_1');
    r.published.length = 0;
    expect((await app.inject({ method: 'DELETE', url: '/v1/team/members/mem_other' })).statusCode).toBeGreaterThanOrEqual(400);
    expect(r.published).toEqual([]);
  });

  it('is announced when a member loses access or changes role, and not when the change is refused', async () => {
    const updateAccess = vi.fn(async (id: string) => (id === 'mem_other' ? undefined : { id, email: 'm@example.test', role: 'standard', status: 'active', allowed_connections: null }));
    const { app, r } = await membersApp({ updateAccess });
    expect((await app.inject({ method: 'PATCH', url: '/v1/team/members/mem_1', payload: { allowed_connections: [] } })).statusCode).toBe(200);
    expectAnnouncement(r, 'op_cust', 'member');
    r.published.length = 0;
    expect((await app.inject({ method: 'PATCH', url: '/v1/team/members/mem_other', payload: { allowed_connections: [] } })).statusCode).toBe(404);
    expect(r.published).toEqual([]);
  });
});

describe('an API key', { timeout: 60_000 }, () => {
  it('is announced when a partner replaces the key of one of its accounts, for that account', async () => {
    vi.resetModules();
    const { registerPartnerRoutes } = await import('./routes/partner.js');
    const { createErrorHandler } = await import('./middleware/error-handler.js');
    const r = redis();
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(createErrorHandler());
    app.addHook('onRequest', async (request) => {
      request.operatorId = 'op_partner';
      request.isAdmin = true;
      request.isPartner = true;
    });
    registerPartnerRoutes(app, {
      redis: r,
      partnerTenants: { rotateKey: async () => ({ api_key: 'sk_live_new_secret' }) },
      audit: { write: async () => undefined },
    } as never);
    await app.ready();
    const res = await app.inject({ method: 'POST', url: '/v1/partner/accounts/acct_tenant/rotate-key' });
    expect(res.statusCode).toBe(200);
    expectAnnouncement(r, 'acct_tenant', 'api_key');
    expect(JSON.stringify(r.published)).not.toContain('sk_live_new_secret');
  });
});

describe('an agent made unable to authenticate', { timeout: 60_000 }, () => {
  // The MCP server remembers a positive answer for an agent's bearer for a few seconds and drops it on any message of the
  // channel. The agent's own JWT is refused when its status is not `active` or its Passports are blocked, so each door that
  // sets one announces after the change, never before it (a message sent first lets the next request cache the old answer).
  it('is announced when an owner or member suspends an agent with PATCH, and not when the agent stays active or the change is refused', async () => {
    vi.resetModules();
    const { registerAgentRoutes } = await import('./routes/agents.js');
    const { createErrorHandler } = await import('./middleware/error-handler.js');
    const r = redis();
    const order: string[] = [];
    let status = 'active';
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(createErrorHandler());
    registerAgentRoutes(app, {
      redis: { ...r, publish: async (c: string, m: string) => { order.push('publish'); return r.publish(c, m); } },
      agent: {
        getById: async () => ({ id: 'agt_1', status }),
        update: async () => { order.push('update'); return { id: 'agt_1' }; },
      },
      audit: { write: async () => undefined },
    } as never);
    await app.ready();
    const suspended = await app.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { status: 'suspended' } });
    expect(suspended.statusCode, suspended.body).toBe(200);
    expectAnnouncement(r, 'op_cust', 'agent');
    expect(order).toEqual(['update', 'publish']);
    r.published.length = 0;
    const renamed = await app.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { description: 'x' } });
    expect(renamed.statusCode, renamed.body).toBe(200);
    expect(r.published).toEqual([]);
    status = 'revoked';
    const refused = await app.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { status: 'suspended' } });
    expect(refused.statusCode).toBeGreaterThanOrEqual(400);
    expect(r.published).toEqual([]);
  });

  it('is announced after the agent is blocked by a rejected intent, once the status is written, and not when the rejection blocks nothing', async () => {
    vi.resetModules();
    const { createIntentApprovalHooks } = await import('./config/wiring/missions.js');
    const r = redis();
    const order: string[] = [];
    const hooks = createIntentApprovalHooks({
      notification: { publishEvent: async () => undefined },
      passport: { revoke: async () => { order.push('revoke'); } },
      agent: { updateStatus: async () => { order.push('blocked'); } },
      redis: { publish: async (c: string, m: string) => { order.push('publish'); return r.publish(c, m); } },
    } as never);
    const row = { operator_id: 'op_cust', agent_id: 'agt_1', passport_jti: 'jti', block_future: true };
    await hooks.onReject!(row as never);
    expectAnnouncement(r, 'op_cust', 'agent');
    expect(order).toEqual(['revoke', 'blocked', 'publish']);
    r.published.length = 0;
    await hooks.onReject!({ ...row, block_future: false } as never);
    expect(r.published).toEqual([]);
  });
});
