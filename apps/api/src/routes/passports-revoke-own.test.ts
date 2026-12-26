import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Services } from '../config/services.js';
import { createErrorHandler } from '../middleware/error-handler.js';
import { registerPassportRoutes } from './passports.js';

// The caller: the owner, or the agent named in x-test-agent (an agent context, as an agent JWT or a Passport makes it).
vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: { operatorId: string; agentId?: string; headers: Record<string, string | undefined> }) => {
    request.operatorId = 'op_owner';
    const agent = request.headers['x-test-agent'];
    if (agent) request.agentId = agent;
  },
}));

const apps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(apps.splice(0).map((app) => app.close())));

function harness() {
  const passport = {
    revoke: vi.fn(async (_input: { jti: string; operatorId: string; reason: string; agentId?: string }) => ({ cascaded: [] as string[] })),
    revokeAllForAgent: vi.fn(async (_agentId: string, _reason: string) => ({ revoked_count: 2 })),
    revokeBySession: vi.fn(async (_operatorId: string, _sessionId: string, _reason: string) => ({ revoked_count: 3 })),
    revokeAllForOperator: vi.fn(async (_operatorId: string, _reason: string) => ({ revoked_count: 9 })),
  };
  // What a deployment runs once an agent's Passports are revoked (STACK stops its scheduled commands).
  const revoked = vi.fn(async (_of: { operatorId: string; agentId: string | null }) => undefined);
  const services = {
    passport,
    registries: { passportsRevoked: { list: () => [revoked] } },
    agent: { getById: vi.fn(async () => ({})) },
    audit: { write: vi.fn(async () => undefined) },
  };
  const app = Fastify();
  apps.push(app);
  app.setErrorHandler(createErrorHandler());
  registerPassportRoutes(app, services as unknown as Services);
  return { app, passport, revoked };
}

const post = (app: ReturnType<typeof Fastify>, url: string, payload: unknown, agent?: string) => app.inject({
  method: 'POST', url, headers: { 'content-type': 'application/json', ...(agent ? { 'x-test-agent': agent } : {}) }, payload: JSON.stringify(payload),
});

describe('an agent revokes only its own Passports', () => {
  it('passes the asking agent to the revoke of one Passport, so another agent\'s reads as not found; the owner revokes any', async () => {
    const { app, passport } = harness();
    expect((await post(app, '/v1/passports/revoke', { jti: 'ppt_1' }, 'agt_self')).statusCode).toBe(200);
    expect(passport.revoke.mock.calls[0]![0]).toMatchObject({ jti: 'ppt_1', operatorId: 'op_owner', agentId: 'agt_self' });
    expect((await post(app, '/v1/passports/revoke', { jti: 'ppt_2' })).statusCode).toBe(200);
    expect(passport.revoke.mock.calls[1]![0]).not.toHaveProperty('agentId');
  });

  it('refuses an agent revoking every Passport of another agent, and lets it end its own', async () => {
    const { app, passport, revoked } = harness();
    const other = await post(app, '/v1/passports/revoke-agent/agt_other', {}, 'agt_self');
    expect(other.statusCode).toBe(403);
    expect(passport.revokeAllForAgent).not.toHaveBeenCalled();
    expect(revoked).not.toHaveBeenCalled();
    expect((await post(app, '/v1/passports/revoke-agent/agt_self', {}, 'agt_self')).statusCode).toBe(200);
    expect(passport.revokeAllForAgent).toHaveBeenCalledWith('agt_self', expect.any(String));
    expect(revoked).toHaveBeenCalledWith({ operatorId: 'op_owner', agentId: 'agt_self' });
    expect((await post(app, '/v1/passports/revoke-agent/agt_other', {})).statusCode).toBe(200);
  });

  it('refuses an agent the revokes that reach other agents\' Passports: a session\'s and the whole account\'s', async () => {
    const { app, passport, revoked } = harness();
    expect((await post(app, '/v1/passports/revoke-session/sess_1', {}, 'agt_self')).statusCode).toBe(403);
    expect((await post(app, '/v1/passports/revoke-all', { confirm: true }, 'agt_self')).statusCode).toBe(403);
    expect(passport.revokeBySession).not.toHaveBeenCalled();
    expect(passport.revokeAllForOperator).not.toHaveBeenCalled();
    expect(revoked).not.toHaveBeenCalled();
    expect((await post(app, '/v1/passports/revoke-session/sess_1', {})).statusCode).toBe(200);
    expect((await post(app, '/v1/passports/revoke-all', { confirm: true })).statusCode).toBe(200);
    expect(revoked).toHaveBeenCalledWith({ operatorId: 'op_owner', agentId: null });
  });
});
