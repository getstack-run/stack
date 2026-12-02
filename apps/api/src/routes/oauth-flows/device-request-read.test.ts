import { describe, expect, it } from 'vitest';
import Fastify from 'fastify';
import { fakeBrowserSessions } from '../../test/browser-sessions.js';
import { EngineRegistries } from '../../config/registries.js';
import { errorHandler } from '../../middleware/error-handler.js';
import type { Services } from '../../config/services.js';
import { handleDeviceRequestRead } from './device-decision.js';

// The dashboard's approval page reads what a pending device code asks for before the person decides. The read is
// gated like the decision, refuses unknown, expired and decided codes with the decision's own answers, and
// returns the client id, the scopes and the resource label and nothing else.

type Row = {
  user_code: string; status: string; expires_at: Date; client_id: string; scope: string; resource: string;
  device_code_hash: string; operator_id: string | null; client_name?: string;
};

function pending(over: Partial<Row> = {}): Row {
  return {
    user_code: 'WDJB-MJHT', status: 'pending', expires_at: new Date(Date.now() + 600_000),
    client_id: 'client_abc', scope: 'agents:read passports:write', resource: 'https://api.test.invalid',
    device_code_hash: 'secret-hash', operator_id: null, client_name: 'Totally Official STACK App', ...over,
  };
}

function appFor(row: Row | undefined, signedIn: boolean, otherOperator = false) {
  const operator = { id: otherOperator ? 'op_other' : 'op_one', email: 'owner@test.invalid', status: 'active', tier: 'free', owner_session_revision: '0' };
  const services = {
    registries: new EngineRegistries(),
    entitlements: { resolve: async () => ({}) },
    signer: {
      verifyAccessOrSession: async () => ({
        aud: 'stack:dashboard', sub: operator.id, payload: { email: operator.email, owner_session_revision: '0' },
      }),
    },
    operator: { getById: async () => operator },
    member: { findById: async () => null },
    dashboardSessions: { assertActive: async () => ({}) },
    get browserSessions() { return fakeBrowserSessions(this); },
    db: { query: { operators: { findFirst: async () => operator }, oauthDeviceCodes: { findFirst: async () => row } } },
  } as unknown as Services;
  const app = Fastify();
  app.setErrorHandler(errorHandler);
  app.post('/oauth/device/request', (request, reply) => handleDeviceRequestRead(services, request, reply));
  const call = (payload: unknown) => app.inject({
    method: 'POST', url: '/oauth/device/request', payload: payload as never,
    headers: signedIn ? { cookie: 'stack_session=synthetic' } : {},
  });
  return { app, call };
}

describe('POST /oauth/device/request', () => {
  it('shows a signed-in owner the client id, scopes and resource label of a pending code, and nothing else', async () => {
    const { app, call } = appFor(pending(), true);
    const response = await call({ user_code: 'WDJB-MJHT' });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ client_id: 'client_abc', scopes: ['agents:read', 'passports:write'], resource_label: 'STACK API' });
    expect(response.body).not.toContain('secret-hash');
    expect(response.body).not.toContain('Totally Official');
    await app.close();
  });

  it('labels an MCP resource as the MCP server', async () => {
    const { app, call } = appFor(pending({ resource: 'https://mcp.test.invalid/mcp' }), true);
    expect((await call({ user_code: 'WDJB-MJHT' })).json().resource_label).toBe('MCP server');
    await app.close();
  });

  it('refuses a request with no session', async () => {
    const { app, call } = appFor(pending(), false);
    const response = await call({ user_code: 'WDJB-MJHT' });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'access_denied' });
    await app.close();
  });

  it('lets another account\'s session read it, as approval allows (the code is bound to no one before the decision)', async () => {
    const { app, call } = appFor(pending({ operator_id: null }), true, true);
    expect((await call({ user_code: 'WDJB-MJHT' })).statusCode).toBe(200);
    await app.close();
  });

  it('answers the decision\'s own errors for an unknown, expired or already decided code', async () => {
    const unknown = appFor(undefined, true);
    const a = await unknown.call({ user_code: 'ZZZZ-ZZZZ' });
    expect([a.statusCode, a.json()]).toEqual([404, { error: 'invalid_grant', error_description: 'unknown user_code' }]);
    await unknown.app.close();

    const expired = appFor(pending({ expires_at: new Date(Date.now() - 1000) }), true);
    const b = await expired.call({ user_code: 'WDJB-MJHT' });
    expect([b.statusCode, b.json()]).toEqual([400, { error: 'expired_token' }]);
    await expired.app.close();

    for (const status of ['approved', 'denied']) {
      const decided = appFor(pending({ status }), true);
      const c = await decided.call({ user_code: 'WDJB-MJHT' });
      expect([c.statusCode, c.json()]).toEqual([400, { error: 'invalid_grant', error_description: 'already decided' }]);
      await decided.app.close();
    }
  });

  it('needs a user_code', async () => {
    const { app, call } = appFor(pending(), true);
    const response = await call({});
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: 'invalid_request', error_description: 'user_code required' });
    await app.close();
  });
});
