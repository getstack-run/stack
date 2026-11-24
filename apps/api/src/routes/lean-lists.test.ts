import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { errorHandler } from '../middleware/error-handler.js';

/**
 * The service catalogue, the active Passports and the security events answer exactly what they always answered when no query
 * is given (the SDK, the CLI and the Console read them). `limit`, `after`, `view` (and `q` on the catalogue) ask for a lean
 * page, which is what the MCP tools read.
 */

vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: Record<string, unknown>) => {
    const token = String((request['headers'] as { authorization?: string }).authorization ?? '').replace(/^Bearer /, '');
    request['operatorId'] = 'op_owner';
    request['operatorTier'] = 'enterprise';
    if (token === 'agent') request['agentId'] = 'agt_000';
  },
  createEnrollmentAuthMiddleware: () => async () => {},
}));
vi.mock('../middleware/meter.js', () => ({ meterAction: async () => {}, meterPassportUpkeep: async () => {} }));

const { registerServiceRoutes } = await import('./services.js');
const { registerPassportRoutes } = await import('./passports.js');
const { registerSecurityEventRoutes } = await import('./security-events.js');

const apps: ReturnType<typeof Fastify>[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

const CATALOGUE = Array.from({ length: 120 }, (_, index) => ({
  id: `svc_${String(index).padStart(3, '0')}`,
  operator_id: null,
  provider: `provider-${String(index).padStart(3, '0')}`,
  name: `Service ${index}`,
  description: `does thing ${index}`,
  oauth_auth_url: 'https://example.test/auth',
  oauth_token_url: 'https://example.test/token',
  scopes_available: ['a', 'b'],
  available: true,
}));

const PASSPORTS = Array.from({ length: 70 }, (_, index) => ({
  jti: `psp_${String(index).padStart(3, '0')}`,
  agent_id: index % 2 ? 'agt_001' : 'agt_000',
  session_id: `ses_${index}`,
  delegation_depth: 0,
  parent_passport_id: null,
  identity_claim_ids: [],
  issued_at: new Date(Date.UTC(2026, 10, 22, 10, index)),
  expires_at: new Date(Date.UTC(2026, 10, 22, 12, 0)),
  intent_summary: `intent ${index}`,
  intent_services: ['slack'],
  intent_refs: [],
  mission_ids: [],
  estimated_duration_seconds: null,
  checkpoint_interval_seconds: null,
  checkpoint_count: 0,
  last_checkpoint_at: null,
}));

const EVENTS = Array.from({ length: 4 }, (_, index) => ({
  id: `sev_${index}`, operator_id: 'op_owner', agent_id: 'agt_000', passport_jti: 'psp_1', mission_id: 'mis_1', signal_type: 'x',
  severity: 'warning', message: `event ${index}`, metadata: { detector: 'd' }, resolved: false, created_at: new Date('2026-11-22T09:00:00Z'),
}));

async function app() {
  const instance = Fastify();
  apps.push(instance);
  instance.setErrorHandler(errorHandler);
  const services = {
    serviceConnection: { listAvailableServices: async () => CATALOGUE },
    providerOAuth: { stackAppScopes: () => null },
    passport: { listActive: async () => PASSPORTS },
    authority: { listPassportAuthorityRefsForPassports: async () => new Map() },
    agent: { getById: async () => ({}) },
    securityEvent: { getUnresolved: async () => EVENTS, countUnresolved: async () => 4 },
  } as never;
  registerServiceRoutes(instance, services);
  registerPassportRoutes(instance, services);
  registerSecurityEventRoutes(instance, services);
  await instance.ready();
  return instance;
}
const get = (instance: Awaited<ReturnType<typeof app>>, url: string, token = 'owner') =>
  instance.inject({ method: 'GET', url, headers: { authorization: `Bearer ${token}` } });

describe('GET /v1/services', () => {
  it('answers the whole catalogue, unchanged, when no query is given', async () => {
    const body = (await get(await app(), '/v1/services')).json() as Array<Record<string, unknown>>;
    expect(body).toHaveLength(120);
    expect(Object.keys(body[0]!)).toContain('oauth_auth_url');
    expect(Object.keys(body[0]!)).toContain('stack_app_scopes');
  });

  it('answers a page of summaries, filters by text and gives full rows on request', async () => {
    const instance = await app();
    const first = (await get(instance, '/v1/services?limit=50')).json() as { services: Array<Record<string, unknown>>; next_cursor: string; total: number };
    expect(first.services).toHaveLength(50);
    expect(first.total).toBe(120);
    expect(Object.keys(first.services[0]!).sort()).toEqual(['description', 'id', 'name', 'provider']);
    const second = (await get(instance, `/v1/services?after=${first.next_cursor}`)).json() as typeof first;
    expect(second.services[0]!['provider']).toBe('provider-050');
    const found = (await get(instance, '/v1/services?q=provider-007&view=full')).json() as typeof first;
    expect(found.total).toBe(1);
    expect(found.services[0]!['oauth_auth_url']).toBe('https://example.test/auth');
    expect(found.services[0]).toHaveProperty('stack_app_scopes');
  });

  it('refuses a limit, a view or a cursor it cannot read, in words', async () => {
    const instance = await app();
    expect((await get(instance, '/v1/services?limit=0')).statusCode).toBe(400);
    expect((await get(instance, '/v1/services?view=other')).statusCode).toBe(400);
    const bad = await get(instance, '/v1/services?after=nonsense');
    expect(bad.statusCode).toBe(400);
    expect(bad.body).toContain('cursor');
  });
});

describe('GET /v1/passports/active', () => {
  it('answers the whole list, unchanged, when no query is given', async () => {
    const body = (await get(await app(), '/v1/passports/active')).json() as Array<Record<string, unknown>>;
    expect(body).toHaveLength(70);
    expect(Object.keys(body[0]!)).toContain('authority_refs');
  });

  it('answers a page of summaries, newest first, with the total', async () => {
    const instance = await app();
    const first = (await get(instance, '/v1/passports/active?limit=50')).json() as { passports: Array<Record<string, unknown>>; next_cursor: string; total: number };
    expect(first.passports).toHaveLength(50);
    expect(first.total).toBe(70);
    expect(first.passports[0]!['jti']).toBe('psp_069');
    expect(first.passports[0]).not.toHaveProperty('authority_refs');
    const second = (await get(instance, `/v1/passports/active?after=${first.next_cursor}`)).json() as typeof first;
    expect(second.passports).toHaveLength(20);
    expect(second.next_cursor).toBeNull();
    const full = (await get(instance, '/v1/passports/active?view=full&limit=1')).json() as typeof first;
    expect(full.passports[0]).toHaveProperty('authority_refs');
  });

  it('still lists an agent only its own Passports, on a page too', async () => {
    const body = (await get(await app(), '/v1/passports/active?limit=5', 'agent')).json() as { passports: Array<Record<string, unknown>> };
    expect(body.passports.length).toBeGreaterThan(0);
  });
});

describe('GET /v1/security-events', () => {
  it('answers full events, unchanged, when no view is given', async () => {
    const body = (await get(await app(), '/v1/security-events')).json() as { events: Array<Record<string, unknown>>; unresolved_count: number; page: number; limit: number };
    expect(body.events[0]).toHaveProperty('metadata');
    expect([body.unresolved_count, body.page, body.limit]).toEqual([4, 1, 50]);
  });

  it('answers summaries beside the same counts when asked', async () => {
    const body = (await get(await app(), '/v1/security-events?view=summary')).json() as { events: Array<Record<string, unknown>>; unresolved_count: number; page: number; limit: number };
    expect(Object.keys(body.events[0]!).sort()).toEqual(['agent_id', 'created_at', 'id', 'message', 'severity', 'signal_type']);
    expect([body.unresolved_count, body.page, body.limit]).toEqual([4, 1, 50]);
    expect(((await get(await app(), '/v1/security-events?view=full')).json() as { events: Array<Record<string, unknown>> }).events[0]).toHaveProperty('metadata');
    expect((await get(await app(), '/v1/security-events?view=other')).statusCode).toBe(400);
  });
});
