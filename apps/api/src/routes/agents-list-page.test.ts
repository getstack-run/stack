import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { errorHandler } from '../middleware/error-handler.js';

/**
 * GET /v1/agents answers the full list as ever (the SDK, the CLI and the Console read it). With `limit`, `after` or `view`
 * it answers a page in the shape a model can afford: `{ agents, next_cursor }`, the summary by default.
 */

vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: Record<string, unknown>) => {
    const token = String((request['headers'] as { authorization?: string }).authorization ?? '').replace(/^Bearer /, '');
    request['operatorId'] = 'op_owner';
    if (token === 'agent') request['agentId'] = 'agt_000';
  },
  createEnrollmentAuthMiddleware: () => async () => {},
}));
vi.mock('../middleware/meter.js', () => ({
  meterAction: async () => {},
  meterPassportUpkeep: async () => {},
}));

const { registerAgentRoutes } = await import('./agents.js');

const apps: ReturnType<typeof Fastify>[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

const AGENTS = Array.from({ length: 120 }, (_, index) => ({
  id: `agt_${String(index).padStart(3, '0')}`,
  name: `agent-${String(index).padStart(3, '0')}`,
  status: index === 7 ? 'suspended' : 'active',
  operator_id: 'op_owner',
  description: `agent ${index}`,
  accountability_mode: 'logged',
  passport_blocked: false,
  pubkey: { x: 'k' },
  twin_policy: 'per_mission',
}));

async function app() {
  const instance = Fastify();
  apps.push(instance);
  instance.setErrorHandler(errorHandler);
  registerAgentRoutes(instance, { agent: { list: async () => AGENTS } } as never);
  await instance.ready();
  return instance;
}
const get = (instance: Awaited<ReturnType<typeof app>>, url: string, token = 'owner') =>
  instance.inject({ method: 'GET', url, headers: { authorization: `Bearer ${token}` } });

describe('GET /v1/agents', () => {
  it('answers the full list, unchanged, when no query is given', async () => {
    const response = await get(await app(), '/v1/agents');
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(AGENTS);
  });

  it('answers a page of summaries, with the cursor of the next, when asked for one', async () => {
    const instance = await app();
    const first = (await get(instance, '/v1/agents?limit=50')).json() as { agents: Array<Record<string, unknown>>; next_cursor: string | null };
    expect(first.agents.length).toBe(50);
    expect(Object.keys(first.agents[0]!).sort()).toEqual(['accountability_mode', 'description', 'id', 'name', 'passport_blocked', 'status']);
    const second = (await get(instance, `/v1/agents?limit=50&after=${first.next_cursor!}`)).json() as typeof first;
    expect(second.agents[0]!['id']).toBe('agt_050');
    const third = (await get(instance, `/v1/agents?limit=50&after=${second.next_cursor!}`)).json() as typeof first;
    expect(third.agents.length).toBe(20);
    expect(third.next_cursor).toBeNull();
  });

  it('gives the full records of a page on request', async () => {
    const body = (await get(await app(), '/v1/agents?view=full&limit=2')).json() as { agents: unknown[] };
    expect(body.agents).toEqual(AGENTS.slice(0, 2));
  });

  it('still shows an agent only its own record and its live teammates\' names, on a page too', async () => {
    const body = (await get(await app(), '/v1/agents?limit=3', 'agent')).json() as { agents: Array<Record<string, unknown>> };
    expect(body.agents.map((agent) => Object.keys(agent).length)).toEqual([6, 2, 2]);
  });

  it('refuses a limit or a cursor it cannot read, in words', async () => {
    const instance = await app();
    expect((await get(instance, '/v1/agents?limit=0')).statusCode).toBe(400);
    expect((await get(instance, '/v1/agents?limit=abc')).statusCode).toBe(400);
    expect((await get(instance, '/v1/agents?view=other')).statusCode).toBe(400);
    const bad = await get(instance, '/v1/agents?after=nonsense');
    expect(bad.statusCode).toBe(400);
    expect(bad.body).toContain('cursor');
  });
});
