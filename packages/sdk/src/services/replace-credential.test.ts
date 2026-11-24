import { afterEach, describe, expect, it, vi } from 'vitest';
import { Stack } from '../index.js';
import { StackError } from '../errors.js';

interface Sent {
  method: string;
  path: string;
  search: string;
  body: unknown;
}

function stubFetch(reply: { status?: number; body?: unknown } = {}): Sent[] {
  const calls: Sent[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: { method?: string; body?: string }) => {
      const parsed = new URL(url);
      calls.push({
        method: init.method ?? 'GET',
        path: parsed.pathname,
        search: parsed.search,
        body: init.body ? JSON.parse(init.body) : undefined,
      });
      return new Response(JSON.stringify(reply.body ?? {}), {
        status: reply.status ?? 200,
        headers: { 'content-type': 'application/json' },
      });
    }),
  );
  return calls;
}

const stack = () => new Stack({ apiKey: 'sk_live_replace_test', baseUrl: 'http://api.fixture' });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const NEW_KEY = 'sk_new_value_that_must_stay_in_the_body';

describe('services.replaceCredential', () => {
  it('posts the key in the body to the connection\'s route, and puts nothing of it in the URL', async () => {
    const calls = stubFetch({ body: { id: 'scon_a', credential_present: true } });
    const answer = await stack().services.replaceCredential('scon_a', { api_key: NEW_KEY });
    expect(answer).toEqual({ id: 'scon_a', credential_present: true });
    expect(calls).toEqual([
      { method: 'POST', path: '/v1/services/scon_a/replace-credential', search: '', body: { credential: { api_key: NEW_KEY } } },
    ]);
    expect(calls[0]?.path + calls[0]?.search).not.toContain(NEW_KEY);
  });

  it('sends several fields as given and escapes the connection id', async () => {
    const calls = stubFetch();
    await stack().services.replaceCredential('scon a/b', { client_id: 'id', client_secret: 'secret' });
    expect(calls[0]?.path).toBe('/v1/services/scon%20a%2Fb/replace-credential');
    expect(calls[0]?.body).toEqual({ credential: { client_id: 'id', client_secret: 'secret' } });
  });

  it('does not carry the key into the error of a refused key', async () => {
    stubFetch({ status: 422, body: { error: { code: 'CREDENTIAL_REFUSED', message: 'The provider refused the key.' } } });
    const failure = await stack().services.replaceCredential('scon_a', { api_key: NEW_KEY }).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(StackError);
    expect((failure as StackError).code).toBe('CREDENTIAL_REFUSED');
    expect(JSON.stringify(failure) + String((failure as Error).stack) + (failure as Error).message).not.toContain(NEW_KEY);
  });
});

describe('services.createConnectLink with a connection_id', () => {
  it('posts only the connection id, and the link reads back what it replaces', async () => {
    const link = {
      link_id: 'cnl_abc', provider: 'github', service_id: 'svc_github', connection_name: 'default', method: 'key', status: 'pending',
      connection_id: null, replaces_connection_id: 'scon_a', expires_at: '2026-11-22T12:10:00.000Z',
      created_at: '2026-11-22T12:00:00.000Z', completed_at: null, url: 'https://getstack.run/app/connect/link/t',
    };
    const calls = stubFetch({ status: 201, body: link });
    const made = await stack().services.createConnectLink({ connection_id: 'scon_a' });
    expect(calls).toEqual([{ method: 'POST', path: '/v1/services/connect-links', search: '', body: { connection_id: 'scon_a' } }]);
    expect(made.replaces_connection_id).toBe('scon_a');
  });
});

describe('services.disconnect and services.agentsHoldingGrants', () => {
  it('answers the connection with the agents that lose access', async () => {
    const calls = stubFetch({ body: { id: 'scon_a', status: 'revoked', agents_losing_access: [{ agent_id: 'agt_1', agent_name: 'Scout' }, { agent_id: 'agt_2', agent_name: null }] } });
    const answer = await stack().services.disconnect('scon_a');
    expect(calls).toEqual([{ method: 'DELETE', path: '/v1/services/scon_a/disconnect', search: '', body: undefined }]);
    expect(answer.agents_losing_access.map((agent) => agent.agent_id)).toEqual(['agt_1', 'agt_2']);
    expect(answer.agents_losing_access[1]?.agent_name).toBeNull();
  });

  it('reads the agents holding a grant before a disconnect', async () => {
    const calls = stubFetch({ body: { agents: [{ agent_id: 'agt_1', agent_name: 'Scout' }] } });
    expect(await stack().services.agentsHoldingGrants('scon_a')).toEqual([{ agent_id: 'agt_1', agent_name: 'Scout' }]);
    expect(calls).toEqual([{ method: 'GET', path: '/v1/services/scon_a/agents', search: '', body: undefined }]);
  });
});
