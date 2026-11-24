import { afterEach, describe, expect, it, vi } from 'vitest';
import { Stack } from '../index.js';

interface Sent {
  method: string;
  path: string;
  query: Record<string, string>;
}

function stubFetch(body: unknown): Sent[] {
  const calls: Sent[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: { method?: string }) => {
      const parsed = new URL(url);
      calls.push({ method: init.method ?? 'GET', path: parsed.pathname, query: Object.fromEntries(parsed.searchParams) });
      return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    }),
  );
  return calls;
}

const stack = () => new Stack({ apiKey: 'sk_live_list_pages_test', baseUrl: 'http://api.fixture' });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('the whole lists are unchanged', () => {
  it('asks with no paging parameters', async () => {
    const calls = stubFetch([]);
    await stack().agents.list();
    await stack().services.listAvailable();
    await stack().passports.listActive();
    expect(calls.map((call) => [call.path, call.query])).toEqual([
      ['/v1/agents', {}],
      ['/v1/services', {}],
      ['/v1/passports/active', {}],
    ]);
  });
});

describe('agents.listPage', () => {
  it('sends the page, the cursor and the view as the API names them', async () => {
    const calls = stubFetch({ agents: [{ id: 'agt_1', name: 'Scout' }], next_cursor: 'c2' });
    const page = await stack().agents.listPage({ limit: 20, after: 'c1', view: 'full' });
    expect(calls[0]).toEqual({ method: 'GET', path: '/v1/agents', query: { limit: '20', after: 'c1', view: 'full' } });
    expect(page.next_cursor).toBe('c2');
  });

  it('sends nothing the caller left out', async () => {
    const calls = stubFetch({ agents: [], next_cursor: null });
    await stack().agents.listPage({ view: 'summary' });
    expect(calls[0]?.query).toEqual({ view: 'summary' });
  });
});

describe('services.listAvailablePage', () => {
  it('sends the text filter beside the page', async () => {
    const calls = stubFetch({ services: [], next_cursor: null, total: 0 });
    await stack().services.listAvailablePage({ limit: 5, q: 'git' });
    expect(calls[0]).toEqual({ method: 'GET', path: '/v1/services', query: { limit: '5', q: 'git' } });
  });
});

describe('passports.listActivePage', () => {
  it('sends the filters of the whole list and the page together', async () => {
    const calls = stubFetch({ passports: [], next_cursor: null, total: 0 });
    await stack().passports.listActivePage({ agentId: 'agt_1', sessionId: 'ses_1', limit: 10, after: 'c', view: 'summary' });
    expect(calls[0]).toEqual({
      method: 'GET', path: '/v1/passports/active',
      query: { agent_id: 'agt_1', session_id: 'ses_1', limit: '10', after: 'c', view: 'summary' },
    });
  });
});

describe('the views of the lists that already page', () => {
  it('asks the security events for summaries', async () => {
    const calls = stubFetch({ events: [], unresolved_count: 0, page: 1, limit: 50 });
    await stack().securityEvents.list({ view: 'summary' });
    expect(calls[0]?.path).toBe('/v1/security-events');
    expect(calls[0]?.query['view']).toBe('summary');
  });

  it('asks an account\'s messages for summaries', async () => {
    const calls = stubFetch({ messages: [], next_cursor: null });
    await stack().accounts.messages.list('acct_1', { view: 'summary', limit: 10 });
    expect(calls[0]?.path).toBe('/v1/accounts/acct_1/messages');
    expect(calls[0]?.query).toEqual({ limit: '10', view: 'summary' });
  });
});
