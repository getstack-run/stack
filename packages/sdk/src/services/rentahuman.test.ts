import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { Stack } from '../index.js';
import { SERVICE_MCP_ENDPOINTS } from '../service-mcp.js';

interface Sent {
  method: string;
  path: string;
  body: unknown;
  headers: Record<string, string>;
}

function stubFetch(answer: (sent: Sent) => unknown = () => ({})): Sent[] {
  const calls: Sent[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: { method?: string; body?: string; headers?: Record<string, string> }) => {
      const sent: Sent = { method: init.method ?? 'GET', path: new URL(url).pathname, body: init.body ? JSON.parse(init.body) : undefined, headers: init.headers ?? {} };
      calls.push(sent);
      return new Response(JSON.stringify(answer(sent)), { status: 200, headers: { 'content-type': 'application/json' } });
    }),
  );
  return calls;
}

const stack = () => new Stack({ apiKey: 'sk_live_rah_test', baseUrl: 'http://api.fixture' });

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the customer's own RentAHuman connection", () => {
  it('is read with the Passport only as a header, and is all the service offers', async () => {
    const calls = stubFetch(() => ({ connection: null }));
    const { rentahuman } = stack();
    expect(await rentahuman.get('acct_1')).toEqual({ connection: null });
    await rentahuman.get('acct_1', { passportToken: 'ppt' });
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(['GET /v1/accounts/acct_1/rentahuman', 'GET /v1/accounts/acct_1/rentahuman']);
    expect(calls.map((c) => c.headers['X-Passport-Token'])).toEqual([undefined, 'ppt']);
    expect(Object.getOwnPropertyNames(Object.getPrototypeOf(rentahuman)).sort()).toEqual(['constructor', 'get']);
  });
});

describe('connected services that speak MCP: serviceTools and serviceCallTool', () => {
  // The account's connection list (each connection's effective mcp_url) answers the read; the proxy answers the call.
  const CONNECTIONS = [
    { id: 'scon_1', provider: 'rentahuman', status: 'active', mcp_url: 'https://rentahuman.ai/api/mcp' },
    { id: 'scon_2', provider: 'custom_acme_tools', status: 'active', mcp_url: 'https://mcp.acme.example/rpc' },
    { id: 'scon_3', provider: 'slack', status: 'active', mcp_url: null },
  ];
  const proxied = (rpc: unknown) => (sent: { path: string }) =>
    sent.path === '/v1/services/connected' ? CONNECTIONS : { operation_id: 'op', status: 200, headers: {}, body: rpc };
  const proxyCalls = (calls: Array<{ path: string }>) => calls.filter((c) => c.path === '/v1/proxy') as typeof calls;

  it('sends tools/list and tools/call to the service\'s endpoint through the proxy, and marks what comes back untrusted', async () => {
    const calls = stubFetch(proxied({ jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'search_humans', description: 'Search' }, { description: 'nameless' }] } }));
    const list = await stack().proxy.serviceTools('rentahuman', { passportToken: 'ppt' });
    expect(list).toEqual({ service: 'rentahuman', tools: [{ name: 'search_humans', description: 'Search' }], untrusted: true });
    expect(calls.map((c) => c.path)).toEqual(['/v1/services/connected', '/v1/proxy']);
    expect(calls[1]!.body).toMatchObject({
      service: 'rentahuman', url: 'https://rentahuman.ai/api/mcp', method: 'POST', body: { jsonrpc: '2.0', method: 'tools/list' },
    });
    expect(calls[1]!.headers['X-Passport-Token']).toBe('ppt');
    expect(typeof calls[1]!.headers['X-STACK-Authority-Request-Id']).toBe('string');
  });

  it('works for any connected service that carries an mcp_url: the call goes to that address', async () => {
    const calls = stubFetch(proxied({ jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'lookup' }], content: [], isError: false } }));
    expect((await stack().proxy.serviceTools('custom_acme_tools', { passportToken: 'ppt' })).tools).toEqual([{ name: 'lookup' }]);
    await stack().proxy.serviceCallTool('custom_acme_tools', 'lookup', { q: 'x' }, { passportToken: 'ppt' });
    const sent = proxyCalls(calls);
    expect(sent).toHaveLength(2);
    expect(sent[0]!.body).toMatchObject({ service: 'custom_acme_tools', url: 'https://mcp.acme.example/rpc', method: 'POST' });
    expect(sent[1]!.body).toMatchObject({ service: 'custom_acme_tools', url: 'https://mcp.acme.example/rpc', body: { method: 'tools/call', params: { name: 'lookup', arguments: { q: 'x' } } } });
  });

  it('calls a tool with its arguments, reuses the operation id for an exact retry, and reads an event-stream answer', async () => {
    const calls = stubFetch(proxied('event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\\"dryRun\\":true}"}],"isError":false}}\n\n'));
    const result = await stack().proxy.serviceCallTool('rentahuman', 'create_bounty', { title: 'Shopfront', dryRun: true }, { passportToken: 'ppt', authorityRequestId: 'a'.repeat(32) });
    expect(result).toEqual({ service: 'rentahuman', tool: 'create_bounty', content: [{ type: 'text', text: '{"dryRun":true}' }], is_error: false, untrusted: true });
    expect(calls[1]!.body).toMatchObject({ body: { method: 'tools/call', params: { name: 'create_bounty', arguments: { title: 'Shopfront', dryRun: true } } } });
    expect(calls[1]!.headers['X-STACK-Authority-Request-Id']).toBe('a'.repeat(32));
  });

  it('throws a service\'s own error and a service that is not one STACK reaches by MCP; a tool\'s error result comes back flagged', async () => {
    stubFetch(proxied({ jsonrpc: '2.0', id: 1, error: { code: -32601, message: 'Method not found' } }));
    await expect(stack().proxy.serviceCallTool('rentahuman', 'nope', {}, { passportToken: 'ppt' })).rejects.toMatchObject({ code: 'SERVICE_MCP_ERROR' });
    await expect(stack().proxy.serviceTools('slack', { passportToken: 'ppt' })).rejects.toMatchObject({ code: 'SERVICE_HAS_NO_MCP_ENDPOINT' });
    stubFetch(proxied({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'no such conversation' }], isError: true } }));
    expect(await stack().proxy.serviceCallTool('rentahuman', 'get_conversation', { conversationId: 'x' }, { passportToken: 'ppt' })).toMatchObject({ is_error: true });
    stubFetch((sent) => (sent.path === '/v1/services/connected' ? CONNECTIONS : { operation_id: 'op', status: 502, headers: {}, body: 'bad gateway' }));
    await expect(stack().proxy.serviceTools('rentahuman', { passportToken: 'ppt' })).rejects.toMatchObject({ code: 'SERVICE_MCP_HTTP_ERROR' });
  });

  it('passes the own refusal of a service on whole, however long', async () => {
    const words = 'why '.repeat(1000);
    stubFetch(proxied({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: words } }));
    await expect(stack().proxy.serviceCallTool('rentahuman', 'nope', {}, { passportToken: 'ppt' })).rejects.toMatchObject({ code: 'SERVICE_MCP_ERROR', message: `rentahuman refused the call: ${words}` });
  });

  it('keeps its endpoints equal to STACK\'s own table', () => {
    // The SDK is published without @stack/shared: the table is read from STACK's source by path.
    const source = readFileSync(new URL('../../../shared/src/constants/service-mcp.ts', import.meta.url), 'utf8');
    const table = [...source.matchAll(/^\s+(\w+): '(https:\/\/[^']+)',$/gm)].map((m) => [m[1], m[2]]);
    expect(Object.fromEntries(table)).toEqual(SERVICE_MCP_ENDPOINTS);
  });
});
