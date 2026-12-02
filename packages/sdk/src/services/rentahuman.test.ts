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

const A = 'acct_1';
const JOB = { id: 'rahjob_1', account_id: A, bounty_id: null, state: 'creating', title: 'Photograph the shopfront', quoted_cents: 1180, charged_cents: 0, refunded_cents: 0, provider_status: null, note: 'Waiting for RentAHuman.', created_at: 't', updated_at: 't' };
const READ = { job_id: 'rahjob_1', untrusted: true, items: [], withheld: null };
const POST = { title: 'Photograph the shopfront', description: 'Take three photos of the shopfront on Main Street.', price_cents: 1000, estimated_hours: 1, idempotency_key: 'job-key-0123456789' };

function jobAnswer(sent: Sent): unknown {
  if (sent.path.endsWith('/quote')) return { total_cents: 1180, seats: 1, per_seat: null };
  if (sent.path.endsWith('/jobs') && sent.method === 'GET') return { jobs: [JOB] };
  if (/\/(applications|conversations|submissions)$/.test(sent.path) || sent.path.includes('/conversations/')) return READ;
  return JOB;
}

describe('RentAHuman: jobs through STACK', () => {
  it('sends every job call to its route with its body, under the agent\'s Passport', async () => {
    const calls = stubFetch(jobAnswer);
    const { rentahuman } = stack();
    const opts = { passportToken: 'ppt' };
    const { idempotency_key: _key, ...input } = POST;
    expect((await rentahuman.quoteJob(A, input, opts)).total_cents).toBe(1180);
    await rentahuman.postJob(A, POST, opts);
    await rentahuman.listJobs(A, opts);
    await rentahuman.getJob(A, 'rahjob_1', opts);
    await rentahuman.listApplications(A, 'rahjob_1', opts);
    await rentahuman.decideApplication(A, 'rahjob_1', 'app 1', { action: 'accept', response: 'Welcome' }, opts);
    await rentahuman.listConversations(A, 'rahjob_1', opts);
    await rentahuman.readConversation(A, 'rahjob_1', 'conv_1', opts);
    await rentahuman.sendMessage(A, 'rahjob_1', 'conv_1', 'Hello', opts);
    await rentahuman.listSubmissions(A, 'rahjob_1', opts);
    await rentahuman.reviewSubmission(A, 'rahjob_1', 'sub_1', { action: 'request_redo', response: 'Again' }, opts);
    await rentahuman.payWorker(A, 'rahjob_1', { application_id: 'app_1', acknowledge_release: true }, opts);
    await rentahuman.cancelJob(A, 'rahjob_1', {}, opts);
    await rentahuman.returnUnusedFunds(A, 'rahjob_1', {}, opts);
    await rentahuman.get(A);
    const base = '/v1/accounts/acct_1/rentahuman';
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `POST ${base}/quote`,
      `POST ${base}/jobs`,
      `GET ${base}/jobs`,
      `GET ${base}/jobs/rahjob_1`,
      `GET ${base}/jobs/rahjob_1/applications`,
      `POST ${base}/jobs/rahjob_1/applications/app%201`,
      `GET ${base}/jobs/rahjob_1/conversations`,
      `GET ${base}/jobs/rahjob_1/conversations/conv_1`,
      `POST ${base}/jobs/rahjob_1/conversations/conv_1/messages`,
      `GET ${base}/jobs/rahjob_1/submissions`,
      `POST ${base}/jobs/rahjob_1/submissions/sub_1/review`,
      `POST ${base}/jobs/rahjob_1/pay`,
      `POST ${base}/jobs/rahjob_1/cancel`,
      `POST ${base}/jobs/rahjob_1/unused-funds`,
      `GET ${base}`,
    ]);
    expect(calls[0]!.body).toEqual(input);
    expect(calls[1]!.body).toEqual(POST);
    expect(calls[5]!.body).toEqual({ action: 'accept', response: 'Welcome' });
    expect(calls[8]!.body).toEqual({ content: 'Hello' });
    expect(calls[10]!.body).toEqual({ action: 'request_redo', response: 'Again' });
    expect(calls[11]!.body).toEqual({ application_id: 'app_1', acknowledge_release: true });
    expect(calls[12]!.body).toEqual({});
    expect(calls[13]!.body).toEqual({});
    expect(calls.slice(0, 14).every((c) => c.headers['X-Passport-Token'] === 'ppt')).toBe(true);
    expect(calls[14]!.headers['X-Passport-Token']).toBeUndefined();
  });

  it('answers a post that is still being made (202) with the job as it stands', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(JOB), { status: 202, headers: { 'content-type': 'application/json' } })));
    const job = await stack().rentahuman.postJob(A, POST, { passportToken: 'ppt' });
    expect(job).toMatchObject({ id: 'rahjob_1', state: 'creating', note: 'Waiting for RentAHuman.' });
  });

  it('cancels and returns unused money in two steps: the token and the quote id of the first answer go in the second', async () => {
    const calls = stubFetch((sent) => {
      const body = sent.body as { confirmation_token?: string; quote_id?: string };
      if (sent.path.endsWith('/cancel')) return body.confirmation_token ? { job: JOB, status: 'cancelled', refund_cents: 900, confirmation_token: null } : { job: JOB, status: 'preview', refund_cents: 900, confirmation_token: 'tok_1' };
      return body.quote_id ? { job: JOB, status: 'returned', refundable_cents: 300, quote_id: null } : { job: JOB, status: 'quote', refundable_cents: 300, quote_id: 'q_1' };
    });
    const { rentahuman } = stack();
    const preview = await rentahuman.cancelJob(A, 'rahjob_1', undefined, { passportToken: 'ppt' });
    expect(preview.status).toBe('preview');
    expect((await rentahuman.cancelJob(A, 'rahjob_1', { confirmation_token: preview.confirmation_token! }, { passportToken: 'ppt' })).status).toBe('cancelled');
    const quote = await rentahuman.returnUnusedFunds(A, 'rahjob_1', undefined, { passportToken: 'ppt' });
    expect(quote.status).toBe('quote');
    expect((await rentahuman.returnUnusedFunds(A, 'rahjob_1', { quote_id: quote.quote_id! }, { passportToken: 'ppt' })).status).toBe('returned');
    expect(calls.map((c) => c.body)).toEqual([{}, { confirmation_token: 'tok_1' }, {}, { quote_id: 'q_1' }]);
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
