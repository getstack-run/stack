import { beforeEach, describe, expect, it, vi } from 'vitest';
import { stderr } from 'node:process';
import { api } from './api.js';
import { printJson } from './format.js';
import { cmdRentAHuman, cmdServiceMcp } from './rentahuman.js';

vi.mock('./api.js', async (importOriginal) => ({ ...(await importOriginal<object>()), api: vi.fn(async () => ({})) }));
vi.mock('./format.js', async (importOriginal) => ({ ...(await importOriginal<object>()), printJson: vi.fn() }));
vi.mock('./secret-input.js', () => ({ readSecretFromStdin: vi.fn(async () => 'passport-from-stdin') }));

const ACCOUNT = 'acct_abcdefgh1234';
const BASE = `/v1/accounts/${ACCOUNT}/rentahuman`;
const JOBS = `${BASE}/jobs`;
const JOB = `${JOBS}/rahjob_1`;
const PASSPORT = { 'X-Passport-Token': 'passport-from-stdin' };
const JOB_INPUT = { title: 'Photograph the shopfront', description: 'Take three photos of the shopfront on Main Street.', price_cents: 1000, estimated_hours: 1 };
const KEY = 'job-key-0123456789';

beforeEach(() => vi.clearAllMocks());

describe('rentahuman job CLI wire contract', () => {
  it('quotes a job from --input and posts it with the idempotency key, the cap and the Passport', async () => {
    await cmdRentAHuman(['job', 'quote', ACCOUNT, '--input', JSON.stringify(JOB_INPUT)]);
    expect(api).toHaveBeenLastCalledWith('POST', `${BASE}/quote`, { body: JOB_INPUT, headers: {} });
    await cmdRentAHuman(['job', 'post', ACCOUNT, '--input', JSON.stringify(JOB_INPUT), '--idempotency-key', KEY, '--max-total-cents', '1500', '--passport-stdin']);
    expect(api).toHaveBeenLastCalledWith('POST', JOBS, { body: { ...JOB_INPUT, idempotency_key: KEY, max_total_cents: 1500 }, headers: PASSPORT });
  });

  it('refuses a post with no usable idempotency key, no job or a job that is not one JSON object, before anything is sent', async () => {
    await expect(cmdRentAHuman(['job', 'post', ACCOUNT, '--input', JSON.stringify(JOB_INPUT)])).rejects.toThrow(/--idempotency-key is required/);
    await expect(cmdRentAHuman(['job', 'post', ACCOUNT, '--input', '{}', '--idempotency-key', 'short'])).rejects.toThrow(/16 to 64/);
    await expect(cmdRentAHuman(['job', 'post', ACCOUNT, '--idempotency-key', KEY])).rejects.toThrow(/--input/);
    await expect(cmdRentAHuman(['job', 'quote', ACCOUNT, '--input', '[1]'])).rejects.toThrow(/one JSON object/);
    await expect(cmdRentAHuman(['job', 'quote', ACCOUNT, '--input', '{nope'])).rejects.toThrow(/not valid JSON/);
    expect(api).not.toHaveBeenCalled();
  });

  it('lists and reads jobs, and says that what workers wrote is untrusted', async () => {
    const write = vi.spyOn(stderr, 'write').mockImplementation(() => true);
    await cmdRentAHuman(['job', 'list', ACCOUNT]);
    expect(api).toHaveBeenLastCalledWith('GET', JOBS, { headers: {} });
    await cmdRentAHuman(['job', 'get', ACCOUNT, 'rahjob_1', '--passport-stdin']);
    expect(api).toHaveBeenLastCalledWith('GET', JOB, { headers: PASSPORT });
    expect(write).not.toHaveBeenCalled();
    await cmdRentAHuman(['job', 'applications', ACCOUNT, 'rahjob_1']);
    expect(api).toHaveBeenLastCalledWith('GET', `${JOB}/applications`, { headers: {} });
    await cmdRentAHuman(['job', 'conversations', ACCOUNT, 'rahjob_1']);
    expect(api).toHaveBeenLastCalledWith('GET', `${JOB}/conversations`, { headers: {} });
    await cmdRentAHuman(['job', 'read', ACCOUNT, 'rahjob_1', 'conv_1']);
    expect(api).toHaveBeenLastCalledWith('GET', `${JOB}/conversations/conv_1`, { headers: {} });
    await cmdRentAHuman(['job', 'submissions', ACCOUNT, 'rahjob_1']);
    expect(api).toHaveBeenLastCalledWith('GET', `${JOB}/submissions`, { headers: {} });
    expect(write).toHaveBeenCalledTimes(4);
    expect(String(write.mock.calls[0]![0])).toMatch(/untrusted/);
    write.mockRestore();
  });

  it('decides an application, messages a worker and reviews a delivery', async () => {
    await cmdRentAHuman(['job', 'decide', ACCOUNT, 'rahjob_1', 'app_1', '--action', 'accept', '--response', 'Welcome']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/applications/app_1`, { body: { action: 'accept', response: 'Welcome' }, headers: {} });
    await expect(cmdRentAHuman(['job', 'decide', ACCOUNT, 'rahjob_1', 'app_1', '--action', 'maybe'])).rejects.toThrow(/accept, reject/);
    await cmdRentAHuman(['job', 'message', ACCOUNT, 'rahjob_1', 'conv_1', '--content', 'Thursday works.']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/conversations/conv_1/messages`, { body: { content: 'Thursday works.' }, headers: {} });
    await expect(cmdRentAHuman(['job', 'message', ACCOUNT, 'rahjob_1', 'conv_1'])).rejects.toThrow(/--content/);
    await cmdRentAHuman(['job', 'review', ACCOUNT, 'rahjob_1', 'sub_1', '--action', 'approve', '--bonus-decisions', '[{"bonus_id":"b1","earned_units":2}]']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/submissions/sub_1/review`, { body: { action: 'approve', bonus_decisions: [{ bonus_id: 'b1', earned_units: 2 }] }, headers: {} });
    await cmdRentAHuman(['job', 'review', ACCOUNT, 'rahjob_1', 'sub_1', '--action', 'request_redo', '--response', 'Again, outside']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/submissions/sub_1/review`, { body: { action: 'request_redo', response: 'Again, outside' }, headers: {} });
    await expect(cmdRentAHuman(['job', 'review', ACCOUNT, 'rahjob_1', 'sub_1', '--action', 'reject'])).rejects.toThrow(/--response is required/);
    await expect(cmdRentAHuman(['job', 'review', ACCOUNT, 'rahjob_1', 'sub_1', '--action', 'approve', '--bonus-decisions', '{}'])).rejects.toThrow(/JSON array/);
  });

  it('pays a worker only with the acknowledgement that it is final', async () => {
    await expect(cmdRentAHuman(['job', 'pay', ACCOUNT, 'rahjob_1'])).rejects.toThrow(/--acknowledge-release/);
    expect(api).not.toHaveBeenCalled();
    await cmdRentAHuman(['job', 'pay', ACCOUNT, 'rahjob_1', '--acknowledge-release', '--application', 'app_1', '--passport-stdin']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/pay`, { body: { acknowledge_release: true, application_id: 'app_1' }, headers: PASSPORT });
  });

  it('cancels and returns unused money in two steps: no token or quote id previews, the given one confirms', async () => {
    await cmdRentAHuman(['job', 'cancel', ACCOUNT, 'rahjob_1']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/cancel`, { body: {}, headers: {} });
    await cmdRentAHuman(['job', 'cancel', ACCOUNT, 'rahjob_1', '--confirmation-token', 'tok_1']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/cancel`, { body: { confirmation_token: 'tok_1' }, headers: {} });
    await cmdRentAHuman(['job', 'unused-funds', ACCOUNT, 'rahjob_1']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/unused-funds`, { body: {}, headers: {} });
    await cmdRentAHuman(['job', 'unused-funds', ACCOUNT, 'rahjob_1', '--quote-id', 'q_1']);
    expect(api).toHaveBeenLastCalledWith('POST', `${JOB}/unused-funds`, { body: { quote_id: 'q_1' }, headers: {} });
  });

  it('never reads a Passport from argv, refuses extra arguments, reads the connection and refuses the removed join and fund commands', async () => {
    await expect(cmdRentAHuman(['job', 'list', ACCOUNT, '--passport', 'secret'])).rejects.toThrow(/must not be placed in argv/);
    await expect(cmdRentAHuman(['job', 'list', ACCOUNT, '--surprise'])).rejects.toThrow(/unexpected argument/);
    await expect(cmdRentAHuman(['job', 'wat', ACCOUNT])).rejects.toThrow(/rentahuman job takes/);
    await expect(cmdRentAHuman(['job'])).rejects.toThrow(/rentahuman job takes/);
    expect(api).not.toHaveBeenCalled();
    await cmdRentAHuman(['get', ACCOUNT]);
    expect(api).toHaveBeenLastCalledWith('GET', BASE, { headers: {} });
    for (const removed of ['join', 'join-complete', 'fund', 'fund-complete', 'wat']) await expect(cmdRentAHuman([removed, ACCOUNT])).rejects.toThrow(/rentahuman takes job or get/);
  });
});

describe('service tools and service call', () => {
  const listAnswer = { status: 200, headers: {}, body: { jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'send_message' }] } } };
  // The account's connection list gives each connection's effective mcp_url: where the call goes.
  const CONNECTIONS = [
    { id: 'scon_1', provider: 'rentahuman', status: 'active', mcp_url: 'https://rentahuman.ai/api/mcp' },
    { id: 'scon_2', provider: 'custom_acme_tools', status: 'active', mcp_url: 'https://mcp.acme.example/rpc' },
    { id: 'scon_3', provider: 'slack', status: 'active', mcp_url: null },
  ];

  it("send a tools/list to the service's own endpoint through the proxy as the agent, with an operation id, and print it as untrusted", async () => {
    vi.mocked(api).mockResolvedValueOnce(CONNECTIONS).mockResolvedValueOnce(listAnswer);
    await cmdServiceMcp(['tools', 'rentahuman', '--passport-stdin']);
    expect(vi.mocked(api).mock.calls[0]).toEqual(['GET', '/v1/services/connected']);
    const [method, path, options] = vi.mocked(api).mock.calls[1]!;
    expect([method, path]).toEqual(['POST', '/v1/proxy']);
    expect(options?.body).toMatchObject({ service: 'rentahuman', url: 'https://rentahuman.ai/api/mcp', method: 'POST', body: { method: 'tools/list' } });
    expect(options?.headers?.['X-Passport-Token']).toBe('passport-from-stdin');
    expect(options?.headers?.['X-STACK-Authority-Request-Id']).toMatch(/^[A-Za-z0-9_-]{22,256}$/);
    expect(printJson).toHaveBeenCalledWith({ service: 'rentahuman', tools: [{ name: 'send_message' }], untrusted: true });
  });

  it('work for any connected service that carries an mcp_url: the call goes to that address', async () => {
    vi.mocked(api).mockResolvedValueOnce(CONNECTIONS).mockResolvedValueOnce(listAnswer);
    await cmdServiceMcp(['tools', 'custom_acme_tools', '--passport-stdin']);
    expect(vi.mocked(api).mock.calls[1]![2]?.body).toMatchObject({ service: 'custom_acme_tools', url: 'https://mcp.acme.example/rpc', method: 'POST', body: { method: 'tools/list' } });
  });

  it('call a tool with its JSON arguments and a given operation id, so an exact repeat is one operation', async () => {
    vi.mocked(api).mockResolvedValueOnce(CONNECTIONS).mockResolvedValueOnce({ status: 200, headers: {}, body: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'sent' }] } } });
    const id = 'r'.repeat(32);
    await cmdServiceMcp(['call', 'rentahuman', 'send_message', '--args', '{"conversationId":"cnv_1","content":"Thursday."}', '--request-id', id, '--passport-stdin']);
    const options = vi.mocked(api).mock.calls[1]![2];
    expect(options?.body).toMatchObject({ body: { method: 'tools/call', params: { name: 'send_message', arguments: { conversationId: 'cnv_1', content: 'Thursday.' } } } });
    expect(options?.headers?.['X-STACK-Authority-Request-Id']).toBe(id);
    expect(printJson).toHaveBeenCalledWith(expect.objectContaining({ tool: 'send_message', is_error: false, untrusted: true }));
  });

  it('refuse a service with no MCP address, bad arguments and a call with no Passport, before anything is sent through the proxy', async () => {
    vi.mocked(api).mockResolvedValueOnce(CONNECTIONS);
    await expect(cmdServiceMcp(['tools', 'slack', '--passport-stdin'])).rejects.toThrow(/no MCP address/);
    await expect(cmdServiceMcp(['call', 'rentahuman', 'send_message', '--args', '[1]', '--passport-stdin'])).rejects.toThrow(/one JSON object/);
    await expect(cmdServiceMcp(['tools', 'rentahuman'])).rejects.toThrow(/--passport-stdin/);
    await expect(cmdServiceMcp(['wat'])).rejects.toThrow(/service takes/);
    expect(vi.mocked(api).mock.calls.map((c) => c[1])).toEqual(['/v1/services/connected']);
  });

  it('with --connection picks the endpoint of that connection and sends the selector to the proxy; several addresses and no selector refuse', async () => {
    const TWO = [
      { id: 'scon_a', name: 'Work', provider: 'acme', status: 'active', mcp_url: 'https://a.example/mcp' },
      { id: 'scon_b', name: 'Personal', provider: 'acme', status: 'active', mcp_url: 'https://b.example/mcp' },
    ];
    vi.mocked(api).mockResolvedValueOnce(TWO).mockResolvedValueOnce(listAnswer);
    await cmdServiceMcp(['tools', 'acme', '--connection', 'personal', '--passport-stdin']);
    expect(vi.mocked(api).mock.calls[1]![2]?.body).toMatchObject({ service: 'acme', url: 'https://b.example/mcp', connection: 'personal' });
    vi.mocked(api).mockClear();
    vi.mocked(api).mockResolvedValueOnce(TWO);
    await expect(cmdServiceMcp(['tools', 'acme', '--passport-stdin'])).rejects.toThrow(/Work, Personal/);
    expect(vi.mocked(api)).toHaveBeenCalledTimes(1);
  });
});
