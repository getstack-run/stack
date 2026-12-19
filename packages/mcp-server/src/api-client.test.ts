import { afterEach, describe, expect, it, vi } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createApiClient } from './api-client.js';
import { createStackMcpServer } from './index.js';

const BASE = 'http://api.test';

function respond(body: string | null, init: ResponseInit) {
  vi.stubGlobal('fetch', vi.fn().mockImplementation(async () => new Response(body, init)));
}

async function connectedClient(): Promise<Client> {
  const server = createStackMcpServer(BASE, 'sk_test_unused');
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'api-client', version: '0.0.0' });
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

afterEach(() => vi.unstubAllGlobals());

describe('api() response handling', () => {
  it('sends the Bearer token, JSON content type and body, and returns the parsed JSON', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response('{"id":"agt_1"}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const { api } = createApiClient(BASE, 'sk_test_key');

    await expect(api('POST', '/v1/agents', { name: 'a' }, { 'X-Extra': '1' })).resolves.toEqual({ id: 'agt_1' });
    expect(fetchMock).toHaveBeenCalledWith(`${BASE}/v1/agents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer sk_test_key', 'X-Extra': '1' },
      body: '{"name":"a"}',
    });
  });

  it('reads a bearer given as a function on every call, so a session can move to a renewed Passport', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    let bearer = 'passport_one';
    const { api } = createApiClient(BASE, () => bearer);

    await api('GET', '/v1/agents');
    bearer = 'passport_two';
    await api('GET', '/v1/agents');

    const sent = fetchMock.mock.calls.map(([, init]) => (init as RequestInit & { headers: Record<string, string> }).headers.Authorization);
    expect(sent).toEqual(['Bearer passport_one', 'Bearer passport_two']);
  });

  it('treats a 204 with no body as a success, not a parse error', async () => {
    respond(null, { status: 204 });
    const { api } = createApiClient(BASE, 'sk_test_key');
    await expect(api('DELETE', '/v1/agents/agt_1')).resolves.toEqual({ ok: true, status: 204 });
  });

  it('treats a 200 with an empty body as a success', async () => {
    respond('', { status: 200 });
    const { api } = createApiClient(BASE, 'sk_test_key');
    await expect(api('POST', '/v1/agents/agt_1/revoke')).resolves.toEqual({ ok: true, status: 200 });
  });

  it('turns a 2xx body that is not JSON into a structured error, never a SyntaxError', async () => {
    respond('<html>gateway</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    const { api } = createApiClient(BASE, 'sk_test_key');
    const error = await api('GET', '/v1/agents').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toBeInstanceOf(SyntaxError);
    expect(JSON.parse((error as Error).message)).toEqual({
      code: 'API_RESPONSE_NOT_JSON',
      message: 'The STACK API answered HTTP 200 with a body that is not JSON (text/html).',
      status: 200,
    });
  });

  it('reports the status when an error response is not JSON', async () => {
    respond('<html>bad gateway</html>', { status: 502, headers: { 'content-type': 'text/html' } });
    const { api } = createApiClient(BASE, 'sk_test_key');
    await expect(api('GET', '/v1/agents')).rejects.toThrow('API error: 502');
  });

  it('reports the status when an error response has no body', async () => {
    respond(null, { status: 502 });
    const { api } = createApiClient(BASE, 'sk_test_key');
    await expect(api('GET', '/v1/agents')).rejects.toThrow('API error: 502');
  });

  it('reports the status when an error body is JSON without an error object', async () => {
    for (const body of ['null', '[]', '"oops"', '{}']) {
      respond(body, { status: 500 });
      const { api } = createApiClient(BASE, 'sk_test_key');
      await expect(api('GET', '/v1/agents'), body).rejects.toThrow('API error: 500');
    }
  });

  it('keeps the API error message when the error body carries one', async () => {
    respond('{"error":{"message":"agent not found","code":"NOT_FOUND"}}', { status: 404 });
    const { api } = createApiClient(BASE, 'sk_test_key');
    await expect(api('GET', '/v1/agents/agt_x')).rejects.toThrow('agent not found');
  });

  it('rethrows a governance step-up with the approval id and url', async () => {
    respond(
      '{"error":{"code":"GOVERNANCE_APPROVAL_REQUIRED","message":"needs approval","details":{"approval_id":"gvr_1","approval_url":"https://getstack.run/approve/gvr_1"}}}',
      { status: 403 },
    );
    const { api } = createApiClient(BASE, 'sk_test_key');
    const error = await api('POST', '/v1/agents/register', {}).catch((e: unknown) => e);
    expect(JSON.parse((error as Error).message)).toEqual({
      code: 'GOVERNANCE_APPROVAL_REQUIRED',
      message: 'needs approval',
      approval_id: 'gvr_1',
      approval_url: 'https://getstack.run/approve/gvr_1',
      next_step: expect.stringContaining('governance_approval_id'),
    });
  });

  it('says what to do next with a governance step-up: the link to the person, then the same call with governance_approval_id', async () => {
    respond(
      '{"error":{"code":"GOVERNANCE_APPROVAL_REQUIRED","message":"needs approval","details":{"approval_id":"gvr_1","approval_url":"https://getstack.run/approve/gvr_1"}}}',
      { status: 403 },
    );
    const { api } = createApiClient(BASE, 'sk_test_key');
    const error = await api('POST', '/v1/agents/agt_1/unblock', {}).catch((e: unknown) => e);
    const next = (JSON.parse((error as Error).message) as { next_step: string }).next_step;
    expect(next).toContain('approval_url');
    expect(next).toContain('governance_approval_id set to gvr_1');
  });

  it('reads an answer in the flat OAuth shape, so a missing scope is not a bare 403', async () => {
    respond('{"error":"insufficient_scope","error_description":"This access token does not carry the required admin scope.","scope":"admin"}', { status: 403 });
    const { api } = createApiClient(BASE, 'sk_test_key');
    await expect(api('GET', '/v1/admin/repo/state')).rejects.toThrow(/required admin scope\. Sign in again and grant the admin scope/);
  });

  it('names what was refused when a 403 gives no reason, without the query', async () => {
    respond('', { status: 403 });
    const { api } = createApiClient(BASE, 'sk_test_key');
    await expect(api('GET', '/v1/admin/repo/state?x=secret')).rejects.toThrow('STACK refused GET /v1/admin/repo/state and gave no reason');
    respond('', { status: 403 });
    const error = await api('GET', '/v1/admin/repo/state?x=secret').catch((e: unknown) => e);
    expect((error as Error).message).not.toContain('secret');
  });

  it.each(['PENDING', 'REJECTED', 'EXPIRED'])('rethrows a retry whose approval is %s with its typed code', async (state) => {
    respond(
      `{"error":{"code":"GOVERNANCE_APPROVAL_${state}","message":"cannot use it","details":{"approval_id":"gvr_1","status":"${state.toLowerCase()}"}}}`,
      { status: 403 },
    );
    const { api } = createApiClient(BASE, 'sk_test_key');
    const error = await api('POST', '/v1/agents/register', {}).catch((e: unknown) => e);
    expect(JSON.parse((error as Error).message)).toEqual({
      code: `GOVERNANCE_APPROVAL_${state}`,
      message: 'cannot use it',
      approval_id: 'gvr_1',
      next_step: expect.any(String),
    });
  });
});

describe('the forwarded-client header', () => {
  const sentHeaders = (fetchMock: ReturnType<typeof vi.fn>, call: number) =>
    (fetchMock.mock.calls[call]![1] as { headers: Record<string, string> }).headers;

  it('is asked for on every call, so each one is signed anew, and the bearer is not touched', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    let issued = 0;
    const { api } = createApiClient(BASE, 'sk_test_key', { forwardedClient: () => `value-${++issued}` });
    await api('GET', '/v1/a');
    await api('GET', '/v1/b');
    expect(sentHeaders(fetchMock, 0)['x-stack-forwarded-client']).toBe('value-1');
    expect(sentHeaders(fetchMock, 1)['x-stack-forwarded-client']).toBe('value-2');
    expect(sentHeaders(fetchMock, 0)['Authorization']).toBe('Bearer sk_test_key');
  });

  it('is left out when the hook has no value, and when there is no hook', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    await createApiClient(BASE, 'sk_test_key', { forwardedClient: () => undefined }).api('GET', '/v1/a');
    await createApiClient(BASE, 'sk_test_key').api('GET', '/v1/b');
    expect(sentHeaders(fetchMock, 0)).not.toHaveProperty('x-stack-forwarded-client');
    expect(sentHeaders(fetchMock, 1)).not.toHaveProperty('x-stack-forwarded-client');
  });

  it('leaves a call-made-as-an-agent bearer override as it is', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const { api } = createApiClient(BASE, 'sk_test_key', { forwardedClient: () => 'value' });
    await api('GET', '/v1/a', undefined, { Authorization: 'Bearer agent-passport' });
    expect(sentHeaders(fetchMock, 0)['Authorization']).toBe('Bearer agent-passport');
    expect(sentHeaders(fetchMock, 0)['x-stack-forwarded-client']).toBe('value');
  });
});

describe('tools over an empty or non-JSON API response', () => {
  it('returns the success result for a tool whose call answers 204', async () => {
    respond(null, { status: 204 });
    const client = await connectedClient();
    const result = await client.callTool({ name: 'stack_revoke_passport', arguments: { jti: 'jti_1' } });
    expect(result.isError).not.toBe(true);
    expect(result.content).toEqual([{ type: 'text', text: JSON.stringify({ ok: true, status: 204 }) }]);
    await client.close();
  });

  it('returns a tool error, not a crash, when the API answers HTML', async () => {
    respond('<html>maintenance</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    const client = await connectedClient();
    const result = await client.callTool({ name: 'stack_list_agents', arguments: {} });
    expect(result.isError).toBe(true);
    expect(result.content).toEqual([
      expect.objectContaining({ type: 'text', text: expect.stringContaining('API_RESPONSE_NOT_JSON') }),
    ]);
    await client.close();
  });

});

describe("a call the customer's controls hold for a person", () => {
  const held = {
    error: {
      code: 'CONTROL_DENIED',
      message: 'Your controls hold this kind of action (email.send) for a person to approve.',
      details: { decision_id: 'cdec_1', reason_code: 'review_required', retry: { ref: 'cref_held_1234' } },
    },
  };

  it('hands the model the ref to ask again with, so control_ref can be sent once the owner approved', async () => {
    respond(JSON.stringify(held), { status: 403, headers: { 'content-type': 'application/json' } });
    const client = await connectedClient();
    const result = await client.callTool({ name: 'stack_revoke_passport', arguments: { jti: 'jti_1' } });
    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ text: string }>)[0]!.text;
    expect(text).toContain('cref_held_1234');
    const body = JSON.parse(text) as Record<string, unknown>;
    expect(body['code']).toBe('CONTROL_DENIED');
    expect(body['reason_code']).toBe('review_required');
    expect(body['retry']).toEqual({ ref: 'cref_held_1234' });
    expect(String(body['next_step'])).toContain('control_ref');
    await client.close();
  });

  it('hands the model the approval link of a held action, so the person can be given where to decide', async () => {
    const link = 'https://getstack.run/approve/gvr_held_1';
    const withLink = { error: { ...held.error, details: { ...held.error.details, approval_id: 'gvr_held_1', approval_url: link } } };
    respond(JSON.stringify(withLink), { status: 403, headers: { 'content-type': 'application/json' } });
    const client = await connectedClient();
    const result = await client.callTool({ name: 'stack_revoke_passport', arguments: { jti: 'jti_1' } });
    const body = JSON.parse((result.content as Array<{ text: string }>)[0]!.text) as Record<string, unknown>;
    expect(body['approval_url']).toBe(link);
    expect(body['approval_id']).toBe('gvr_held_1');
    expect(String(body['next_step'])).toContain('approval_url');
    expect(String(body['next_step'])).toContain('control_ref');
    await client.close();
  });

  it("keeps a plain refusal as the API's own words, with no retry it does not have", async () => {
    const denied = { error: { code: 'CONTROL_DENIED', message: 'Your controls refuse email to this address.', details: { decision_id: 'cdec_2', reason_code: 'recipient_not_allowed' } } };
    respond(JSON.stringify(denied), { status: 403, headers: { 'content-type': 'application/json' } });
    const client = await connectedClient();
    const result = await client.callTool({ name: 'stack_revoke_passport', arguments: { jti: 'jti_1' } });
    expect((result.content as Array<{ text: string }>)[0]!.text).toContain('Your controls refuse email to this address.');
    expect((result.content as Array<{ text: string }>)[0]!.text).not.toContain('control_ref');
    await client.close();
  });
});

describe('a password the owner has to type themselves', () => {
  const MESSAGE = "A password is never typed through a tool in this chat. The owner can type it themselves on the browser's computer: open the control link, type it there, then carry on.";
  const control = { url: 'https://getstack.run/watch/tok_owner_only', expires_at: '2026-12-01T12:00:00.000Z', mode: 'control' };
  const refusal = (details: Record<string, unknown>, message = MESSAGE) => JSON.stringify({ error: { code: 'BROWSER_PASSWORD_REFUSED', message, details } });
  const call = async () => {
    const client = await connectedClient();
    const result = await client.callTool({ name: 'stack_revoke_passport', arguments: { jti: 'jti_1' } });
    await client.close();
    return result;
  };

  it('hands the chat the control link, its expiry and its mode, which the message points at', async () => {
    respond(refusal({ control }), { status: 403, headers: { 'content-type': 'application/json' } });
    const result = await call();
    expect(result.isError).toBe(true);
    const body = JSON.parse((result.content as Array<{ text: string }>)[0]!.text) as Record<string, unknown>;
    expect(body['code']).toBe('BROWSER_PASSWORD_REFUSED');
    expect(body['message']).toBe(MESSAGE);
    expect(body['control']).toEqual(control);
    expect(String(body['next_step'])).toContain('control.url');
    expect(String(body['next_step'])).toContain('owner');
    // Nothing else of the API's details rides along: the result holds the code, the words, the link and what to do.
    expect(Object.keys(body).sort()).toEqual(['code', 'control', 'message', 'next_step']);
  });

  it('says so plainly when no link could be made, and gives no link', async () => {
    const message = "A password is never typed through a tool in this chat. The owner has to type it themselves on the browser's computer, and STACK could not make a control link for it just now.";
    respond(refusal({ control: null, control_unavailable: 'CONTROL_DENIED' }, message), { status: 403, headers: { 'content-type': 'application/json' } });
    const result = await call();
    const body = JSON.parse((result.content as Array<{ text: string }>)[0]!.text) as Record<string, unknown>;
    expect(body['code']).toBe('BROWSER_PASSWORD_REFUSED');
    expect(body['control']).toBeUndefined();
    expect(JSON.stringify(body)).not.toContain('control.url');
    expect(String(body['next_step'])).toContain('no control link');
  });

  it('never passes on a link that is not one: a details.control of another shape adds nothing', async () => {
    respond(refusal({ control: { url: 'javascript:alert(1)', expires_at: 'x', mode: 'control', token: 'secret' } }), { status: 403, headers: { 'content-type': 'application/json' } });
    const result = await call();
    const text = (result.content as Array<{ text: string }>)[0]!.text;
    expect(text).not.toContain('javascript:');
    expect(text).not.toContain('secret');
  });

  it('keeps an error that was message-only message-only', async () => {
    respond(JSON.stringify({ error: { code: 'BROWSER_SITE_NOT_APPROVED', message: 'The page is on https://shop.example, which a person has not approved for this browser task.', details: { origin: 'https://shop.example', internal: 'x' } } }), { status: 403, headers: { 'content-type': 'application/json' } });
    const result = await call();
    expect((result.content as Array<{ text: string }>)[0]!.text).toBe('The page is on https://shop.example, which a person has not approved for this browser task.');
  });
});
