import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import {
  USER_AGENT_CHARS,
  cleanUserAgent,
  clientHostOf,
  listedToolCountOf,
  rpcErrorCodeOf,
  rpcSummaryOf,
  sessionHashOf,
} from './request-log.js';
import { DIRECTORY_RESOURCE, boundAuthContextResponse, closeServers, initializeBody, startServer } from '../serve.test-support.js';

afterEach(closeServers);

const TOKEN = 'directory-token-SECRET-BEARER-VALUE';
const CLIENT_ID = 'https://chatgpt.com/oauth/client-metadata.json';
const ARGUMENT_SECRET = 'ARGUMENT-SECRET-VALUE-12345';
const PREFIX = 'MCP directory request ';

interface Captured { lines: string[]; all: string[] }

async function startLogged() {
  const captured: Captured = { lines: [], all: [] };
  const sink = (line: string) => {
    captured.all.push(line);
    if (line.startsWith(PREFIX)) captured.lines.push(line);
  };
  const started = await startServer({
    apiUrl: 'https://api.test',
    mcpResource: 'https://mcp.test/mcp',
    oauthEnabled: true,
    fetchImpl: async () => boundAuthContextResponse(DIRECTORY_RESOURCE, CLIENT_ID),
    logger: { error: sink, warn: sink, info: sink },
  });
  return { ...started, captured };
}

async function lineCount(captured: Captured, count: number): Promise<Array<Record<string, unknown>>> {
  for (let attempt = 0; attempt < 100 && captured.lines.length < count; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(captured.lines.length, count, captured.lines.join('\n'));
  return captured.lines.map((line) => JSON.parse(line.slice(PREFIX.length)) as Record<string, unknown>);
}

function post(baseUrl: string, path: string, bearer: string | undefined, body: unknown, headers: Record<string, string> = {}) {
  return fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

describe('the pieces of a request line', () => {
  it('reads the methods and the name of a called tool, and nothing of its arguments', () => {
    assert.deepEqual(
      rpcSummaryOf({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'stack_list_agents', arguments: { secret: ARGUMENT_SECRET } } }),
      { methods: ['tools/call'], tool: 'stack_list_agents' },
    );
    assert.deepEqual(rpcSummaryOf([{ method: 'initialize' }, { method: 'tools/list' }, { method: 'tools/list' }]), { methods: ['initialize', 'tools/list'], tool: null });
    assert.deepEqual(rpcSummaryOf({ method: 'tools/call', params: { name: `bad name ${ARGUMENT_SECRET}` } }), { methods: ['tools/call'], tool: 'invalid' });
    assert.deepEqual(rpcSummaryOf({ method: 'a b\nc' }), { methods: ['invalid'], tool: null });
    assert.deepEqual(rpcSummaryOf('not a message'), { methods: null, tool: null });
  });

  it('keeps the host of a client id that is a URL, and none of an id that is not', () => {
    assert.equal(clientHostOf(CLIENT_ID), 'chatgpt.com');
    assert.equal(clientHostOf('mcpc_registered_client_1'), null);
    assert.equal(clientHostOf('http://chatgpt.com/x'), null);
    assert.equal(clientHostOf(undefined), null);
  });

  it('hashes a session id instead of repeating it', () => {
    const id = 'machine.5b2b4c9e-2f55-4a6f-9a1d-0a3f0a3f0a3f';
    const hashed = sessionHashOf(id);
    assert.match(hashed ?? '', /^[0-9a-f]{12}$/);
    assert.ok(!id.includes(hashed!));
    assert.equal(sessionHashOf(undefined), null);
  });

  it('cuts a user agent short and drops what is not printable ASCII', () => {
    const cleaned = cleanUserAgent(`Scanner/1.0\r\n${'x'.repeat(200)}\u0000`);
    assert.equal(cleaned.length, USER_AGENT_CHARS);
    assert.ok([...cleaned].every((character) => character >= ' ' && character <= '~'));
    assert.equal(cleanUserAgent(undefined), '');
  });

  it('reads an error code and a tool count from a JSON or an event-stream answer', () => {
    assert.equal(rpcErrorCodeOf('{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"Method not found"}}'), -32601);
    assert.equal(rpcErrorCodeOf('event: message\ndata: {"jsonrpc":"2.0","id":3,"error":{"code":-32001,"message":"x"}}\n\n'), -32001);
    assert.equal(rpcErrorCodeOf('{"result":{"content":[]},"jsonrpc":"2.0","id":3}'), null);
    assert.equal(listedToolCountOf('{"result":{"tools":[{"name":"a"},{"name":"b"}]},"jsonrpc":"2.0","id":2}'), 2);
    assert.equal(listedToolCountOf('event: message\ndata: {"result":{"tools":[{"name":"a"}]},"jsonrpc":"2.0","id":2}\n\n'), 1);
    assert.equal(listedToolCountOf('not json'), null);
  });
});

describe('the line written for each request on /directory', () => {
  it('describes an initialize, a tool list and a tool call, and holds no argument, token, address or session id', async () => {
    const { baseUrl, captured } = await startLogged();
    const initialized = await post(baseUrl, '/directory', TOKEN, initializeBody());
    assert.equal(initialized.status, 200);
    const sessionId = initialized.headers.get('mcp-session-id');
    assert.ok(sessionId);
    await initialized.text();

    const listed = await post(baseUrl, '/directory', TOKEN, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, { 'Mcp-Session-Id': sessionId });
    const listedBody = await listed.json() as { result: { tools: unknown[] } };
    assert.ok(listedBody.result.tools.length > 0);

    const called = await post(baseUrl, '/directory', TOKEN, {
      jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'stack_no_such_tool', arguments: { secret: ARGUMENT_SECRET } },
    }, { 'Mcp-Session-Id': sessionId });
    await called.text();

    const [init, list, call] = await lineCount(captured, 3);
    for (const line of [init, list, call]) {
      assert.deepEqual(Object.keys(line).filter((key) => ['user_agent', 'suppressed'].includes(key)), []);
      assert.match(String(line['time']), /^\d{4}-\d{2}-\d{2}T/);
      assert.equal(line['http'], 'POST');
      assert.equal(line['client'], 'chatgpt');
      assert.equal(line['client_host'], 'chatgpt.com');
      assert.equal(typeof line['bytes'], 'number');
      assert.ok((line['bytes'] as number) > 0);
      assert.equal(typeof line['ms'], 'number');
    }
    assert.deepEqual(init['rpc'], ['initialize']);
    assert.equal(init['status'], 200);
    assert.equal(init['session'], sessionHashOf(sessionId));
    assert.deepEqual(list['rpc'], ['tools/list']);
    assert.equal(list['tools'], listedBody.result.tools.length);
    assert.equal(list['session'], sessionHashOf(sessionId));
    assert.deepEqual(call['rpc'], ['tools/call']);
    assert.equal(call['tool'], 'stack_no_such_tool');
    assert.ok(!('tools' in call));

    const everything = captured.all.join('\n');
    for (const forbidden of [ARGUMENT_SECRET, TOKEN, 'SECRET-BEARER', sessionId, '127.0.0.1', 'Bearer', 'Authorization']) {
      assert.ok(!everything.includes(forbidden), `a line holds ${forbidden}`);
    }
  });

  it('writes the 401 of an unauthenticated attempt with the first 80 characters of its user agent, and no address', async () => {
    const { baseUrl, captured } = await startLogged();
    const agent = `ScannerBot/9.9 ${'a'.repeat(200)}`;
    const refused = await post(baseUrl, '/directory', undefined, initializeBody(), { 'User-Agent': agent });
    assert.equal(refused.status, 401);
    await refused.text();
    const [line] = await lineCount(captured, 1);
    assert.equal(line!['status'], 401);
    assert.equal(line!['client'], 'none');
    assert.equal(line!['client_host'], null);
    assert.equal(line!['session'], null);
    assert.equal(line!['user_agent'], agent.slice(0, USER_AGENT_CHARS));
    assert.ok(!captured.all.join('\n').includes('127.0.0.1'));
  });

  it('writes the JSON-RPC error code of an answer that is an error', async () => {
    const { baseUrl, captured } = await startLogged();
    const initialized = await post(baseUrl, '/directory', TOKEN, initializeBody());
    const sessionId = initialized.headers.get('mcp-session-id')!;
    await initialized.text();
    const unknown = await post(baseUrl, '/directory', TOKEN, { jsonrpc: '2.0', id: 4, method: 'no/such/method', params: {} }, { 'Mcp-Session-Id': sessionId });
    await unknown.text();
    const lines = await lineCount(captured, 2);
    assert.deepEqual(lines[1]!['rpc'], ['no/such/method']);
    assert.equal(lines[1]!['rpc_error'], -32601);
    assert.equal(lines[0]!['rpc_error'], null);
  });

  it('is not written for a request on /mcp, and the lines of refused requests are limited per window', async () => {
    const { baseUrl, captured } = await startLogged();
    const standard = await post(baseUrl, '/mcp', undefined, initializeBody());
    await standard.text();
    for (let i = 0; i < 40; i += 1) await (await post(baseUrl, '/directory', undefined, initializeBody())).text();
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(captured.lines.length, 30, 'the refused lines stop at the window limit, and /mcp wrote none');
  });
});
