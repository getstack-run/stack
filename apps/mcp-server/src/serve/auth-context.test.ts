import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { resolveAuthContext } from './auth-context.js';

const VALID = { principal: { type: 'operator', id: 'op_1' }, is_platform_staff: false };
const ok = () => new Response(JSON.stringify(VALID), { status: 200 });

function script(steps: Array<() => Response | Promise<Response>>) {
  let calls = 0;
  const fetchImpl = (async () => {
    const step = steps[Math.min(calls, steps.length - 1)]!;
    calls += 1;
    return step();
  }) as unknown as typeof fetch;
  return { fetchImpl, calls: () => calls };
}

function logs() {
  const lines: string[] = [];
  return { lines, logger: { error: (m: string) => lines.push(`error ${m}`), warn: (m: string) => lines.push(`warn ${m}`) } };
}

const run = (fetchImpl: typeof fetch, logger?: ReturnType<typeof logs>['logger']) =>
  resolveAuthContext('https://api.test', 'bearer-secret', fetchImpl, 50, undefined, { retryDelayMs: 1, ...(logger ? { logger } : {}) });

describe('resolveAuthContext retry', () => {
  it('never asks a slow API twice: a timeout is answered 503 after one request', async () => {
    const { lines, logger } = logs();
    const s = script([() => { throw new DOMException('timed out', 'TimeoutError'); }, ok]);
    assert.deepEqual(await run(s.fetchImpl, logger), { status: 'unavailable', retryAfterSeconds: 5 });
    assert.equal(s.calls(), 1);
    assert.deepEqual(lines, ['error MCP auth check failed: timeout']);
  });

  it('never asks a failing API twice: a 500 or a 504 is answered 503 after one request', async () => {
    for (const status of [500, 504]) {
      const { lines, logger } = logs();
      const s = script([() => new Response(null, { status }), ok]);
      assert.deepEqual(await run(s.fetchImpl, logger), { status: 'unavailable', retryAfterSeconds: 5 }, String(status));
      assert.equal(s.calls(), 1, String(status));
      assert.deepEqual(lines, ['error MCP auth check failed: upstream_error'], String(status));
      assert.ok(!lines.join('').includes('bearer-secret'));
    }
  });

  it('asks once more after a 502 or 503 from the proxy (an API machine restarting in a rolling deploy), and no more', async () => {
    for (const status of [502, 503]) {
      const { lines, logger } = logs();
      const recovers = script([() => new Response(null, { status }), ok]);
      assert.equal((await run(recovers.fetchImpl, logger)).status, 'valid', String(status));
      assert.equal(recovers.calls(), 2, String(status));
      assert.deepEqual(lines, [`warn MCP auth check recovered on retry: ${status === 503 ? 'upstream_unavailable' : 'upstream_error'}`], String(status));
      const stays = script([() => new Response(null, { status })]);
      assert.deepEqual(await run(stays.fetchImpl), { status: 'unavailable', retryAfterSeconds: 5 }, String(status));
      assert.equal(stays.calls(), 2, String(status));
    }
  });

  it('does not ask again when a 502 or 503 names a wait longer than two seconds, in the header or the body', async () => {
    const header = script([() => new Response(null, { status: 502, headers: { 'Retry-After': '3' } }), ok]);
    assert.deepEqual(await run(header.fetchImpl), { status: 'unavailable', retryAfterSeconds: 3 });
    assert.equal(header.calls(), 1);
    const body = script([() => new Response(JSON.stringify({ error: { details: { retry_after_seconds: 30 } } }), { status: 503 }), ok]);
    assert.deepEqual(await run(body.fetchImpl), { status: 'unavailable', retryAfterSeconds: 30 });
    assert.equal(body.calls(), 1);
    const short = script([() => new Response(null, { status: 503, headers: { 'Retry-After': '1' } }), ok]);
    assert.equal((await run(short.fetchImpl)).status, 'valid');
    assert.equal(short.calls(), 2);
  });

  it('tries once more only when the connection broke before any answer, and logs a fixed code', async () => {
    const { lines, logger } = logs();
    const a = script([() => { throw new TypeError('fetch failed'); }, ok]);
    assert.equal((await run(a.fetchImpl, logger)).status, 'valid');
    assert.equal(a.calls(), 2);
    assert.deepEqual(lines, ['warn MCP auth check recovered on retry: network']);
    const b = script([() => { throw new TypeError('fetch failed'); }]);
    assert.deepEqual(await run(b.fetchImpl, logger), { status: 'unavailable', retryAfterSeconds: 5 });
    assert.equal(b.calls(), 2);
    assert.deepEqual(lines.slice(1), ['error MCP auth check failed: network after retry']);
  });

  it('logs a wait the API named once, never the bearer', async () => {
    const { lines, logger } = logs();
    const s = script([() => new Response(null, { status: 503, headers: { 'Retry-After': '17' } })]);
    assert.deepEqual(await run(s.fetchImpl, logger), { status: 'unavailable', retryAfterSeconds: 17 });
    assert.equal(s.calls(), 1);
    assert.deepEqual(lines, ['error MCP auth check failed: upstream_unavailable']);
  });

  it('never retries a refused credential or a missing subscription', async () => {
    const a = script([() => new Response(null, { status: 401 })]);
    assert.equal((await run(a.fetchImpl)).status, 'invalid');
    assert.equal(a.calls(), 1);
    const b = script([() => new Response(JSON.stringify({ error: { code: 'PLATFORM_SUBSCRIPTION_REQUIRED' } }), { status: 402 })]);
    assert.equal((await run(b.fetchImpl)).status, 'subscription_required');
    assert.equal(b.calls(), 1);
  });
});

describe('resolveAuthContext rate limit', () => {
  it('reports the API 429 as a rate limit with the wait the API named, never as an outage, and does not retry it', async () => {
    const s = script([() => new Response(JSON.stringify({ error: { code: 'RATE_LIMITED' } }), { status: 429, headers: { 'Retry-After': '42' } })]);
    assert.deepEqual(await run(s.fetchImpl), { status: 'rate_limited', retryAfterSeconds: 42 });
    assert.equal(s.calls(), 1);
  });

  it('uses the default wait when the 429 names none', async () => {
    const s = script([() => new Response(null, { status: 429 })]);
    assert.deepEqual(await run(s.fetchImpl), { status: 'rate_limited', retryAfterSeconds: 5 });
  });
});
