import { afterEach, describe, expect, it, vi } from 'vitest';
import { HttpClient } from './client.js';
import { RequestTimeoutError, StackError } from './errors.js';
import { DEFAULT_TIMEOUT_MS, LONG_REQUEST_TIMEOUT_MS, defaultTimeoutFor, withTimeout } from './timeout.js';
import { generateAgentWalletKey } from './wallet-key.js';
import { BASE_USDC_ADDRESS, payX402 } from './x402-pay.js';

interface Seen { url: string; signal: AbortSignal | undefined }

/** A server that never answers: the request ends only when its signal aborts it. */
function silentServer(): Seen[] {
  const seen: Seen[] = [];
  vi.stubGlobal('fetch', vi.fn((url: string, init: RequestInit = {}) => {
    const signal = init.signal ?? undefined;
    seen.push({ url, signal });
    return new Promise<Response>((_resolve, reject) => {
      signal?.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
    });
  }));
  return seen;
}

/** A server that answers at once. */
function quickServer(): Seen[] {
  const seen: Seen[] = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit = {}) => {
    seen.push({ url, signal: init.signal ?? undefined });
    return new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } });
  }));
  return seen;
}

const client = (timeoutMs?: number) =>
  new HttpClient({ apiKey: 'sk_test_example', baseUrl: 'https://api.example.test', ...(timeoutMs === undefined ? {} : { timeoutMs }) });

describe('the time limit of a request', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('is 30 s by default, and 10 minutes for the calls STACK holds open while it works', () => {
    expect(DEFAULT_TIMEOUT_MS).toBe(30_000);
    expect(defaultTimeoutFor('/v1/agents')).toBe(DEFAULT_TIMEOUT_MS);
    expect(defaultTimeoutFor('/v1/accounts/acct_1')).toBe(DEFAULT_TIMEOUT_MS);
    expect(defaultTimeoutFor('/v1/accounts/acct_1/calls/acall_1')).toBe(DEFAULT_TIMEOUT_MS);
    for (const held of [
      '/v1/llm/openai/chat/completions',
      '/v1/accounts/acct_1/calls',
      '/v1/accounts/acct_1/calls/acall_1/say',
      '/v1/accounts/acct_1/meetings/mtg_1/say',
      '/v1/accounts/acct_1/workspaces/exec',
      '/v1/accounts/acct_1/browser/sessions/bs_1/act',
      '/v1/accounts/acct_1/tools/run',
      '/v1/proxy',
    ]) expect(defaultTimeoutFor(held)).toBe(LONG_REQUEST_TIMEOUT_MS);
  });

  it('is applied to every request without being asked for', async () => {
    const seen = quickServer();
    const http = client();
    await http.get('/v1/agents');
    await http.post('/v1/agents', {});
    await http.put('/v1/agents/a', {});
    await http.patch('/v1/agents/a', {});
    await http.delete('/v1/agents/a');
    await http.getBytes('/v1/agents/a');
    await http.requestBytes('GET', '/v1/agents/a');
    await http.publicRequest('GET', '/v1/network/jwks.json');
    await http.getConditional('/v1/catalogue');
    expect(seen).toHaveLength(9);
    for (const call of seen) expect(call.signal).toBeInstanceOf(AbortSignal);
  });

  it('ends a request that gets no answer with a RequestTimeoutError naming the method and path, never the query', async () => {
    silentServer();
    const error = await client(40).get('/v1/agents', { name: 'secret-looking' }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(RequestTimeoutError);
    expect(error).toBeInstanceOf(StackError);
    expect(error).toMatchObject({ code: 'REQUEST_TIMEOUT', status: 0, method: 'GET', path: '/v1/agents', timeoutMs: 40 });
    expect((error as Error).message).toContain('GET /v1/agents');
    expect((error as Error).message).not.toContain('secret-looking');
  });

  it("takes the call's own limit over the client's", async () => {
    silentServer();
    const started = Date.now();
    await expect(client(60_000).post('/v1/agents', {}, { timeoutMs: 30 })).rejects.toMatchObject({ code: 'REQUEST_TIMEOUT', timeoutMs: 30 });
    expect(Date.now() - started).toBeLessThan(5_000);
    await expect(client(60_000).get('/v1/agents', undefined, { timeoutMs: 30 })).rejects.toMatchObject({ timeoutMs: 30 });
  });

  it('sets no limit at all when it is 0', async () => {
    const seen = quickServer();
    await client(0).get('/v1/agents');
    await client().get('/v1/agents', undefined, { timeoutMs: 0 });
    expect(seen.map((call) => call.signal)).toEqual([undefined, undefined]);
  });

  it('refuses a limit that is not a number of milliseconds', () => {
    expect(() => new HttpClient({ apiKey: 'k', timeoutMs: -1 })).toThrow(TypeError);
    expect(() => new HttpClient({ apiKey: 'k', timeoutMs: Number.NaN })).toThrow(TypeError);
  });

  it('runs for a stream only until its answer starts', async () => {
    let push: ((chunk: Uint8Array) => void) | undefined;
    let close: (() => void) | undefined;
    vi.stubGlobal('fetch', vi.fn(async () => new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        push = (chunk) => controller.enqueue(chunk);
        close = () => controller.close();
      },
    }), { status: 200 })));
    const stream = await client(20).postStream('/v1/agents', {});
    await new Promise((resolve) => setTimeout(resolve, 60));
    push?.(new TextEncoder().encode('late'));
    close?.();
    const text = await new Response(stream).text();
    expect(text).toBe('late');
  });

  it('passes on any other failure as it is', async () => {
    const boom = new Error('connection refused');
    await expect(withTimeout('GET', 'https://api.example.test/v1/x', 1_000, async () => { throw boom; })).rejects.toBe(boom);
  });
});

describe('the time limit of an x402 purchase', () => {
  const SELLER = 'https://seller.example/reports/42';
  const WALLET = { address: '0x1111111111111111111111111111111111111111', walletId: 'wal_1', appId: 'app_1' };
  const ask = Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: SELLER },
    accepts: [{
      scheme: 'exact', network: 'eip155:8453', amount: '250000', asset: BASE_USDC_ADDRESS, payTo: '0x5555555555555555555555555555555555555555',
      maxTimeoutSeconds: 60, extra: { name: 'USD Coin', version: '2' },
    }],
  }), 'utf8').toString('base64');
  const payment = { payment_id: 'wpay_1', signature: `0x${'ab'.repeat(65)}`, amount_atomic: '250000', amount_cents: 25 };

  it('says the payment was passed on when the paid request gets no answer', async () => {
    const fetchImpl = ((_url: string, init: RequestInit) => {
      const headers = init.headers as Record<string, string>;
      if (!headers['PAYMENT-SIGNATURE']) return Promise.resolve(new Response('{}', { status: 402, headers: { 'payment-required': ask } }));
      return new Promise<Response>((_resolve, reject) => init.signal?.addEventListener('abort', () => reject(new Error('aborted'))));
    }) as unknown as typeof fetch;
    const error = await payX402(SELLER, {
      key: generateAgentWalletKey(), wallet: WALLET, pay: async () => payment, fetch: fetchImpl, timeoutMs: 30,
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(RequestTimeoutError);
    expect(error).toMatchObject({ code: 'REQUEST_TIMEOUT', details: { paid: true, payment } });
  });

  it('ends an ask the seller never answers, before anything is paid', async () => {
    let paid = 0;
    const fetchImpl = ((_url: string, init: RequestInit) =>
      new Promise<Response>((_resolve, reject) => init.signal?.addEventListener('abort', () => reject(new Error('aborted'))))) as unknown as typeof fetch;
    await expect(payX402(SELLER, {
      key: generateAgentWalletKey(), wallet: WALLET, pay: async () => { paid += 1; return payment; }, fetch: fetchImpl, timeoutMs: 30,
    })).rejects.toBeInstanceOf(RequestTimeoutError);
    expect(paid).toBe(0);
  });
});
