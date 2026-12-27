import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { TokenSource, TokenSourceError } from './token-source.js';

// Every token here is invented. The folder stands in for ~/.stack.
let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'stack-token-test-'));
  writeFileSync(join(dir, 'credentials.json'), JSON.stringify({ client_id: 'client-1', refresh_token: 'refresh-A', scope: 'x' }));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

interface Call {
  refresh: string;
}
const keys: (string | null)[] = [];

function fakeServer(options: { expiresIn?: number; delayMs?: number; fail?: { status: number; error: string } } = {}): { fetchImpl: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetchImpl = (async (_url: unknown, init?: { body?: unknown }) => {
    const refresh = new URLSearchParams(String(init?.body)).get('refresh_token') ?? '';
    calls.push({ refresh });
    keys.push(new URLSearchParams(String(init?.body)).get('renewal_key'));
    if (options.delayMs) await new Promise((resolve) => setTimeout(resolve, options.delayMs));
    if (options.fail) return new Response(JSON.stringify({ error: options.fail.error }), { status: options.fail.status });
    const n = calls.length;
    return new Response(JSON.stringify({ access_token: `access-${n}`, refresh_token: `refresh-${String.fromCharCode(65 + n)}`, expires_in: options.expiresIn ?? 300 }), { status: 200 });
  }) as typeof fetch;
  return { fetchImpl, calls };
}

const source = (fetchImpl: typeof fetch, now: () => number = Date.now, env: Record<string, string | undefined> = {}) =>
  new TokenSource({ stackDir: dir, apiUrl: 'https://api.test', fetchImpl, now, env });

describe('the watcher token source', () => {
  it('refreshes once for many requests', async () => {
    const server = fakeServer();
    const tokens = source(server.fetchImpl);
    for (let i = 0; i < 50; i += 1) expect(await tokens.token()).toBe('access-1');
    expect(server.calls).toHaveLength(1);
    expect(tokens.refreshes).toBe(1);
  });

  it('makes one refresh for concurrent callers (I18)', async () => {
    const server = fakeServer({ delayMs: 50 });
    const tokens = source(server.fetchImpl);
    const all = await Promise.all(Array.from({ length: 25 }, () => tokens.token()));
    expect(new Set(all).size).toBe(1);
    expect(server.calls).toHaveLength(1);
  });

  it('refreshes again only when the token is within a minute of expiry', async () => {
    const server = fakeServer({ expiresIn: 100 });
    let now = 1_000_000;
    const tokens = source(server.fetchImpl, () => now);
    await tokens.token();
    now += 30_000;
    await tokens.token();
    expect(server.calls).toHaveLength(1);
    now += 20_000; // 50 s used of 100: 50 s left, inside the 60 s margin
    expect(await tokens.token()).toBe('access-2');
    expect(server.calls).toHaveLength(2);
    // The second exchange used the refresh token the first one left in the file.
    expect(server.calls[1]?.refresh).toBe('refresh-B');
    expect(JSON.parse(readFileSync(join(dir, 'credentials.json'), 'utf8')).refresh_token).toBe('refresh-C');
  });

  it('reads the file again under the lock and uses the refresh token another process left', async () => {
    const server = fakeServer();
    const lock = join(dir, 'credentials.lock');
    writeFileSync(lock, '1');
    const tokens = source(server.fetchImpl);
    const pending = tokens.token();
    await new Promise((resolve) => setTimeout(resolve, 200));
    writeFileSync(join(dir, 'credentials.json'), JSON.stringify({ client_id: 'client-1', refresh_token: 'refresh-FROM-PEER', scope: 'x' }));
    rmSync(lock);
    await pending;
    expect(server.calls).toEqual([{ refresh: 'refresh-FROM-PEER' }]);
  });

  it('leaves the credentials file in place when the server refuses the refresh', async () => {
    const server = fakeServer({ fail: { status: 400, error: 'invalid_grant' } });
    const tokens = source(server.fetchImpl);
    await expect(tokens.token()).rejects.toMatchObject({ code: 'invalid_grant' });
    expect(JSON.parse(readFileSync(join(dir, 'credentials.json'), 'utf8')).refresh_token).toBe('refresh-A');
  });

  it('sends the key it left in the file when an answer never came, and a new one after it did', async () => {
    keys.length = 0;
    const file = (): Record<string, unknown> => JSON.parse(readFileSync(join(dir, 'credentials.json'), 'utf8')) as Record<string, unknown>;
    const lost = (async (_url: unknown, init?: { body?: unknown }) => {
      keys.push(new URLSearchParams(String(init?.body)).get('renewal_key'));
      throw new TypeError('fetch failed');
    }) as typeof fetch;
    await expect(source(lost).token()).rejects.toThrow('fetch failed');
    expect(file()).toMatchObject({ refresh_token: 'refresh-A', renewal_key: keys[0] });
    const server = fakeServer({ expiresIn: 1 });
    const tokens = source(server.fetchImpl);
    await tokens.token();
    expect(keys[1]).toBe(keys[0]);
    expect(file()).not.toHaveProperty('renewal_key');
    await tokens.token();
    expect(keys[2]).not.toBe(keys[0]);
    expect(tokens.storedRefreshToken()).toBe('refresh-C');
  });

  it('says it is not signed in when there is no file, and uses STACK_API_KEY as it is', async () => {
    rmSync(join(dir, 'credentials.json'));
    const server = fakeServer();
    await expect(source(server.fetchImpl).token()).rejects.toBeInstanceOf(TokenSourceError);
    expect(await source(server.fetchImpl, Date.now, { STACK_API_KEY: 'key-from-env' }).token()).toBe('key-from-env');
    expect(server.calls).toHaveLength(0);
  });
});
