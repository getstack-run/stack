import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import { request as httpRequest } from 'node:http';
import { isIP } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { globalRateLimitOptions } from '../middleware/global-rate-limit.js';
import { clientAddressServerFactory, type ClientAddressRule } from './client-address.js';

// The rule the hosted deployment passes: the address its platform's proxy states.
const flyRule: ClientAddressRule = (request) => {
  const raw = request.headers['fly-client-ip'];
  if (typeof raw !== 'string') return null;
  const address = raw.trim();
  return isIP(address) !== 0 ? address : null;
};

const apps: FastifyInstance[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

async function start(rule: ClientAddressRule | null): Promise<string> {
  const app = Fastify({ trustProxy: true, ...(rule ? { serverFactory: clientAddressServerFactory(rule) } : {}) });
  apps.push(app);
  await app.register(rateLimit, globalRateLimitOptions(undefined));
  app.get('/ip', async (request) => ({ ip: request.ip }));
  return app.listen({ port: 0, host: '127.0.0.1' });
}

async function get(base: string, headers: Record<string, string>): Promise<{ ip: string; remaining: number }> {
  const response = await fetch(`${base}/ip`, { headers });
  const body = (await response.json()) as { ip: string };
  return { ip: body.ip, remaining: Number(response.headers.get('x-ratelimit-remaining')) };
}

describe('the client address rule', () => {
  it('takes request.ip from the address the rule vouches for, not from x-forwarded-for', async () => {
    const base = await start(flyRule);
    const seen = await get(base, { 'fly-client-ip': '198.51.100.9', 'x-forwarded-for': '203.0.113.7' });
    expect(seen.ip).toBe('198.51.100.9');
  });

  it('does not move to another rate-limit bucket when only x-forwarded-for changes', async () => {
    const base = await start(flyRule);
    const remaining: number[] = [];
    for (const forged of ['203.0.113.7', '203.0.113.8', '203.0.113.9', undefined]) {
      const headers: Record<string, string> = { 'fly-client-ip': '198.51.100.9' };
      if (forged) headers['x-forwarded-for'] = forged;
      remaining.push((await get(base, headers)).remaining);
    }
    expect(remaining).toEqual([99, 98, 97, 96]);
  });

  it('falls to the socket address when there is no Fly-Client-IP or it is not an address', async () => {
    const base = await start(flyRule);
    const cases: Record<string, string>[] = [
      { 'x-forwarded-for': '203.0.113.7' },
      { 'fly-client-ip': 'not-an-ip', 'x-forwarded-for': '203.0.113.7' },
      { 'fly-client-ip': '', 'x-forwarded-for': '203.0.113.7, 203.0.113.8' },
    ];
    for (const headers of cases) {
      expect((await get(base, headers)).ip).toBe('127.0.0.1');
    }
  });

  it("keeps today's behaviour with no rule: the engine trusts x-forwarded-for", async () => {
    const base = await start(null);
    expect((await get(base, { 'x-forwarded-for': '203.0.113.7' })).ip).toBe('203.0.113.7');
    expect((await get(base, {})).ip).toBe('127.0.0.1');
  });

  it('treats a rule that throws as no address', async () => {
    const base = await start(() => {
      throw new Error('boom');
    });
    expect((await get(base, { 'x-forwarded-for': '203.0.113.7' })).ip).toBe('127.0.0.1');
  });
});

describe('the server the factory makes', () => {
  it('has the keep-alive, request and connection timeouts of the server Fastify makes itself', () => {
    const plain = Fastify({ trustProxy: true });
    const ruled = Fastify({ trustProxy: true, serverFactory: clientAddressServerFactory(flyRule) });
    apps.push(plain, ruled);
    expect(ruled.server.keepAliveTimeout).toBe(plain.server.keepAliveTimeout);
    expect(ruled.server.requestTimeout).toBe(plain.server.requestTimeout);
    expect(ruled.server.timeout).toBe(plain.server.timeout);
    // Not Node's own 5 seconds, which a proxy that reuses connections meets as a reset.
    expect(ruled.server.keepAliveTimeout).toBe(72_000);
  });

  it('sets the address on a websocket upgrade too, before any other listener reads the request', async () => {
    const app = Fastify({ trustProxy: true, serverFactory: clientAddressServerFactory(flyRule) });
    apps.push(app);
    const seen: (string | string[] | undefined)[] = [];
    // A plugin's listener, added after the server was made, as @fastify/websocket adds its own.
    app.server.on('upgrade', (request, socket) => {
      seen.push(request.headers['x-forwarded-for']);
      socket.destroy();
    });
    const base = await app.listen({ port: 0, host: '127.0.0.1' });
    const { port } = new URL(base);
    const upgrade = (headers: Record<string, string>): Promise<void> =>
      new Promise((resolve) => {
        const request = httpRequest({
          host: '127.0.0.1', port, path: '/socket',
          headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': Buffer.from('the sample nonce').toString('base64'), ...headers },
        });
        request.on('error', () => resolve());
        request.on('close', () => resolve());
        request.end();
      });
    await upgrade({ 'fly-client-ip': '198.51.100.9', 'x-forwarded-for': '203.0.113.7' });
    await upgrade({ 'x-forwarded-for': '203.0.113.7' });
    expect(seen).toEqual(['198.51.100.9', undefined]);
  });
});
