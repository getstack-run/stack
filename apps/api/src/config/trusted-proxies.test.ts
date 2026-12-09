import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { startupReason } from '@stack/shared';
import { engineTrustProxy, parseTrustedProxies, TrustedProxiesError } from './trusted-proxies.js';

const apps: FastifyInstance[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

async function ipSeen(trustProxy: ReturnType<typeof engineTrustProxy>, remoteAddress: string, forwardedFor?: string): Promise<string> {
  const app = Fastify({ trustProxy });
  apps.push(app);
  app.get('/ip', async (request) => ({ ip: request.ip }));
  const response = await app.inject({
    method: 'GET',
    url: '/ip',
    remoteAddress,
    headers: forwardedFor ? { 'x-forwarded-for': forwardedFor } : {},
  });
  return (response.json() as { ip: string }).ip;
}

describe('STACK_TRUSTED_PROXIES', () => {
  it('trusts no proxy when unset or empty', () => {
    expect(parseTrustedProxies(undefined)).toBe(false);
    expect(parseTrustedProxies('')).toBe(false);
    expect(parseTrustedProxies('   ')).toBe(false);
  });

  it('reads a whole number as a hop count', () => {
    expect(parseTrustedProxies('1')).toBe(1);
    expect(parseTrustedProxies(' 2 ')).toBe(2);
  });

  it('reads a list of addresses and CIDR ranges', () => {
    expect(parseTrustedProxies('10.0.0.1, 10.1.0.0/16,fd00::/8, ::1, loopback')).toEqual([
      '10.0.0.1', '10.1.0.0/16', 'fd00::/8', '::1', 'loopback',
    ]);
  });

  it.each([
    '0', '33', '-1', '1.5', 'true', 'yes', '10.0.0.0/33', 'fd00::/129', '10.0.0.1,', 'example.test',
    '10.0.0.256', '10.0.0.0/', '10.0.0.0/x', '10.0.0.1,,10.0.0.2',
  ])('refuses %j', (value) => {
    expect(() => parseTrustedProxies(value)).toThrow(TrustedProxiesError);
  });
});

describe('the trust the API runs with', () => {
  it('keeps trusting X-Forwarded-For for a deployment that states the client address itself', () => {
    expect(engineTrustProxy(() => '203.0.113.9', undefined)).toBe(true);
    // The deployment's rule rewrites the header, so an engine setting is not read at all.
    expect(engineTrustProxy(() => '203.0.113.9', 'not valid')).toBe(true);
  });

  it('trusts nothing by default on the engine, so a caller cannot choose its own address', async () => {
    const trust = engineTrustProxy(null, undefined);
    expect(trust).toBe(false);
    expect(await ipSeen(trust, '198.51.100.7', '203.0.113.1')).toBe('198.51.100.7');
  });

  it('believes the proxy hops or addresses it is told to', async () => {
    expect(await ipSeen(engineTrustProxy(null, '1'), '10.0.0.5', '203.0.113.1, 198.51.100.2')).toBe('198.51.100.2');
    expect(await ipSeen(engineTrustProxy(null, '10.0.0.0/8'), '10.0.0.5', '203.0.113.1')).toBe('203.0.113.1');
    // A request that does not come from a listed proxy keeps its own address whatever it writes.
    expect(await ipSeen(engineTrustProxy(null, '10.0.0.0/8'), '198.51.100.7', '203.0.113.1')).toBe('198.51.100.7');
  });

  it('refuses the boot on an invalid value with a fixed line that does not echo it', () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    let thrown: unknown;
    try {
      engineTrustProxy(null, 'secret-looking-value');
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect(startupReason(thrown)).toBe('unknown');
    expect(logged).toHaveBeenCalledTimes(1);
    expect(String(logged.mock.calls[0]?.[0])).toContain('STACK_TRUSTED_PROXIES is invalid');
    expect(JSON.stringify(logged.mock.calls)).not.toContain('secret-looking-value');
  });
});
