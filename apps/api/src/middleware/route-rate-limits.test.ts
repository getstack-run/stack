import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { globalRateLimitOptions } from './global-rate-limit.js';
import { registerRouteRateLimits, routeRateLimitFor } from './route-rate-limits.js';

const apps: FastifyInstance[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

/** The order start.ts uses: the caps' hook, then the plugin, then routes registered in encapsulated contexts. */
async function build(): Promise<FastifyInstance> {
  const app = Fastify();
  apps.push(app);
  registerRouteRateLimits(app);
  await app.register(rateLimit, globalRateLimitOptions(undefined));
  await app.register(async (scope) => {
    scope.post('/v1/passports/issue', async () => ({ ok: true }));
    scope.post('/v1/passports/verify', async () => ({ ok: true }));
    scope.post('/v1/passports/revoke-all', async () => ({ ok: true }));
    scope.post('/v1/identity/verify/initiate', async () => ({ ok: true }));
    scope.post('/v1/webhooks/stripe', async () => ({ ok: true }));
    scope.post('/oauth/token', async () => ({ ok: true }));
    scope.post('/oauth/revoke', async () => ({ ok: true }));
    scope.post('/oauth/device/approve', async () => ({ ok: true }));
    scope.post('/oauth/device/authorize', { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } }, async () => ({ ok: true }));
    scope.get('/v1/other', async () => ({ ok: true }));
  });
  await app.ready();
  return app;
}

async function burst(app: FastifyInstance, method: 'GET' | 'POST', url: string, count: number): Promise<number[]> {
  const codes: number[] = [];
  for (let i = 0; i < count; i += 1) {
    const response = await app.inject({ method, url, remoteAddress: '198.51.100.20', payload: method === 'POST' ? {} : undefined });
    codes.push(response.statusCode);
  }
  return codes;
}

describe('per-route rate limits', () => {
  it('refuses the 21st passport issue in a minute', async () => {
    const app = await build();
    const codes = await burst(app, 'POST', '/v1/passports/issue', 21);
    expect(codes.slice(0, 20).every((code) => code === 200)).toBe(true);
    expect(codes[20]).toBe(429);
  });

  it.each(['/v1/passports/revoke-all', '/v1/identity/verify/initiate', '/v1/webhooks/stripe'])('holds %s to 20 a minute', async (url) => {
    const app = await build();
    const codes = await burst(app, 'POST', url, 21);
    expect(codes.slice(0, 20).every((code) => code === 200)).toBe(true);
    expect(codes[20]).toBe(429);
  });

  it('refuses the 101st passport verify in a minute', async () => {
    const app = await build();
    const codes = await burst(app, 'POST', '/v1/passports/verify', 101);
    expect(codes.slice(0, 100).every((code) => code === 200)).toBe(true);
    expect(codes[100]).toBe(429);
  });

  it('exempts the OAuth token, revoke and device endpoints from the global limit', async () => {
    const app = await build();
    for (const url of ['/oauth/token', '/oauth/revoke', '/oauth/device/approve']) {
      const codes = await burst(app, 'POST', url, 150);
      expect(codes.every((code) => code === 200)).toBe(true);
    }
  });

  it('keeps the cap a device route declared itself', async () => {
    const app = await build();
    const codes = await burst(app, 'POST', '/oauth/device/authorize', 31);
    expect(codes[29]).toBe(200);
    expect(codes[30]).toBe(429);
  });

  it('leaves every other route on the global limit', async () => {
    const app = await build();
    const codes = await burst(app, 'GET', '/v1/other', 101);
    expect(codes[99]).toBe(200);
    expect(codes[100]).toBe(429);
  });

  it('names the caps for the routes start.ts holds', () => {
    expect(routeRateLimitFor('POST', '/v1/passports/verify')).toEqual({ max: 100, timeWindow: '1 minute' });
    expect(routeRateLimitFor(['POST', 'HEAD'], '/v1/passports/issue')).toEqual({ max: 20, timeWindow: '1 minute' });
    expect(routeRateLimitFor('GET', '/v1/passports/issue')).toBeUndefined();
    expect(routeRateLimitFor('POST', '/oauth/token')).toBe(false);
    expect(routeRateLimitFor('POST', '/oauth/register')).toBeUndefined();
  });
});

describe('the wiring in start.ts', () => {
  it('adds the caps hook before it registers the rate-limit plugin, never inside app.after', () => {
    const source = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'start.ts'), 'utf8');
    const hook = source.indexOf('registerRouteRateLimits(app);');
    const plugin = source.indexOf('await app.register(rateLimit,');
    expect(hook).toBeGreaterThan(-1);
    expect(plugin).toBeGreaterThan(hook);
    expect(source).not.toMatch(/app\.after\([^]*?rateLimit/);
  });
});
