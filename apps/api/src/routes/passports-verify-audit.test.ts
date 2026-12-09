import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Services } from '../config/services.js';
import { createErrorHandler } from '../middleware/error-handler.js';
import { PASSPORT_VERIFY_AUDIT_WINDOW_SECONDS, registerPassportRoutes } from './passports.js';

vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: { operatorId: string }) => {
    request.operatorId = 'op_owner';
  },
}));

const apps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(apps.splice(0).map((app) => app.close())));

/** SET NX EX as Redis answers it, with the keys and their expiry kept so a test can read them. */
function fakeRedis() {
  const keys = new Map<string, number>();
  return {
    keys,
    set: vi.fn(async (key: string, _value: string, mode: string, seconds: number, nx: string) => {
      expect([mode, nx]).toEqual(['EX', 'NX']);
      if (keys.has(key)) return null;
      keys.set(key, seconds);
      return 'OK';
    }),
    del: vi.fn(async (key: string) => (keys.delete(key) ? 1 : 0)),
  };
}

function harness(redis: unknown, jti = 'ppt_1') {
  const claims = { jti, sub: 'agt_1', exp: Math.floor(Date.now() / 1000) + 600, stk: { operator_id: 'op_owner', agent_id: 'agt_1' } };
  const services = {
    passport: { verify: vi.fn(async () => claims) },
    audit: { write: vi.fn(async (_entry: Record<string, unknown>) => undefined) },
    redis,
  };
  const app = Fastify();
  apps.push(app);
  app.setErrorHandler(createErrorHandler());
  registerPassportRoutes(app, services as unknown as Services);
  return { app, audit: services.audit, passport: services.passport };
}

function verify(app: ReturnType<typeof Fastify>, body: Record<string, unknown>, remoteAddress = '198.51.100.3') {
  return app.inject({ method: 'POST', url: '/v1/passports/verify', remoteAddress, payload: { token: 'passport.jwt.value', ...body } });
}

describe('POST /v1/passports/verify audit rows', () => {
  it('writes one row per Passport and verifying service in the window', async () => {
    const redis = fakeRedis();
    const { app, audit } = harness(redis);

    for (let i = 0; i < 5; i += 1) expect((await verify(app, { service_id: 'svc_a' })).statusCode).toBe(200);
    expect(audit.write).toHaveBeenCalledTimes(1);
    expect(audit.write.mock.calls[0]![0]).toMatchObject({ action: 'passport.verify', ctx: { passport_jti: 'ppt_1' } });
    expect([...redis.keys.values()]).toEqual([PASSPORT_VERIFY_AUDIT_WINDOW_SECONDS]);

    // Another verifying service is recorded on its own.
    expect((await verify(app, { service_id: 'svc_b' })).statusCode).toBe(200);
    expect(audit.write).toHaveBeenCalledTimes(2);
  });

  it('keys a call that names no service by its source address', async () => {
    const redis = fakeRedis();
    const { app, audit } = harness(redis);

    await verify(app, {}, '198.51.100.3');
    await verify(app, {}, '198.51.100.3');
    await verify(app, {}, '198.51.100.4');
    expect(audit.write).toHaveBeenCalledTimes(2);
  });

  it('records every verification of a different Passport', async () => {
    const redis = fakeRedis();
    const first = harness(redis, 'ppt_1');
    const second = harness(redis, 'ppt_2');
    await verify(first.app, { service_id: 'svc_a' });
    await verify(second.app, { service_id: 'svc_a' });
    expect(first.audit.write).toHaveBeenCalledTimes(1);
    expect(second.audit.write).toHaveBeenCalledTimes(1);
  });

  it('writes the row on every call when Redis errors', async () => {
    const redis = { set: vi.fn(async () => { throw new Error('redis down'); }), del: vi.fn() };
    const { app, audit } = harness(redis);

    for (let i = 0; i < 3; i += 1) expect((await verify(app, { service_id: 'svc_a' })).statusCode).toBe(200);
    expect(audit.write).toHaveBeenCalledTimes(3);
  });

  it('writes the row when there is no Redis at all', async () => {
    const { app, audit } = harness(undefined);
    await verify(app, { service_id: 'svc_a' });
    await verify(app, { service_id: 'svc_a' });
    expect(audit.write).toHaveBeenCalledTimes(2);
  });

  it('gives the window back when the row could not be written, so the next call records', async () => {
    const redis = fakeRedis();
    const { app, audit } = harness(redis);
    audit.write.mockRejectedValueOnce(new Error('audit unavailable'));

    expect((await verify(app, { service_id: 'svc_a' })).statusCode).toBe(500);
    expect(redis.keys.size).toBe(0);
    expect((await verify(app, { service_id: 'svc_a' })).statusCode).toBe(200);
    expect(audit.write).toHaveBeenCalledTimes(2);
  });

  it('writes nothing and takes no window for a Passport that does not verify', async () => {
    const redis = fakeRedis();
    const { app, audit, passport } = harness(redis);
    passport.verify.mockRejectedValueOnce(Object.assign(new Error('invalid'), { statusCode: 401 }));
    await verify(app, { service_id: 'svc_a' });
    expect(audit.write).not.toHaveBeenCalled();
    expect(redis.set).not.toHaveBeenCalled();
  });
});
