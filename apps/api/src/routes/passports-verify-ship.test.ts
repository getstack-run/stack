import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PassportInvalidError } from '@stack/shared';
import type { Services } from '../config/services.js';
import { createErrorHandler } from '../middleware/error-handler.js';
import { registerPassportRoutes } from './passports.js';

// A ship Passport is no Passport at /v1/passports/verify: the route verifies with no `ship_bearer`, and the verifier refuses a ship
// Passport without it (packages/vault/src/services/passport-service.ship.test.ts proves that half against a real database).

vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: { operatorId: string }) => { request.operatorId = 'op_owner'; },
}));

const apps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(apps.splice(0).map((app) => app.close())));

describe('POST /v1/passports/verify and a ship Passport', () => {
  it('asks the verifier without ship_bearer, and answers the refusal, never the claims', async () => {
    const options: unknown[] = [];
    const services = {
      passport: {
        verify: vi.fn(async (_token: string, opts?: { ship_bearer?: true }) => {
          options.push(opts);
          // The verifier's own rule (packages/vault/src/services/passport/verify.ts).
          if (opts?.ship_bearer !== true) throw new PassportInvalidError();
          return { jti: 'pp_ship', stk: { platform_intent: 'ship', ship: { host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' } } };
        }),
      },
      audit: { write: vi.fn(async () => undefined) },
      redis: { set: vi.fn(async () => 'OK'), del: vi.fn(async () => 1) },
    };
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(createErrorHandler());
    registerPassportRoutes(app, services as unknown as Services);
    const response = await app.inject({ method: 'POST', url: '/v1/passports/verify', payload: { token: 'ship.passport.jwt' } });
    expect(response.statusCode).toBeGreaterThanOrEqual(400);
    expect(response.body).not.toContain('ship-promoter');
    expect(options).toEqual([expect.not.objectContaining({ ship_bearer: true })]);
    expect(services.audit.write).not.toHaveBeenCalled();
  });
});
