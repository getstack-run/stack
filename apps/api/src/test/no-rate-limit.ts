import type { FastifyInstance } from 'fastify';

/**
 * Gives a test app the `createRateLimit` the rate-limit plugin would, with a bucket that never refuses, so a receiver
 * that builds its own bucket can be registered without the plugin and without the route caps the plugin would apply.
 * The caps themselves are tested where they are set.
 */
export function decorateNoRateLimit(app: FastifyInstance): void {
  app.decorate('createRateLimit', () => async () => ({
    isAllowed: true, key: '', max: 0, timeWindow: 0, remaining: 0, ttl: 0, ttlInSeconds: 0, isExceeded: false, isBanned: false,
  }));
}
