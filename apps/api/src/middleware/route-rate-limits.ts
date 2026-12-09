import type { FastifyInstance, RouteOptions } from 'fastify';

/** A route's own cap, in the shape `@fastify/rate-limit` reads from `config.rateLimit`. */
export interface RouteRateCap {
  max: number;
  timeWindow: string;
}

/** The auth-sensitive endpoints held below the global cap, per bucket key a minute. */
export const STRICT_ROUTE_CAP: RouteRateCap = { max: 20, timeWindow: '1 minute' };
/** `POST /v1/passports/verify`: a service checks every Passport it is handed, so it gets more room than issuing one. */
export const PASSPORT_VERIFY_CAP: RouteRateCap = { max: 100, timeWindow: '1 minute' };

/**
 * What the global rate limit does on one route: a cap of its own, `false` for no limit at all (the OAuth token,
 * device and revoke endpoints, which refresh and poll often and do their own expensive checks), or `undefined` to
 * leave the route to the global limit or to the cap the route declared itself.
 */
export function routeRateLimitFor(method: string | readonly string[], url: string): RouteRateCap | false | undefined {
  const methods = Array.isArray(method) ? method : [method];
  const post = methods.includes('POST');
  if (post && url === '/v1/passports/verify') return PASSPORT_VERIFY_CAP;
  if (
    post && (
      url === '/v1/passports/issue'
      || url === '/v1/passports/revoke-all'
      || url === '/v1/identity/verify/initiate'
      || url.startsWith('/v1/webhooks/')
    )
  ) {
    return STRICT_ROUTE_CAP;
  }
  if (url === '/oauth/token' || url.startsWith('/oauth/device/') || url === '/oauth/revoke') return false;
  return undefined;
}

/**
 * Puts STACK's per-route caps and exemptions on every route's `config.rateLimit`.
 *
 * `@fastify/rate-limit` reads `config.rateLimit` in an `onRoute` hook of its own, so this hook must be added before the
 * plugin is registered, at the root (where every encapsulated context inherits it), or the plugin has already chosen
 * the global limit when the setting is written. The strict caps replace whatever a route declared; the OAuth
 * exemption replaces only the global limit, so a route that declared its own cap (`/oauth/device/authorize` and
 * `/oauth/device/request` hold their user codes to 30 a minute) keeps it.
 */
export function registerRouteRateLimits(app: FastifyInstance): void {
  app.addHook('onRoute', (routeOptions: RouteOptions) => {
    const limit = routeRateLimitFor(routeOptions.method, routeOptions.url);
    if (limit === undefined) return;
    const config = (routeOptions.config ?? {}) as Record<string, unknown>;
    if (limit === false && config['rateLimit'] != null) return;
    routeOptions.config = { ...config, rateLimit: limit } as RouteOptions['config'];
  });
}
