// public inbound webhook receiver.
//
// Mounted in the PUBLIC NO-AUTH scope. Slug (in URL) + HMAC signature
// (in header, verified by per-provider extractor against the
// KMS-decrypted webhook secret) IS the auth. NO Bearer auth.
//
// Encapsulated content-type parser keeps the raw body as a Buffer so
// HMAC verification operates on the bytes the provider signed. The
// JSON re-parse happens inside the service. This mirrors the Stripe
// webhook plugin pattern at routes/webhooks.ts:11-20.
//
// Body limit: 1MB (INBOUND_WEBHOOK_BODY_LIMIT_BYTES). Two rate limits:
// 100 a minute per (slug, source address) via plugin config, and 300 a
// minute per (provider, slug) across every address. Decrypted secrets are
// never cached; the limits are what bound the decrypts a flood can cause.
//
// Structural test at apps/api/src/middleware/require-public-inbound.test.ts
// asserts this file does NOT carry Bearer auth, contains the
// encapsulated parser, and emits audit + counter updates.

import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { INBOUND_WEBHOOK_BODY_LIMIT_BYTES, InvalidJsonError, RateLimitedError } from '@stack/shared';
import type { Services } from '../config/services.js';
import { rawBodyBuffer } from '../lib/raw-body.js';

const SlugParams = z.object({ slug: z.string() });
const WebhookParams = z.object({ provider: z.string(), slug: z.string() });

/** One source address may deliver this many times a minute to one webhook. */
export const INBOUND_WEBHOOK_PER_ADDRESS_MAX = 100;
/** One webhook (provider and slug) takes this many deliveries a minute across every source address. */
export const INBOUND_WEBHOOK_PER_WEBHOOK_MAX = 300;

/** The bucket of one webhook across every source address. */
export function inboundWebhookKey(params: unknown): string {
  const parsed = WebhookParams.safeParse(params);
  return parsed.success ? `iwh-all:${parsed.data.provider}:${parsed.data.slug}` : 'iwh-all:_';
}

export async function registerInboundReceiverRoute(app: FastifyInstance, services: Services) {
  // Every delivery, signed or not, makes the service read the webhook and decrypt its secrets before the signature can
  // be checked, so a flood from many addresses is held by one bucket per webhook as well as the one per address.
  // `createRateLimit` is the global rate-limit plugin's; without it the receiver is not registered at all.
  if (typeof app.createRateLimit !== 'function') {
    throw new Error('The inbound webhook receiver needs @fastify/rate-limit registered before it');
  }
  const perWebhook = app.createRateLimit({
    max: INBOUND_WEBHOOK_PER_WEBHOOK_MAX,
    timeWindow: '1 minute',
    keyGenerator: (req: FastifyRequest) => inboundWebhookKey(req.params),
  });

  await app.register(async function inboundPlugin(instance) {
    // Encapsulated buffer parser — HMAC verification needs the raw
    // bytes the provider signed, not a re-encoded JSON object.
    instance.removeContentTypeParser('application/json');
    instance.addContentTypeParser(
      'application/json',
      { parseAs: 'buffer' },
      (_req, body, done) => {
        done(null, body);
      },
    );

    instance.post<{ Params: { provider: string; slug: string } }>(
      '/v1/inbound/:provider/:slug',
      {
        // 1MB body cap; provider must keep inbound payloads under this.
        bodyLimit: INBOUND_WEBHOOK_BODY_LIMIT_BYTES,
        // Per-slug rate limit. The (slug, ip) bucket keeps one address
        // from taking a webhook's whole allowance; the (provider, slug)
        // bucket across every address is taken after it (preParsing runs
        // after the plugin's onRequest check), so a delivery one address's
        // bucket refused never spends the webhook's.
        config: {
          rateLimit: {
            max: INBOUND_WEBHOOK_PER_ADDRESS_MAX,
            timeWindow: '1 minute',
            keyGenerator: (req: FastifyRequest) => {
              const params = SlugParams.safeParse(req.params);
              return `iwh:${params.success ? params.data.slug : '_'}:${req.ip ?? '_'}`;
            },
          },
        },
        // Before the body is read, so a refused delivery costs neither the body nor a database read.
        preParsing: async (request, reply, payload) => {
          const verdict = await perWebhook(request);
          if (!verdict.isAllowed && verdict.isExceeded) {
            reply.header('Retry-After', String(verdict.ttlInSeconds));
            throw new RateLimitedError('Too many requests', { retry_after_seconds: verdict.ttlInSeconds });
          }
          return payload;
        },
      },
      async (request, reply) => {
        const { provider, slug } = request.params;
        const rawBody = rawBodyBuffer(request);

        // Parse JSON for downstream extraction (HMAC was verified
        // against rawBody by the service).
        let parsedBody: unknown = null;
        if (rawBody.length > 0) {
          try {
            parsedBody = JSON.parse(rawBody.toString('utf8'));
          } catch {
            throw new InvalidJsonError();
          }
        }

        const result = await services.inboundWebhooks.receive({
          provider,
          slug,
          rawBody,
          parsedBody,
          requestPath: request.url,
          headers: request.headers as Record<string, string | string[] | undefined>,
          sourceIp: request.ip,
        });

        if (result.status === 502 || result.status === 503) reply.header('Retry-After', '5');
        return reply.status(result.status).send(result.body);
      },
    );
  });
}
