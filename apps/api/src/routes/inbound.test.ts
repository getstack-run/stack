import rateLimit from '@fastify/rate-limit';
import Fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';
import type { Services } from '../config/services.js';
const context = vi.hoisted(() => ({ current: {} as Record<string, unknown> }));
vi.mock('../middleware/auth.js', () => ({ createAuthMiddleware: () => async (request: object) => Object.assign(request, context.current) }));
import { registerInboundReceiverRoute } from './inbound.js';
import { globalRateLimitOptions } from '../middleware/global-rate-limit.js';
import { registerInboundWebhookRoutes } from './inbound-webhooks.js';

/** The receiver as start.ts registers it: behind the global rate-limit plugin. */
async function receiverApp(receive: ReturnType<typeof vi.fn>) {
  const app = Fastify();
  await app.register(rateLimit, globalRateLimitOptions(undefined));
  await registerInboundReceiverRoute(app, { inboundWebhooks: { receive } } as unknown as Services);
  return app;
}

describe('public inbound HTTP boundary', () => {
  it('preserves signed bytes and returns a retry response for unfinished delivery', async () => {
    const receive = vi.fn().mockResolvedValue({ status: 503, body: { error: 'delivery_in_progress' } });
    const app = await receiverApp(receive);
    try {
      const raw = '{ "id": "fixture", "text": "é" }';
      const result = await app.inject({ method: 'POST', url: '/v1/inbound/generic/fixture',
        headers: { 'content-type': 'application/json', 'x-webhook-signature': 'fixture-signature' }, payload: raw });
      expect(result.statusCode).toBe(503);
      expect(result.headers['retry-after']).toBe('5');
      expect(receive.mock.calls[0]![0].rawBody.equals(Buffer.from(raw))).toBe(true);
      expect(receive.mock.calls[0]![0].parsedBody).toEqual({ id: 'fixture', text: 'é' });
    } finally { await app.close(); }
  });
  for (const { body, status } of [{ body: '{broken', status: 400 }, { body: JSON.stringify({ text: 'x'.repeat(1024 * 1024) }), status: 413 }]) it(`rejects invalid or oversized bodies before service effects (${status})`, async () => {
      const receive = vi.fn(); const app = await receiverApp(receive);
      try {
        const result = await app.inject({ method: 'POST', url: '/v1/inbound/generic/fixture',
          headers: { 'content-type': 'application/json' }, payload: body });
        expect(result.statusCode).toBe(status); expect(receive).not.toHaveBeenCalled();
      } finally { await app.close(); }
    },
  );
});

describe('inbound webhook rate limits', () => {
  async function deliver(app: Awaited<ReturnType<typeof receiverApp>>, url: string, remoteAddress: string) {
    return app.inject({ method: 'POST', url, remoteAddress, headers: { 'content-type': 'application/json' }, payload: '{}' });
  }

  it('holds one webhook to 300 deliveries a minute across every source address, before the service is asked', async () => {
    const receive = vi.fn().mockResolvedValue({ status: 400, body: { error: 'bad_signature' } });
    const app = await receiverApp(receive);
    try {
      const codes: number[] = [];
      // 301 deliveries from 301 addresses: no address comes near its own 100.
      for (let i = 0; i < 301; i += 1) {
        codes.push((await deliver(app, '/v1/inbound/generic/flooded', `10.${Math.floor(i / 250)}.${i % 250}.1`)).statusCode);
      }
      expect(codes.slice(0, 300).every((code) => code === 400)).toBe(true);
      expect(codes[300]).toBe(429);
      expect(receive).toHaveBeenCalledTimes(300);
      // Another webhook, and the same slug of another provider, have buckets of their own.
      expect((await deliver(app, '/v1/inbound/generic/other', '10.9.9.9')).statusCode).toBe(400);
      expect((await deliver(app, '/v1/inbound/agentmail/flooded', '10.9.9.9')).statusCode).toBe(400);
    } finally { await app.close(); }
  });

  it('keeps the 100 a minute per source address, and a delivery it refuses spends nothing of the webhook bucket', async () => {
    const receive = vi.fn().mockResolvedValue({ status: 200, body: { decision: 'clean' } });
    const app = await receiverApp(receive);
    try {
      const codes: number[] = [];
      for (let i = 0; i < 250; i += 1) codes.push((await deliver(app, '/v1/inbound/generic/busy', '198.51.100.5')).statusCode);
      expect(codes.slice(0, 100).every((code) => code === 200)).toBe(true);
      expect(codes.slice(100).every((code) => code === 429)).toBe(true);
      // 100 taken from the webhook's 300, so 200 more from other addresses still pass.
      const others: number[] = [];
      for (let i = 0; i < 201; i += 1) others.push((await deliver(app, '/v1/inbound/generic/busy', `10.1.${i % 250}.2`)).statusCode);
      expect(others.slice(0, 200).every((code) => code === 200)).toBe(true);
      expect(others[200]).toBe(429);
    } finally { await app.close(); }
  });

  it('refuses to register without the rate-limit plugin', async () => {
    const app = Fastify();
    try {
      await expect(registerInboundReceiverRoute(app, { inboundWebhooks: { receive: vi.fn() } } as unknown as Services))
        .rejects.toThrow(/rate-limit/);
    } finally { await app.close(); }
  });
});

describe('provider signing-secret governance', () => {
  for (const { principal, status, name } of [
    { name: 'readonly', principal: { memberId: 'mem_fixture', memberRole: 'readonly' }, status: 403 },
    { name: 'standard', principal: { memberId: 'mem_fixture', memberRole: 'standard' }, status: 403 },
    { name: 'agent', principal: { agentId: 'agt_fixture' }, status: 403 },
    { name: 'OAuth', principal: { oauthScope: 'inbound-webhooks:write' }, status: 403 },
    { name: 'owner', principal: {}, status: 200 },
    { name: 'admin', principal: { memberId: 'mem_fixture', memberRole: 'admin' }, status: 200 },
  ]) it(`enforces ${name} authority before changing the key`, async () => {
    context.current = { operatorId: 'op_fixture', ...principal };
    const generatedDownstream = 'synthetic-generated-downstream-key';
    const setProviderSigningSecret = vi.fn().mockResolvedValue({ configured: true, webhook_secret: generatedDownstream });
    const write = vi.fn().mockResolvedValue(undefined); const app = Fastify();
    app.setErrorHandler((error, _request, reply) => reply.code((error as { statusCode?: number; httpStatus?: number }).statusCode ??
      (error as { httpStatus?: number }).httpStatus ?? 500).send({ error: 'rejected' }));
    registerInboundWebhookRoutes(app, { inboundWebhooks: { setProviderSigningSecret }, audit: { write } } as unknown as Services);
    try {
      const fixtureSecret = 'whsec_' + Buffer.alloc(24, 7).toString('base64');
      const response = await app.inject({ method: 'PUT', url: '/v1/operator/inbound-webhooks/iwh_fixture/provider-signing-secret',
        payload: { signing_secret: fixtureSecret } });
      expect(response.statusCode).toBe(status);
      expect(setProviderSigningSecret).toHaveBeenCalledTimes(status === 200 ? 1 : 0);
      expect(response.body).not.toContain(fixtureSecret);
      expect(JSON.stringify(write.mock.calls)).not.toContain(fixtureSecret);
      if (status === 200) {
        expect(response.headers['cache-control']).toBe('no-store');
        expect(response.json()).toMatchObject({ configured: true, webhook_secret: generatedDownstream });
        expect(JSON.stringify(write.mock.calls)).not.toContain(generatedDownstream);
      }
    } finally { await app.close(); }
  });

  it('marks the create response containing both one-time generic keys as non-cacheable', async () => {
    context.current = { operatorId: 'op_fixture' };
    const result = {
      id: 'iwh_fixture', provider: 'generic', slug: 'synthetic-slug',
      webhook_url: 'https://api.example.test/v1/inbound/generic/synthetic-slug',
      webhook_secret: 'synthetic-downstream-once',
      incoming_signing_secret: 'synthetic-incoming-once',
      signing_configured: true, agent_id: 'agt_fixture', forward_url: null,
      created_at: new Date(0).toISOString(),
    };
    const create = vi.fn().mockResolvedValue(result);
    const write = vi.fn().mockResolvedValue(undefined);
    const app = Fastify();
    registerInboundWebhookRoutes(app, { inboundWebhooks: { create }, audit: { write } } as unknown as Services);
    try {
      const response = await app.inject({ method: 'POST', url: '/v1/operator/inbound-webhooks',
        payload: { provider: 'generic', agent_id: 'agt_fixture' } });
      expect(response.statusCode).toBe(201);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.json()).toMatchObject({
        webhook_secret: result.webhook_secret,
        incoming_signing_secret: result.incoming_signing_secret,
      });
      expect(JSON.stringify(write.mock.calls)).not.toContain(result.webhook_secret);
      expect(JSON.stringify(write.mock.calls)).not.toContain(result.incoming_signing_secret);
    } finally { await app.close(); }
  });
});

describe('downstream signing-secret rotation governance', () => {
  for (const { principal, status, name } of [
    { name: 'readonly', principal: { memberId: 'mem_fixture', memberRole: 'readonly' }, status: 403 },
    { name: 'standard', principal: { memberId: 'mem_fixture', memberRole: 'standard' }, status: 403 },
    { name: 'agent', principal: { agentId: 'agt_fixture' }, status: 403 },
    { name: 'OAuth', principal: { oauthScope: 'inbound-webhooks:write' }, status: 403 },
    { name: 'owner', principal: {}, status: 200 },
    { name: 'admin', principal: { memberId: 'mem_fixture', memberRole: 'admin' }, status: 200 },
  ]) it(`enforces ${name} authority before issuing a secret`, async () => {
    context.current = { operatorId: 'op_fixture', ...principal };
    const issued = 'whsec_synthetic-issued-once';
    const rotateDownstreamSecret = vi.fn().mockResolvedValue({ webhook_secret: issued, previous_valid_until: new Date(0).toISOString() });
    const write = vi.fn().mockResolvedValue(undefined); const app = Fastify();
    app.setErrorHandler((error, _request, reply) => reply.code((error as { statusCode?: number; httpStatus?: number }).statusCode ??
      (error as { httpStatus?: number }).httpStatus ?? 500).send({ error: 'rejected' }));
    registerInboundWebhookRoutes(app, { inboundWebhooks: { rotateDownstreamSecret }, audit: { write } } as unknown as Services);
    try {
      const response = await app.inject({ method: 'POST', url: '/v1/operator/inbound-webhooks/iwh_fixture/rotate-secret', payload: {} });
      expect(response.statusCode).toBe(status);
      expect(rotateDownstreamSecret).toHaveBeenCalledTimes(status === 200 ? 1 : 0);
      expect(JSON.stringify(write.mock.calls)).not.toContain(issued);
      if (status === 200) {
        expect(response.headers['cache-control']).toBe('no-store');
        expect(response.json()).toMatchObject({ webhook_secret: issued });
        expect(rotateDownstreamSecret).toHaveBeenCalledWith('iwh_fixture', 'op_fixture');
      } else {
        expect(response.body).not.toContain(issued);
      }
    } finally { await app.close(); }
  });
});
