import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DETECTORS, ForbiddenError } from '@stack/shared';
import { errorHandler } from '../middleware/error-handler.js';

// An agent asking for a change to its own settings on the engine's control routes (`lib/agent-request.ts`): its own
// control policy, the customer's detector settings, a security event about itself, its own fleet membership and its own
// inbound webhook. On every route: refused where the deployment has no rule for an agent's requests (an install),
// another agent refused before the deployment is asked, a change that loosens a guard or reaches the whole customer
// always asked of a person, and nothing changed when the deployment refuses the agent (no Mission) or holds it.

vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: Record<string, unknown>) => {
    const token = String((request['headers'] as { authorization?: string }).authorization ?? '').replace(/^Bearer /, '');
    request['operatorId'] = 'op_owner';
    request['operatorTier'] = 'enterprise';
    if (token.startsWith('agt_')) request['agentId'] = token;
  },
}));

import { registerControlPolicyRoutes } from './control-policies.js';
import { registerDetectorConfigRoutes } from './detector-config.js';
import { registerSecurityEventRoutes } from './security-events.js';
import { registerFleetRoutes } from './fleets.js';
import { registerInboundWebhookRoutes } from './inbound-webhooks.js';

const DETECTOR = Object.keys(DETECTORS)[0] as string;
const apps: ReturnType<typeof Fastify>[] = [];
afterEach(async () => { await Promise.all(apps.splice(0).map((app) => app.close())); });

type Gate = 'none' | 'admit' | 'refuse';

async function makeApp(gate: Gate, plan: Record<string, unknown> = { agentId: 'agt_self', change: 'tighten', needsApproval: false, expectedRevision: 1, next: null, summary: '' }) {
  const asked: Array<Record<string, unknown>> = [];
  const agentGate = async (_services: unknown, _request: unknown, input: Record<string, unknown>) => {
    asked.push(input);
    if (gate === 'refuse') throw new ForbiddenError('No live Mission.');
  };
  const services = {
    registries: { agentRequests: { get: () => (gate === 'none' ? undefined : agentGate) } },
    entitlements: { controlsEnabled: vi.fn(async () => true) },
    audit: { write: vi.fn(async () => undefined) },
    controlPolicyRepo: { accountOfAgent: vi.fn(async () => ({ id: 'acc_self' })) },
    controlPolicies: {
      planDelete: vi.fn(async ({ agentId }: { agentId: string | null }) => ({ ...plan, agentId, change: 'delete', needsApproval: false })),
      planStart: vi.fn(async ({ agentId }: { agentId: string }) => ({ ...plan, agentId })),
      apply: vi.fn(async () => null),
      view: vi.fn(async () => ({})),
      get: vi.fn(async () => ({ id: 'cpl_1' })),
      effective: vi.fn(async () => null),
    },
    operatorDetectorConfig: {
      classifyUpsert: vi.fn(async ({ enabled }: { enabled?: boolean }) => ({ delta: { direction: enabled === false ? 'loosening' : 'tightening' } })),
      upsert: vi.fn(async () => ({ detector_key: DETECTOR })),
      reset: vi.fn(async () => true),
    },
    securityEvent: {
      getById: vi.fn(async (id: string) => ({ id, operator_id: 'op_owner', agent_id: 'agt_self', signal_type: 'prompt_injection', severity: 'warning' })),
      resolveEvent: vi.fn(async () => ({ id: 'sev_1' })),
    },
    fleetRepo: {
      memberSummary: vi.fn(async () => ({ memberships: [] })),
      withPolicy: vi.fn(async () => undefined),
    },
    inboundWebhooks: {
      get: vi.fn(async (id: string) => ({ id, agent_id: 'agt_self' })),
      revoke: vi.fn(async () => ({ revoked: true })),
    },
  };
  const app = Fastify();
  apps.push(app);
  app.setErrorHandler(errorHandler);
  registerControlPolicyRoutes(app, services as never);
  registerDetectorConfigRoutes(app, services as never);
  registerSecurityEventRoutes(app, services as never);
  registerFleetRoutes(app, services as never);
  registerInboundWebhookRoutes(app, services as never);
  await app.ready();
  const call = (method: 'GET' | 'POST' | 'PUT' | 'DELETE', url: string, token: string, payload?: unknown) =>
    app.inject({ method, url, headers: { authorization: `Bearer ${token}` }, ...(payload === undefined ? {} : { payload: payload as never }) });
  return { call, asked, services };
}

describe('control policies', () => {
  it('lets an agent read its own policy and the default it falls back to, and no other agent\'s', async () => {
    const { call } = await makeApp('none');
    expect((await call('GET', '/v1/control-policies/agents/agt_self', 'agt_self')).statusCode).toBe(200);
    expect((await call('GET', '/v1/control-policies/default', 'agt_self')).statusCode).toBe(200);
    expect((await call('GET', '/v1/control-policies/agents/agt_other', 'agt_self')).statusCode).toBe(403);
    expect((await call('GET', '/v1/control-policies', 'agt_self')).statusCode).toBe(403);
  });

  it('is refused where the deployment has no rule for an agent\'s requests, and nothing is applied', async () => {
    const { call, services } = await makeApp('none');
    expect((await call('POST', '/v1/control-policies/agents/agt_self/start-from-current-access', 'agt_self')).statusCode).toBe(403);
    expect(services.controlPolicies.apply).not.toHaveBeenCalled();
  });

  it('tightens its own policy under the trust switch, and always asks a person to loosen or delete it', async () => {
    const tight = await makeApp('admit');
    expect((await tight.call('POST', '/v1/control-policies/agents/agt_self/start-from-current-access', 'agt_self')).statusCode).toBe(201);
    expect(tight.asked).toEqual([expect.objectContaining({ kind: 'control_policy.tighten', agentId: 'agt_self', alwaysAsk: false })]);

    const loose = await makeApp('admit', { agentId: 'agt_self', change: 'loosen', needsApproval: true, expectedRevision: 1, next: null, summary: '' });
    expect((await loose.call('POST', '/v1/control-policies/agents/agt_self/start-from-current-access', 'agt_self')).statusCode).toBe(201);
    expect(loose.asked).toEqual([expect.objectContaining({ kind: 'control_policy.loosen', alwaysAsk: true })]);

    const gone = await makeApp('admit');
    expect((await gone.call('DELETE', '/v1/control-policies/agents/agt_self', 'agt_self')).statusCode).toBe(200);
    expect(gone.asked).toEqual([expect.objectContaining({ kind: 'control_policy.delete', agentId: 'agt_self', alwaysAsk: true })]);
    expect(gone.services.controlPolicies.apply).toHaveBeenCalledTimes(1);
  });

  it('always asks a person about the default policy: it is every agent\'s', async () => {
    const { call, asked } = await makeApp('admit');
    expect((await call('DELETE', '/v1/control-policies/default', 'agt_self')).statusCode).toBe(200);
    expect(asked).toEqual([expect.objectContaining({ agentId: null, alwaysAsk: true })]);
  });

  it('refuses an agent asking about another agent\'s policy, before the deployment is asked', async () => {
    const { call, asked, services } = await makeApp('admit');
    expect((await call('DELETE', '/v1/control-policies/agents/agt_other', 'agt_self')).statusCode).toBe(403);
    expect((await call('POST', '/v1/control-policies/agents/agt_other/start-from-current-access', 'agt_self')).statusCode).toBe(403);
    expect(asked).toEqual([]);
    expect(services.controlPolicies.apply).not.toHaveBeenCalled();
  });

  it('applies nothing when the deployment refuses the agent (no Mission) or holds it for a person', async () => {
    const { call, services } = await makeApp('refuse');
    expect((await call('DELETE', '/v1/control-policies/agents/agt_self', 'agt_self')).statusCode).toBe(403);
    expect(services.controlPolicies.apply).not.toHaveBeenCalled();
  });
});

describe('detector settings', () => {
  it('tightens at once, and always asks a person to loosen or reset: the settings are every agent\'s', async () => {
    const { call, asked, services } = await makeApp('admit');
    expect((await call('PUT', `/v1/detectors/${DETECTOR}/config`, 'agt_self', { enabled: true })).statusCode).toBe(200);
    expect(asked).toEqual([]);
    expect((await call('PUT', `/v1/detectors/${DETECTOR}/config`, 'agt_self', { enabled: false })).statusCode).toBe(200);
    expect((await call('DELETE', `/v1/detectors/${DETECTOR}/config`, 'agt_self')).statusCode).toBe(200);
    expect(asked).toEqual([
      expect.objectContaining({ kind: 'detector.config', agentId: null, alwaysAsk: true }),
      expect.objectContaining({ kind: 'detector.config_reset', agentId: null, alwaysAsk: true }),
    ]);
    expect(services.operatorDetectorConfig.upsert).toHaveBeenCalledTimes(2);
  });

  it('loosens nothing where the deployment has no rule, or refuses the agent', async () => {
    for (const gate of ['none', 'refuse'] as const) {
      const { call, services } = await makeApp(gate);
      expect((await call('PUT', `/v1/detectors/${DETECTOR}/config`, 'agt_self', { enabled: false })).statusCode).toBe(403);
      expect((await call('DELETE', `/v1/detectors/${DETECTOR}/config`, 'agt_self')).statusCode).toBe(403);
      expect(services.operatorDetectorConfig.upsert).not.toHaveBeenCalled();
      expect(services.operatorDetectorConfig.reset).not.toHaveBeenCalled();
    }
  });
});

describe('security events', () => {
  it('asks a person, always, to resolve an event about the agent itself', async () => {
    const { call, asked, services } = await makeApp('admit');
    expect((await call('POST', '/v1/security-events/sev_1/resolve', 'agt_self')).statusCode).toBe(200);
    expect(asked).toEqual([expect.objectContaining({ kind: 'security_event.resolve', agentId: 'agt_self', alwaysAsk: true })]);
    expect(services.securityEvent.resolveEvent).toHaveBeenCalledTimes(1);
  });

  it('answers 404 for an event about another agent, before the deployment is asked', async () => {
    const { call, asked, services } = await makeApp('admit');
    expect((await call('POST', '/v1/security-events/sev_1/resolve', 'agt_other')).statusCode).toBe(404);
    expect(asked).toEqual([]);
    expect(services.securityEvent.resolveEvent).not.toHaveBeenCalled();
  });

  it('resolves nothing where the deployment has no rule, or refuses the agent', async () => {
    for (const gate of ['none', 'refuse'] as const) {
      const { call, services } = await makeApp(gate);
      expect((await call('POST', '/v1/security-events/sev_1/resolve', 'agt_self')).statusCode).toBe(403);
      expect(services.securityEvent.resolveEvent).not.toHaveBeenCalled();
    }
  });
});

describe('fleet membership', () => {
  it('reads and leaves its own membership, under the trust switch: leaving only narrows', async () => {
    const { call, asked, services } = await makeApp('admit');
    expect((await call('GET', '/v1/fleets/membership/agt_self', 'agt_self')).statusCode).toBe(200);
    expect((await call('POST', '/v1/fleets/flp_1/members/agt_self/revoke', 'agt_self')).statusCode).toBe(200);
    expect(asked).toEqual([expect.objectContaining({ kind: 'fleet.leave', agentId: 'agt_self', alwaysAsk: false })]);
    expect(services.fleetRepo.withPolicy).toHaveBeenCalledTimes(1);
  });

  it('refuses another agent\'s membership, read or ended, before the deployment is asked', async () => {
    const { call, asked, services } = await makeApp('admit');
    expect((await call('GET', '/v1/fleets/membership/agt_other', 'agt_self')).statusCode).toBe(403);
    expect((await call('POST', '/v1/fleets/flp_1/members/agt_other/revoke', 'agt_self')).statusCode).toBe(403);
    expect(asked).toEqual([]);
    expect(services.fleetRepo.withPolicy).not.toHaveBeenCalled();
  });

  it('ends nothing when the deployment refuses the agent (no Mission)', async () => {
    const { call, services } = await makeApp('refuse');
    expect((await call('POST', '/v1/fleets/flp_1/members/agt_self/revoke', 'agt_self')).statusCode).toBe(403);
    expect(services.fleetRepo.withPolicy).not.toHaveBeenCalled();
  });
});

describe('inbound webhooks', () => {
  it('lets an agent revoke its own webhook at once, and answers 404 for another agent\'s', async () => {
    const { call, services } = await makeApp('none');
    expect((await call('DELETE', '/v1/operator/inbound-webhooks/iwh_1', 'agt_self')).statusCode).toBe(200);
    expect((await call('DELETE', '/v1/operator/inbound-webhooks/iwh_1', 'agt_other')).statusCode).toBe(404);
    expect(services.inboundWebhooks.revoke).toHaveBeenCalledTimes(1);
  });

  it('never creates one for an agent: its signing secret is the owner\'s', async () => {
    const { call } = await makeApp('admit');
    expect((await call('POST', '/v1/operator/inbound-webhooks', 'agt_self', { name: 'x' })).statusCode).toBe(403);
  });
});
