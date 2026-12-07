import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ForbiddenError } from '@stack/shared';
import { createErrorHandler } from '../middleware/error-handler.js';

const context = vi.hoisted(() => ({ current: {} as Record<string, unknown> }));
const stepUp = vi.hoisted(() => ({ inputs: [] as unknown[] }));
// The deployment's rule for an agent's request (`lib/agent-request.ts`): none on an install, a recorder here.
const asked = vi.hoisted(() => ({ gate: undefined as ((...args: unknown[]) => Promise<void>) | undefined, inputs: [] as Array<Record<string, unknown>> }));
vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: object) => Object.assign(request, context.current),
}));
vi.mock('../middleware/governance-stepup.js', () => ({
  enforceGovernanceStepUp: vi.fn(async (_services: unknown, _request: unknown, input: unknown) => {
    stepUp.inputs.push(input);
  }),
}));
import { registerPiiConfigRoutes } from './pii-config.js';

/**
 * The owner's own change of PII redaction applies at once, loosening included, by session, key or chat. An agent may
 * only ask for a change, which a person always approves (the settings are every agent's). These used to ask for a
 * governance step-up (`pii_config_upsert`, `pii_config_reset`).
 */

const ROW = {
  operator_id: 'op_1',
  enabled: false,
  threshold: 0.9,
  countries: ['SE'],
  created_at: new Date('2026-11-01T00:00:00Z'),
  updated_at: new Date('2026-11-01T00:00:00Z'),
};

function app() {
  const server = Fastify({ logger: false });
  server.setErrorHandler(createErrorHandler());
  const services = {
    entitlements: { controlsEnabled: vi.fn(async () => true) },
    operatorPiiConfig: {
      getForOperator: vi.fn(async () => null),
      isLoosening: vi.fn(() => true),
      upsert: vi.fn(async () => ROW),
      reset: vi.fn(async () => true),
    },
    audit: { write: vi.fn(async () => undefined) },
    registries: { agentRequests: { get: () => asked.gate } },
  };
  registerPiiConfigRoutes(server, services as never);
  return { server, services };
}

/** A deployment that lets an agent ask, recording what it was asked; `refuse` stands for its own refusal (no Mission). */
function deploymentAsks(refuse?: Error) {
  asked.gate = async (_services, _request, input) => {
    asked.inputs.push(input as Record<string, unknown>);
    if (refuse) throw refuse;
  };
}

afterEach(() => {
  asked.gate = undefined;
  asked.inputs.length = 0;
  stepUp.inputs.length = 0;
  context.current = {};
});

describe('PUT /v1/pii/config', () => {
  it('applies a loosening change at once and asks no one', async () => {
    context.current = { operatorId: 'op_1' };
    const { server, services } = app();
    const response = await server.inject({
      method: 'PUT',
      url: '/v1/pii/config',
      payload: { enabled: false, threshold: 0.9, countries: ['SE'] },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json().direction).toBe('loosening');
    expect(stepUp.inputs).toEqual([]);
    expect(services.operatorPiiConfig.upsert).toHaveBeenCalledTimes(1);
    expect(services.audit.write).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'pii.config.upsert.loosening', outcome: 'success' }),
    );
  });

  it('still refuses an agent context where the deployment has no rule for its requests, and changes nothing', async () => {
    context.current = { operatorId: 'op_1', agentId: 'agt_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PUT', url: '/v1/pii/config', payload: { enabled: false } });
    expect(response.statusCode).toBe(403);
    expect(services.operatorPiiConfig.upsert).not.toHaveBeenCalled();
  });

  it('lets an agent ask, and a person always approves: the settings are every agent\'s', async () => {
    deploymentAsks();
    context.current = { operatorId: 'op_1', agentId: 'agt_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PUT', url: '/v1/pii/config', payload: { enabled: false } });
    expect(response.statusCode).toBe(200);
    expect(asked.inputs).toEqual([expect.objectContaining({ kind: 'pii.config', agentId: null, alwaysAsk: true })]);
    expect(services.operatorPiiConfig.upsert).toHaveBeenCalledTimes(1);
  });

  it('changes nothing when the deployment refuses the agent (no Mission) or holds it for a person', async () => {
    deploymentAsks(new ForbiddenError('No live Mission.'));
    context.current = { operatorId: 'op_1', agentId: 'agt_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PUT', url: '/v1/pii/config', payload: { enabled: false } });
    expect(response.statusCode).toBe(403);
    expect(services.operatorPiiConfig.upsert).not.toHaveBeenCalled();
  });
});

describe('DELETE /v1/pii/config', () => {
  it('resets at once and asks no one', async () => {
    context.current = { operatorId: 'op_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'DELETE', url: '/v1/pii/config' });
    expect(response.statusCode).toBe(200);
    expect(stepUp.inputs).toEqual([]);
    expect(services.operatorPiiConfig.reset).toHaveBeenCalledWith('op_1');
  });

  it('lets an agent ask for a reset, always for a person to approve', async () => {
    deploymentAsks();
    context.current = { operatorId: 'op_1', agentId: 'agt_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'DELETE', url: '/v1/pii/config' });
    expect(response.statusCode).toBe(200);
    expect(asked.inputs).toEqual([expect.objectContaining({ kind: 'pii.config_reset', agentId: null, alwaysAsk: true })]);
    expect(services.operatorPiiConfig.reset).toHaveBeenCalledWith('op_1');
  });
});
