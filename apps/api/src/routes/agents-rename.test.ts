import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConflictError, ForbiddenError } from '@stack/shared';
import { createErrorHandler } from '../middleware/error-handler.js';

const context = vi.hoisted(() => ({ current: {} as Record<string, unknown> }));
const stepUp = vi.hoisted(() => ({ inputs: [] as unknown[] }));
// The deployment's rule for an agent's request (`lib/agent-request.ts`): none on an install, a recorder here.
const asked = vi.hoisted(() => ({ gate: undefined as ((...args: unknown[]) => Promise<void>) | undefined, inputs: [] as Array<Record<string, unknown>> }));
vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: object) => Object.assign(request, context.current),
  createEnrollmentAuthMiddleware: () => async (request: object) => Object.assign(request, context.current),
  claimEnrollmentTicket: vi.fn(),
  enrollmentTicketClaimKey: vi.fn(),
  releaseEnrollmentTicketClaim: vi.fn(),
}));
vi.mock('../middleware/governance-stepup.js', () => ({
  enforceGovernanceStepUp: vi.fn(async (_services: unknown, _request: unknown, input: unknown) => {
    stepUp.inputs.push(input);
  }),
}));
import { registerAgentRoutes } from './agents.js';

/**
 * Renaming and re-describing an agent: the owner's or an admin member's call, no approval (it changes no authority),
 * one audit row, a taken name answers 409 and a request that names nothing to change says what can be changed.
 */

const AGENT = { id: 'agt_1', name: 'invoice-bot', description: null, operator_id: 'op_1' };

function app(update = vi.fn(async (_id: string, _op: string, input: Record<string, unknown>) => ({ ...AGENT, ...input }))) {
  const server = Fastify({ logger: false });
  server.setErrorHandler(createErrorHandler());
  const services = {
    agent: {
      getById: vi.fn(async () => ({ ...AGENT, status: 'active', skill_access_mode: 'none', allowed_skills: [], eval_traffic: false })),
      update,
    },
    audit: { write: vi.fn(async () => undefined) },
    registries: { agentRequests: { get: () => asked.gate } },
  };
  registerAgentRoutes(server, services as never);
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

describe('PATCH /v1/agents/:id, name and description', () => {
  it('renames and re-describes for the owner with no approval, and writes the audit row', async () => {
    context.current = { operatorId: 'op_1', operatorTier: 'free' };
    const { server, services } = app();
    const response = await server.inject({
      method: 'PATCH',
      url: '/v1/agents/agt_1',
      payload: { name: 'billing-bot', description: 'Pays the invoices' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ name: 'billing-bot', description: 'Pays the invoices' });
    expect(stepUp.inputs).toEqual([]);
    expect(services.agent.update).toHaveBeenCalledWith('agt_1', 'op_1', { name: 'billing-bot', description: 'Pays the invoices' });
    expect(services.audit.write).toHaveBeenCalledWith(expect.objectContaining({ action: 'agent.update', outcome: 'success' }));
  });

  it('clears the description with null', async () => {
    context.current = { operatorId: 'op_1', operatorTier: 'free' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { description: null } });
    expect(response.statusCode).toBe(200);
    expect(services.agent.update).toHaveBeenCalledWith('agt_1', 'op_1', { description: null });
  });

  it('answers 409 when the name is taken', async () => {
    context.current = { operatorId: 'op_1', operatorTier: 'free' };
    const { server } = app(vi.fn(async () => { throw new ConflictError('Agent "billing-bot" already exists'); }));
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { name: 'billing-bot' } });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.message).toBe('Agent "billing-bot" already exists');
  });

  it('refuses a name that is not one, before anything is changed', async () => {
    context.current = { operatorId: 'op_1', operatorTier: 'free' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { name: 'Not A Name' } });
    expect(response.statusCode).toBe(400);
    expect(services.agent.update).not.toHaveBeenCalled();
  });

  it('lets an admin member rename, and refuses a standard member', async () => {
    context.current = { operatorId: 'op_1', operatorTier: 'free', memberId: 'mem_1', memberRole: 'admin' };
    const admin = app();
    expect((await admin.server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { name: 'billing-bot' } })).statusCode).toBe(200);

    context.current = { operatorId: 'op_1', operatorTier: 'free', memberId: 'mem_2', memberRole: 'standard' };
    const standard = app();
    const refused = await standard.server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { description: 'x' } });
    expect(refused.statusCode).toBe(403);
    expect(standard.services.agent.update).not.toHaveBeenCalled();
  });

  it('refuses an agent\'s own context where the deployment has no rule for its requests', async () => {
    context.current = { operatorId: 'op_1', operatorTier: 'free', agentId: 'agt_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { name: 'billing-bot' } });
    expect(response.statusCode).toBe(403);
    expect(services.agent.update).not.toHaveBeenCalled();
  });

  it('lets an agent ask to rename itself, under the trust switch (no guard loosens)', async () => {
    deploymentAsks();
    context.current = { operatorId: 'op_1', operatorTier: 'free', agentId: 'agt_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { name: 'billing-bot' } });
    expect(response.statusCode).toBe(200);
    expect(asked.inputs).toEqual([expect.objectContaining({ kind: 'agent.update', agentId: 'agt_1', alwaysAsk: false })]);
    expect(stepUp.inputs).toEqual([]);
    expect(services.agent.update).toHaveBeenCalledTimes(1);
  });

  it('always asks a person when an agent asks to widen its own skill access', async () => {
    deploymentAsks();
    context.current = { operatorId: 'op_1', operatorTier: 'free', agentId: 'agt_1' };
    const { server } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { skill_access_mode: 'all' } });
    expect(response.statusCode).toBe(200);
    expect(asked.inputs).toEqual([expect.objectContaining({ kind: 'agent.update', agentId: 'agt_1', alwaysAsk: true })]);
  });

  it('refuses an agent asking to change another agent, before the deployment is asked', async () => {
    deploymentAsks();
    context.current = { operatorId: 'op_1', operatorTier: 'free', agentId: 'agt_2' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { name: 'billing-bot' } });
    expect(response.statusCode).toBe(403);
    expect(asked.inputs).toEqual([]);
    expect(services.agent.update).not.toHaveBeenCalled();
  });

  it('changes nothing when the deployment refuses the agent (no Mission)', async () => {
    deploymentAsks(new ForbiddenError('No live Mission.'));
    context.current = { operatorId: 'op_1', operatorTier: 'free', agentId: 'agt_1' };
    const { server, services } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: { name: 'billing-bot' } });
    expect(response.statusCode).toBe(403);
    expect(services.agent.update).not.toHaveBeenCalled();
  });

  it('names the fields that can be changed when the request carries none', async () => {
    context.current = { operatorId: 'op_1', operatorTier: 'free' };
    const { server } = app();
    const response = await server.inject({ method: 'PATCH', url: '/v1/agents/agt_1', payload: {} });
    expect(response.statusCode).toBe(400);
    const error = response.json().error as { message: string; details?: { fields: string[] } };
    expect(error.message).toContain('No fields to update');
    expect(error.message).toContain('name');
    expect(error.message).toContain('description');
    expect(error.details?.fields).toContain('status');
  });
});
