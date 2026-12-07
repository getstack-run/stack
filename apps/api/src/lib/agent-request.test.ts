import { describe, expect, it, vi } from 'vitest';
import type { FastifyRequest } from 'fastify';
import { ForbiddenError } from '@stack/shared';
import { SealedMap } from '../config/registries.js';
import type { Services } from '../config/wiring/services-type.js';
import { AGENT_REQUEST_GATE, admitAgentRequest, type AgentRequestGate } from './agent-request.js';

function servicesWith(gate?: AgentRequestGate): Services {
  const agentRequests = new SealedMap<AgentRequestGate>('agent requests');
  if (gate) agentRequests.register(AGENT_REQUEST_GATE, gate);
  return { registries: { agentRequests } } as unknown as Services;
}

const asAgent = (agentId: string | undefined) => ({ agentId, operatorId: 'op_1' }) as unknown as FastifyRequest;
const ask = { kind: 'pii.config', what: 'turning off PII redaction', payload: { enabled: false } };

describe('admitAgentRequest', () => {
  it('does nothing for the owner', async () => {
    const gate = vi.fn<AgentRequestGate>(async () => undefined);
    await admitAgentRequest(servicesWith(gate), asAgent(undefined), { ...ask, agentId: 'agt_1' });
    expect(gate).not.toHaveBeenCalled();
  });

  it('refuses an agent asking about another agent, before the deployment is asked', async () => {
    const gate = vi.fn<AgentRequestGate>(async () => undefined);
    await expect(admitAgentRequest(servicesWith(gate), asAgent('agt_1'), { ...ask, agentId: 'agt_2' })).rejects.toBeInstanceOf(ForbiddenError);
    expect(gate).not.toHaveBeenCalled();
  });

  it('refuses every agent where the deployment has no rule (an install)', async () => {
    await expect(admitAgentRequest(servicesWith(), asAgent('agt_1'), { ...ask, agentId: 'agt_1' })).rejects.toBeInstanceOf(ForbiddenError);
  });

  it('hands its own change to the deployment, asking a person only when the route says so', async () => {
    const gate = vi.fn<AgentRequestGate>(async () => undefined);
    await admitAgentRequest(servicesWith(gate), asAgent('agt_1'), { ...ask, agentId: 'agt_1' });
    expect(gate.mock.calls[0]?.[2]).toMatchObject({ kind: 'pii.config', agentId: 'agt_1', alwaysAsk: false });
    await admitAgentRequest(servicesWith(gate), asAgent('agt_1'), { ...ask, agentId: 'agt_1', alwaysAsk: true });
    expect(gate.mock.calls[1]?.[2]).toMatchObject({ alwaysAsk: true });
  });

  it('always asks a person for a change to the whole customer', async () => {
    const gate = vi.fn<AgentRequestGate>(async () => undefined);
    await admitAgentRequest(servicesWith(gate), asAgent('agt_1'), { ...ask, agentId: null, alwaysAsk: false });
    expect(gate.mock.calls[0]?.[2]).toMatchObject({ agentId: null, alwaysAsk: true });
  });

  it('passes a refusal or a hold of the deployment on', async () => {
    const held = new ForbiddenError('held for a person');
    await expect(admitAgentRequest(servicesWith(async () => { throw held; }), asAgent('agt_1'), { ...ask, agentId: 'agt_1' })).rejects.toBe(held);
  });
});
