// An agent asking for a change that used to be the owner's alone, on a route the owner uses.
//
// Owners do not set things up by hand: they have no code, and the Console has no screen for most settings. So an agent
// asks STACK for what it needs on the owner's own route, and the deployment decides whether that is allowed and who, if
// anyone, approves it (`registries.agentRequests`). The engine has no such rule: on an install, an agent context is
// refused on these routes, as before.
//
// Two rules hold whatever the deployment does:
//   - an agent asks only for changes to itself. A route that changes one agent's settings names that agent, and any
//     other agent is refused;
//   - a change that reaches past the asking agent (the customer's default, every agent's settings) always waits for a
//     person, whatever the trust switch says.

import type { FastifyReply, FastifyRequest } from 'fastify';
import { ForbiddenError } from '@stack/shared';
import type { Services } from '../config/wiring/services-type.js';
import { requireOperatorAdmin } from '../middleware/require-platform.js';

export interface AgentRequest {
  /** What is asked for, as `area.change`: `control_policy.set`, `pii.config`. Part of the audit action and the approval. */
  kind: string;
  /** The agent whose settings change, or null for a change to the whole customer (always asks a person). */
  agentId: string | null;
  /** What is asked for, in STACK's words, for the owner's approval card: "turning off PII redaction for this agent". */
  what: string;
  /** The exact request the approval binds: another request is another payload. */
  payload: Record<string, unknown>;
  /**
   * A person approves it whatever the trust switch says. Set for anything that loosens a guard on the agent (a policy, a
   * limit, redaction, a detector, a grant, a skill, wider access) or speaks for the owner.
   */
  alwaysAsk?: boolean;
}

/** The deployment's rule for an agent's request. Throws to refuse or to hold it for a person. */
export type AgentRequestGate = (services: Services, request: FastifyRequest, input: AgentRequest & { alwaysAsk: boolean }) => Promise<void>;

/** The key the one gate is registered under. */
export const AGENT_REQUEST_GATE = 'gate';

/**
 * The preHandler of a route both the owner and an agent asking for itself may call: an agent context passes on to the
 * handler, which must call `admitAgentRequest`; any other caller is held to owner or admin, as before.
 */
export async function ownerAdminOrAgentRequest(request: FastifyRequest, reply: FastifyReply): Promise<void> {
  if (request.agentId !== undefined) return;
  await requireOperatorAdmin(request, reply);
}

/**
 * Admits an agent's request. Does nothing for the owner (the preHandler already held them to owner or admin). For an
 * agent: refused when it asks about another agent or when the deployment has no rule; otherwise the deployment's rule
 * decides, and a change to the whole customer always waits for a person.
 */
export async function admitAgentRequest(services: Services, request: FastifyRequest, input: AgentRequest): Promise<void> {
  if (request.agentId === undefined) return;
  if (input.agentId !== null && input.agentId !== request.agentId) {
    throw new ForbiddenError('An agent asks only for changes to itself. Name your own agent id.');
  }
  const gate = services.registries.agentRequests.get(AGENT_REQUEST_GATE);
  if (!gate) throw new ForbiddenError('Agents cannot ask for this change on this deployment.');
  await gate(services, request, { ...input, alwaysAsk: input.alwaysAsk === true || input.agentId === null });
}
