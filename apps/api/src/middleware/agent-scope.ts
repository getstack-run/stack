import type { FastifyRequest } from 'fastify';
import { ForbiddenError } from '@stack/shared';

/**
 * What a watched agent may read of the account, in one rule (decision of 21 November 2026): itself, its teammates' names and
 * ids, and what is scoped to it. Never the owner's profile, the audit log of the account, other agents' Passports,
 * Missions or usage, or the account's money and settings.
 *
 * For a read that takes an optional agent filter: an agent's call is always filtered to itself, and naming another
 * agent is refused in words. The principal comes from the verified auth context (`request.agentId`), never from the query.
 */
export function scopeToCallerAgent(request: Pick<FastifyRequest, 'agentId'>, requestedAgentId?: string): string | undefined {
  if (!request.agentId) return requestedAgentId;
  if (requestedAgentId && requestedAgentId !== request.agentId) {
    throw new ForbiddenError('An agent can read only its own records here, not another agent\'s.');
  }
  return request.agentId;
}

/** An agent's own id, or a refusal in words for any other agent's: for a read keyed by an agent id in the path. */
export function assertCallerAgentOwns(request: Pick<FastifyRequest, 'agentId'>, agentId: string): void {
  if (request.agentId && request.agentId !== agentId) {
    throw new ForbiddenError('An agent can read only its own records here, not another agent\'s.');
  }
}
