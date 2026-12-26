import type { FastifyRequest } from 'fastify';
import type { AuditContext } from '@stack/vault';
import { ids, type AuditActor } from '@stack/shared';

/**
 * Who is making the request, from the verified auth context (never from a body or query): an agent (a Passport or the
 * agent's own key), a team member, or the account's owner.
 */
export function requestActor(request: FastifyRequest): AuditActor {
  if (request.agentId) return { kind: 'agent', id: request.agentId };
  if (request.memberId) return { kind: 'member', id: request.memberId };
  return { kind: 'owner', id: request.operatorId ?? 'anonymous' };
}

/**
 * Build an AuditContext from a Fastify request.
 * For operator-level operations where no agent or passport exists,
 * sentinel values are used to keep the audit chain intact.
 */
export function auditCtx(
  request: FastifyRequest,
  overrides?: { agent_id?: string; passport_jti?: string; trace_id?: string },
): AuditContext {
  return {
    trace_id: overrides?.trace_id ?? request.id ?? ids.session(),
    span_id: ids.session(),
    operator_id: request.operatorId ?? 'anonymous',
    agent_id: overrides?.agent_id ?? 'system',
    passport_jti: overrides?.passport_jti ?? 'none',
    actor: requestActor(request),
  };
}

