// What the engine tells a deployment about each answer it finished: the route template, the status, for a 501 the vault service whose
// credential was missing, and for an answer refused because an outside service refused the deployment's own account (`refusedBy`)
// that service and who was refused. The deployment's own seam (`ApiExtension.observeRequestEnd`) counts and records them; the engine
// only reports. For an answer of 500 or above that the error handler wrote (never a 501, and never an answer passed through from
// someone else's server) it also reports `fault`: the error's code, its fixed reason when it carries one, and the outside service
// that failed when the error names it.

import type { FastifyInstance } from 'fastify';
import { safeRouteTemplate, type UpstreamFault } from '@stack/shared';

declare module 'fastify' {
  interface FastifyRequest {
    /**
     * Set by the error handler when the answer was a NotConfiguredError that names the vault service whose credential is missing.
     * Read by the end-of-request observer; never on the wire.
     */
    notConfiguredService?: string;
    /**
     * Set by the error handler when the answer was a STACK-side refusal that names the outside service that refused the deployment's
     * own account (`StackError.refusedBy`). Read by the end-of-request observer; never on the wire.
     */
    refusedBy?: string;
    /**
     * Set by the error handler when the answer was a failure on the deployment's side (500 or above, not a 501). Read by the
     * end-of-request observer; never on the wire.
     */
    answerFault?: AnswerFault;
  }
}

/** A failure on the deployment's side, in fixed words: the error's code, its reason, and the outside service that failed. */
export interface AnswerFault {
  /** The error's stable code (`SERVICE_UNAVAILABLE`), or `INTERNAL_ERROR` for an error nobody expected. */
  readonly code: string;
  /** The error's own `details.reason` when it is a fixed word (`store_unavailable`); never free text. */
  readonly reason?: string;
  readonly upstream?: UpstreamFault;
}

const FAULT_REASON = /^[a-z0-9_.:-]{1,64}$/;

/** The fault of an error answered with `statusCode`, or undefined when the answer is not a failure on the deployment's side. */
export function answerFaultOf(statusCode: number, code: string, details?: Record<string, unknown>, upstream?: UpstreamFault): AnswerFault | undefined {
  if (statusCode < 500 || statusCode === 501) return undefined;
  const reason = details?.['reason'];
  return {
    code,
    ...(typeof reason === 'string' && FAULT_REASON.test(reason) ? { reason } : {}),
    ...(upstream ? { upstream } : {}),
  };
}

/** The route of a request no registered route matched (or whose template is not a registered one). */
const UNMATCHED_ROUTE = 'unmatched';

export interface RequestAnswer {
  /** A registered route template, else `unmatched`: never a URL, a path with ids or a query. */
  readonly route: string;
  readonly statusCode: number;
  /** For a 501 answered from a NotConfiguredError: the id of the vault service whose credential is missing. */
  readonly notConfiguredService?: string;
  /** For a STACK-side refusal by an outside service: that service and who was refused. Ids only, for the deployment's record. */
  readonly refusal?: { readonly by: string; readonly operatorId: string; readonly agentId: string | null };
  /** For a failure on the deployment's side that the error handler answered: what failed, in fixed words. */
  readonly fault?: AnswerFault;
}

/** Calls `observe` with each finished answer. The observer must not throw; a throw is swallowed so no request is ever affected. */
export function registerRequestAnswerObserver(app: FastifyInstance, observe: (answer: RequestAnswer) => void): void {
  app.addHook('onResponse', async (request, reply) => {
    try {
      const route = safeRouteTemplate(request.routeOptions?.url) ?? UNMATCHED_ROUTE;
      observe({
        route,
        statusCode: reply.statusCode,
        ...(request.notConfiguredService ? { notConfiguredService: request.notConfiguredService } : {}),
        ...(request.refusedBy && request.operatorId
          ? { refusal: { by: request.refusedBy, operatorId: request.operatorId, agentId: request.agentId ?? null } }
          : {}),
        ...(request.answerFault && reply.statusCode >= 500 ? { fault: request.answerFault } : {}),
      });
    } catch {
      // Observing an answer never fails it.
    }
  });
}
