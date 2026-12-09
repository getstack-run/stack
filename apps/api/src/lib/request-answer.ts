// What the engine tells a deployment about each answer it finished: the route template, the status, for a 501 the vault service whose
// credential was missing, and for an answer refused because an outside service refused the deployment's own account (`refusedBy`)
// that service and who was refused. The deployment's own seam (`ApiExtension.observeRequestEnd`) counts and records them; the engine
// only reports.

import type { FastifyInstance } from 'fastify';
import { safeRouteTemplate } from '@stack/shared';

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
  }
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
      });
    } catch {
      // Observing an answer never fails it.
    }
  });
}
