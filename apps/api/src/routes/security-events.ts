import type { FastifyInstance } from 'fastify';
import { auditCtx } from '../middleware/audit.js';
import { denyAgentContexts } from '../middleware/require-platform.js';
import type { Services } from '../config/services.js';
import { createAuthMiddleware } from '../middleware/auth.js';
import { NotFoundError, ForbiddenError, InvalidRequestError, oneLine, summarizeSecurityEventsAnswer } from '@stack/shared';
import { admitAgentRequest } from '../lib/agent-request.js';

export function registerSecurityEventRoutes(app: FastifyInstance, services: Services) {
  const auth = createAuthMiddleware(services);

  // List unresolved security events (paginated, filterable).
  //
  // Synthetic agents (sandbox runner + smoke-test pseudo-agents like 'oauth')
  // are filtered out by default — their detector firings are working-as-designed
  // noise, not real-customer signals. Pass `?include_synthetic=true` to see them.
  // The filter does NOT apply when the caller filters by a specific `agent_id`
  // — explicit lookup wins (the agent activity tab in the dashboard relies on
  // this so a sandbox agent's own page can still show its events).
  app.get<{
    Querystring: {
      agent_id?: string;
      page?: string;
      limit?: string;
      include_synthetic?: string;
      view?: string;
    };
  }>(
    '/v1/security-events',
    { preHandler: [auth, denyAgentContexts] },
    async (request) => {
      // Only an operator principal; member sessions and member OAuth are denied.
      if (request.memberId) {
        throw new ForbiddenError('Security events can be read by the account owner only: this sign-in is a team member\'s. Ask the account owner.');
      }

      // `view=summary` answers each event as a summary (id, agent, signal, severity, a short message, when); no view, or `full`,
      // answers every field as ever.
      const view = request.query.view;
      if (view !== undefined && view !== 'summary' && view !== 'full') throw new InvalidRequestError('view must be summary or full');

      const page = Math.max(1, parseInt(request.query.page ?? '1', 10));
      // Cap 500, raised from 100: the console folds identical events into
      // one card, and a week of the /attack front line alone is a few
      // hundred rows - a 100-row fetch made the queue understate a real
      // fleet (190 unresolved read as "100"). Rows are small (~800B);
      // 500 is a ~400KB worst-case response, still one query.
      const limit = Math.min(500, Math.max(1, parseInt(request.query.limit ?? '50', 10)));
      const includeSynthetic =
        request.query.include_synthetic === 'true' || request.query.include_synthetic === '1';
      const excludeSynthetic = !includeSynthetic;

      // An agent id that is not one of this account's agents is refused by name; answering an empty list beside the whole
      // account's count would read as "this agent has events, and 381 are open".
      if (request.query.agent_id) await services.agent.getById(request.query.agent_id, request.operatorId);

      const events = await services.securityEvent.getUnresolved(request.operatorId, {
        agentId: request.query.agent_id,
        page,
        limit,
        excludeSynthetic,
      });

      const unresolvedCount = await services.securityEvent.countUnresolved(
        request.operatorId,
        { excludeSynthetic },
      );

      const answer = {
        events,
        unresolved_count: unresolvedCount,
        page,
        limit,
      };
      return view === 'summary' ? summarizeSecurityEventsAnswer(answer) : answer;
    },
  );

  // Get a specific security event
  app.get<{ Params: { id: string } }>(
    '/v1/security-events/:id',
    { preHandler: [auth, denyAgentContexts] },
    async (request) => {
      if (request.memberId) {
        throw new ForbiddenError('Security events require operator access');
      }

      const event = await services.securityEvent.getById(request.params.id);
      if (!event || event.operator_id !== request.operatorId) {
        throw new NotFoundError('SecurityEvent', request.params.id);
      }
      return event;
    },
  );

  // Resolve (mark as reviewed). The owner, or the agent an event is about asking for it (`lib/agent-request.ts`): it
  // clears a finding against itself, so a person always approves. An event about another agent, or about none, it may
  // not ask about, and that reads the same as one that does not exist.
  app.post<{ Params: { id: string } }>(
    '/v1/security-events/:id/resolve',
    { preHandler: [auth] },
    async (request) => {
      const start = Date.now();
      if (request.memberId) {
        throw new ForbiddenError('Security events require operator access');
      }
      if (request.agentId !== undefined) {
        const event = await services.securityEvent.getById(request.params.id);
        if (!event || event.operator_id !== request.operatorId || event.agent_id !== request.agentId) {
          throw new NotFoundError('SecurityEvent', request.params.id);
        }
        await admitAgentRequest(services, request, {
          kind: 'security_event.resolve',
          agentId: request.agentId,
          what: `marking the security event ${request.params.id} about itself (${oneLine(event.signal_type)}, ${oneLine(event.severity)}) as resolved`,
          payload: { event_id: request.params.id },
          alwaysAsk: true,
        });
      }

      const result = await services.securityEvent.resolveEvent(request.params.id, request.operatorId);
      if (!result) {
        throw new NotFoundError('SecurityEvent', request.params.id);
      }

      // Resolving an event is a governance decision by a human, and the
      // Console tells the operator their decision is signed into the chain.
      // That was not true before this write existed: the handler mutated the
      // row and returned, so an Article 12/14 surface was claiming a chain
      // entry that was never made. The claim is now backed.
      await services.audit.write({
        ctx: auditCtx(request),
        layer: 'vault',
        action: 'security_event.resolve',
        outcome: 'success',
        duration_ms: Date.now() - start,
      });

      return { resolved: true, id: request.params.id };
    },
  );
}
