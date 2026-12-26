import type { FastifyRequest } from 'fastify';
import { ForbiddenError, ServiceUnavailableError, StackError, safeErrorSummary } from '@stack/shared';
import type { Services } from '../config/services.js';
import { isLanePassportAgent } from './auth.js';

/**
 * An owner acting for one of their agents. The owner's own credential (an API key, a Console session, an OAuth token
 * from a chat) that also presents an agent's Passport in `X-Passport-Token` does the action as that agent, exactly as if
 * the agent had called with its own credential and that Passport: from here on the request is an agent's
 * (`request.agentId`), so every route admits it under the agent's Mission, meters it, puts it to the customer's decider,
 * applies the agent's visibility and limits, and records the agent as the actor.
 *
 * The Passport must be live (signature, expiry, revocation: `passport.verify`) and belong to the same customer as the
 * credential. Any other Passport (another customer's, revoked, expired, made for a workspace command or for platform
 * staff) refuses the call; it is never ignored and never falls back to the owner. The adopted agent carries none of the
 * operator's authority flags: it is no admin, no staff, no partner and no Console session, and governance routes
 * refuse an agent context.
 *
 * A request that already is an agent's (an agent JWT, a Passport as the bearer) is left as it is.
 */
export async function adoptPassportAgent(services: Pick<Services, 'passport' | 'agent'>, request: FastifyRequest): Promise<void> {
  if (request.agentId !== undefined) return;
  const token = request.headers['x-passport-token'];
  if (token === undefined) return;
  if (typeof token !== 'string' || token === '') throw new ForbiddenError('Passport cannot authorize this action');

  let claims: Awaited<ReturnType<Services['passport']['verify']>>;
  try {
    claims = await services.passport.verify(token);
  } catch (err) {
    // A Passport that is not valid is said so; a dependency that is down is a 503, never a refusal of the credential.
    if (err instanceof StackError && !(err instanceof ServiceUnavailableError)) throw err;
    request.log.error({ err: safeErrorSummary(err) }, 'passport verification infrastructure failure - failing 503');
    if (err instanceof ServiceUnavailableError) throw err;
    throw new ServiceUnavailableError('Authentication backend temporarily unavailable, please retry');
  }

  if (
    claims.stk.operator_id !== request.operatorId ||
    claims.stk.workspace_command ||
    claims.stk.platform_intent
  ) {
    throw new ForbiddenError('Passport cannot authorize this action');
  }
  // The build lane agent's Passport reaches the lane routes only, never by way of an owner's credential.
  if ((await isLanePassportAgent(services, request, claims)).lane) throw new ForbiddenError('Passport cannot authorize this action');

  request.agentId = claims.stk.agent_id;
  request.isAdmin = false;
  request.isPlatformStaff = false;
  request.isPartner = false;
  // Nor is it a person signed in to the Console: a route that trusts a browser session (the governance step-up, the
  // trust switch, a wallet owner's sign-in) must not take an agent's request for one.
  request.isDashboardSession = false;
}
