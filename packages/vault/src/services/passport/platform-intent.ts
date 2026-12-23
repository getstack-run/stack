import { ForbiddenError, type PlatformIntent } from '@stack/shared';
import type { PassportContext, PassportIssueCaller, PassportRefreshCaller } from './types.js';

/**
 * Who may hold a platform Passport (`platform_intent`), which opens STACK's own `/v1/admin` routes.
 *
 * A platform Passport is issued and renewed by the platform-staff owner's own credential: the operator's key, its
 * Console session, or an OAuth token that itself reaches the staff routes. An agent's credential (its key, a session STACK
 * made for it, or a Passport) never takes one for `staff`: an agent key sits on a machine, and a stolen one must not
 * become staff access. The one exception is `monitor`, for an agent the deployment names in its configuration
 * (`platformMonitorAgentIds`), and only for that agent itself. Anything the caller did not prove is refused.
 */
export function assertPlatformIntentIssuer(
  ctx: Pick<PassportContext, 'platformMonitorAgentIds'>,
  platformIntent: PlatformIntent,
  agentId: string,
  caller: PassportIssueCaller | undefined,
): void {
  if (!caller) throw new ForbiddenError('A platform Passport is issued only for a caller the API identified');
  if (caller.kind === 'owner') {
    if (!caller.staff) {
      throw new ForbiddenError("A platform Passport is issued only with the platform-staff owner's own credential");
    }
    return;
  }
  if (caller.kind === 'passport') {
    throw new ForbiddenError('A Passport cannot issue a platform Passport');
  }
  if (
    platformIntent !== 'monitor' ||
    caller.agentId !== agentId ||
    !isPlatformMonitorAgent(ctx, agentId)
  ) {
    throw new ForbiddenError("An agent's own credential cannot issue a platform Passport");
  }
}

/**
 * Whether a refresh may renew a platform Passport for this caller. The owner's credential that reaches the staff
 * routes renews it; the agent named for `monitor` renews its own `monitor` Passport with its key or that Passport;
 * nothing else does (the token alone, a member, any other agent). A platform Passport is never downgraded to an
 * ordinary one: it carries no Mission, so a refusal here is the only answer.
 */
export function assertPlatformIntentRenewal(
  ctx: Pick<PassportContext, 'platformMonitorAgentIds'>,
  platformIntent: PlatformIntent,
  agentId: string,
  caller: PassportRefreshCaller,
): void {
  if (caller.kind === 'owner') {
    if (caller.staff === true) return;
    throw new ForbiddenError("A platform Passport is renewed only with the platform-staff owner's own credential");
  }
  if (
    (caller.kind === 'agent_key' || caller.kind === 'agent_session' || caller.kind === 'passport') &&
    platformIntent === 'monitor' &&
    isPlatformMonitorAgent(ctx, agentId)
  ) {
    return;
  }
  throw new ForbiddenError("A platform Passport is renewed only with the platform-staff owner's own credential");
}

function isPlatformMonitorAgent(ctx: Pick<PassportContext, 'platformMonitorAgentIds'>, agentId: string): boolean {
  return (ctx.platformMonitorAgentIds ?? []).includes(agentId);
}
