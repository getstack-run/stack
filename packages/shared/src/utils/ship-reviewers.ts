// STACK's own reviewer agents and what each reviews. Read here once, for the API and the
// worker, from the same settings STACK's agent team is set up with. An install leaves them unset and has no reviewer.

/** The two reviews every commit needs before it is built or shipped. */
export const SHIP_REVIEWER_ROLES = ['code_reviewer', 'security_reviewer'] as const;
export type ShipReviewerRole = (typeof SHIP_REVIEWER_ROLES)[number];

/** Every agent a review is taken from, and its role. Null: it can reject, and its approval counts for nothing. */
export type ShipReviewers = ReadonlyMap<string, ShipReviewerRole | null>;

const AGENT_ID = /^agt_[A-Za-z0-9_-]{1,64}$/;

/**
 * Reads the pinned reviewers. Fail closed: no reviewer at all when the list is unset, holds an entry that is not an agent id or names
 * the build lane's agent, or without a system operator. A role names one agent of the list; named for both roles, that agent has
 * neither. Pure.
 */
export function readShipReviewers(settings: {
  list: string | undefined;
  codeReviewer: string | undefined;
  securityReviewer: string | undefined;
  laneAgent: string | undefined;
  systemOperator: string | undefined;
}): ShipReviewers {
  const ids = (settings.list ?? '').split(',').map((id) => id.trim()).filter((id) => id.length > 0);
  const lane = settings.laneAgent?.trim();
  if (!settings.systemOperator || ids.length === 0 || ids.some((id) => !AGENT_ID.test(id) || id === lane)) return new Map();
  const code = settings.codeReviewer?.trim();
  const security = settings.securityReviewer?.trim();
  const roleOf = (id: string): ShipReviewerRole | null => {
    if (code === security) return null;
    return id === code ? 'code_reviewer' : id === security ? 'security_reviewer' : null;
  };
  return new Map(ids.map((id) => [id, roleOf(id)]));
}
