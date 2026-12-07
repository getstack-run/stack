import { vi } from 'vitest';

/** The two reads of control reviews the outbound hold makes: no review binds the send. Merged into a test's own `controlReviews`. */
export function noOutboundReview() {
  return {
    latestForCall: vi.fn(async (): Promise<null> => null),
    get: vi.fn(async (): Promise<null> => null),
    pendingCount: vi.fn(async () => 0),
  };
}

/** The trust switch on "Ask first", which a test of an outbound hold needs: under "Trust my agents" nothing is held. */
export function askingFirst() {
  return { resolveInForce: vi.fn(async () => ({ trust: 'ask_first' as const, source: 'account' as const, chosenByPerson: true })) };
}

/**
 * The services a deployment's outbound hold reads, answering as an account where nothing a
 * test sends is held: no policy lists, every party approved and written to before, no drive read on the Mission, no review of the
 * send. A route test that is not about the outbound hold spreads these under its own fakes, so the hold, which fails closed on a
 * service it cannot read, lets the send through. A test that is about it overrides one.
 */
export function outboundNothingHeld() {
  return {
    controlPolicies: { effective: vi.fn(async (): Promise<null> => null) },
    mission: { findById: vi.fn(async (): Promise<null> => null) },
    approvedRecipients: { isApproved: vi.fn(async () => true), remember: vi.fn(async () => undefined), pruneOtherKeys: vi.fn(async () => 0) },
    passportClaimsRepo: { findObservedContentForFlow: vi.fn(async (): Promise<never[]> => []) },
    controlReviews: noOutboundReview(),
    trust: { resolveInForce: vi.fn(async () => ({ trust: 'trust_agents' as const, source: 'account' as const, chosenByPerson: true })) },
    securityEvent: { record: vi.fn(async () => undefined) },
    ownerContacts: { of: vi.fn(async () => ({ parties: [], domains: [] })) },
  };
}
