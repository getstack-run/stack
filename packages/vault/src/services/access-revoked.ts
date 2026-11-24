// Telling the services beside the API that a credential of an operator, other than a Passport, has ended.
//
// A Passport's revocation is announced on `stack:revoked` (passport/revoke.ts). The API's other credentials end through
// other doors (an OAuth token's family, an MCP session, an API key replaced, a member removed or changed, an account
// suspended or closed), and a service that keeps what it learned about a bearer for a few seconds (the MCP server keeps the
// answer of `GET /v1/auth/context` per bearer) must drop it when one of them ends, not when its few seconds are up.
//
// The message is the existing `bulk_operator` event with `revoked_count` 0 and a `reason` that begins `access:`:
// it names the operator and the kind of credential, and nothing else (no token, no key, no member, no bearer). Every
// subscriber of the channel already treats a message of the channel as a hint to drop what it cached
// (spec/passport/SPEC.md section 10.2), and a new event `type` would be one an older subscriber that validates
// the union strictly does not know. Nothing is revoked by it: the credential's own rows already say so, and a subscriber that
// ignores it loses nothing but speed.
//
// Best effort, after the change has committed: a failed publish never undoes or fails the change (the credential's rows are
// what every check reads) and is logged without anything the change was about.

import type { Redis } from 'ioredis';
import { RevocationEvent } from '@stack/shared';
import { REVOCATION_CHANNEL } from './passport/types.js';

/** What ended. */
export type AccessKind = 'oauth_token' | 'api_key' | 'mcp_session' | 'member' | 'operator' | 'session' | 'agent';

/** The `reason` of the message for a kind of credential: `access:` and the kind. */
export const accessRevokedReason = (kind: AccessKind): string => `access:${kind}`;

export async function announceAccessRevoked(
  redis: Pick<Redis, 'publish'>,
  input: { operatorId: string; kind: AccessKind; now?: number },
): Promise<void> {
  const event = RevocationEvent.parse({
    type: 'bulk_operator',
    operator_id: input.operatorId,
    revoked_count: 0,
    reason: accessRevokedReason(input.kind),
    at: input.now ?? Date.now(),
  });
  try {
    await redis.publish(REVOCATION_CHANNEL, JSON.stringify(event));
  } catch {
    // The change is committed and every check reads its rows; a message not sent costs the subscribers a few seconds.
    console.error('[access-revoked] the announcement could not be published');
  }
}
