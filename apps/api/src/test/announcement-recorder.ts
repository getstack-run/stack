import { expect, vi } from 'vitest';
import { RevocationEvent } from '@stack/shared';

/** A Redis double that records what is published on `stack:revoked`. */
export function redis() {
  const published: Array<{ channel: string; event: Record<string, unknown> }> = [];
  return {
    published,
    publish: vi.fn(async (channel: string, message: string) => {
      published.push({ channel, event: JSON.parse(message) as Record<string, unknown> });
      return 1;
    }),
    set: vi.fn(async () => 'OK'),
  };
}

/** What an announcement may carry: the operator, the kind of credential, the time. Never a token, key, member or bearer. */
export function expectAnnouncement(r: ReturnType<typeof redis>, operatorId: string, kind: string) {
  expect(r.published).toHaveLength(1);
  const { channel, event } = r.published[0]!;
  expect(channel).toBe('stack:revoked');
  expect(event).toMatchObject({ type: 'bulk_operator', operator_id: operatorId, revoked_count: 0, reason: `access:${kind}` });
  expect(Object.keys(event).sort()).toEqual(['at', 'operator_id', 'reason', 'revoked_count', 'type']);
  expect(RevocationEvent.safeParse(event).success).toBe(true);
}
