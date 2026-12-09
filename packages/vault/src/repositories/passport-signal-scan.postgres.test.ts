import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { and, eq, inArray } from 'drizzle-orm';
import { agents, createDb, operators, passports, securityEvents, type Database } from '@stack/shared';
import { PassportRepository } from './passport-repo.js';
import { SecurityEventRepository } from './security-event-repo.js';
import { resolveVaultFixtureDatabaseUrl } from '../test/dedicated-test-database.js';

// Only the dedicated test database: these fixtures write and delete rows.
const DATABASE_URL = resolveVaultFixtureDatabaseUrl();
const describeWithDb = DATABASE_URL ? describe : describe.skip;

describeWithDb('the worker\'s Passport signal scan, in SQL', () => {
  const suffix = Math.random().toString(36).slice(2);
  const op = `op_scan_${suffix}`;
  const agent = `agt_scan_${suffix}`;
  const jti = (name: string) => `ppt_scan_${suffix}_${name}`;
  const now = new Date('2026-12-09T12:00:00Z');
  const ago = (seconds: number) => new Date(now.getTime() - seconds * 1000);
  const ahead = (seconds: number) => new Date(now.getTime() + seconds * 1000);
  let db: Database;
  let repo: PassportRepository;
  let events: SecurityEventRepository;
  let n = 0;

  const passport = (name: string, values: Partial<typeof passports.$inferInsert>) => ({
    jti: jti(name),
    operator_id: op,
    agent_id: agent,
    session_id: suffix,
    issued_at: ago(3600),
    expires_at: ahead(600),
    checkpoint_interval_seconds: 300,
    ...values,
  });

  const event = (name: string, signal: string, dedupe?: string) =>
    events.createOnce({
      id: `sev_scan_${suffix}_${n++}`,
      operator_id: op,
      agent_id: agent,
      passport_jti: jti(name),
      signal_type: signal,
      severity: 'warning',
      message: 'fixture',
      dedupe_key: dedupe ?? `${signal}:${jti(name)}`,
    });

  beforeAll(async () => {
    db = createDb(DATABASE_URL!);
    repo = new PassportRepository(db);
    events = new SecurityEventRepository(db);
    await db.insert(operators).values({ id: op, email: `${op}@test.invalid`, api_key_hash: op });
    await db.insert(agents).values({ id: agent, operator_id: op, name: 'Scan' });
    await db.insert(passports).values([
      // Silent for 20 minutes on a 5 minute interval: overdue.
      passport('silent', { last_checkpoint_at: ago(1200) }),
      // Never checked in, issued an hour ago: overdue from its issue.
      passport('never', {}),
      // Checked in 4 minutes ago: not overdue (twice the interval is 10 minutes).
      passport('fresh', { last_checkpoint_at: ago(240) }),
      // Overdue but already signalled under the old shape (no key).
      passport('signalled_old', { last_checkpoint_at: ago(1200) }),
      // Overdue but revoked, checked out, or without an interval: none is read.
      passport('revoked', { last_checkpoint_at: ago(1200), revoked_at: ago(10) }),
      passport('checked_out', { last_checkpoint_at: ago(1200), checked_out_at: ago(10) }),
      passport('standard', { last_checkpoint_at: ago(1200), checkpoint_interval_seconds: null }),
      // Expired an hour ago without a checkout, and one expired two days ago (outside the 24 hours).
      passport('expired', { expires_at: ago(3600) }),
      passport('expired_long_ago', { issued_at: ago(3 * 86400), expires_at: ago(2 * 86400) }),
      passport('expired_checked_out', { expires_at: ago(3600), checked_out_at: ago(4000) }),
    ]);
    await db.insert(securityEvents).values({
      id: `sev_scan_${suffix}_old`,
      operator_id: op,
      agent_id: agent,
      passport_jti: jti('signalled_old'),
      signal_type: 'checkpoint_silence',
      severity: 'warning',
      message: 'raised before the key existed',
    });
  });

  afterAll(async () => {
    if (!db) return;
    await db.delete(securityEvents).where(eq(securityEvents.operator_id, op));
    await db.delete(passports).where(eq(passports.operator_id, op));
    await db.delete(agents).where(eq(agents.operator_id, op));
    await db.delete(operators).where(eq(operators.id, op));
    await db.$client.end();
  });

  const ours = <T extends { jti: string }>(rows: T[]) => rows.filter((row) => row.jti.startsWith(`ppt_scan_${suffix}_`));

  it('reads only overdue, live, enforced Passports with no event yet, oldest silence first, with the columns the signal needs', async () => {
    const rows = ours(await repo.findCheckpointSilent({ limit: 1000, now }));
    // `never` was last active at issue (an hour ago), `silent` 20 minutes ago: the older comes first.
    expect(rows.map((row) => row.jti)).toEqual([jti('never'), jti('silent')]);
    const silent = rows.find((row) => row.jti === jti('silent'))!;
    expect(Object.keys(silent).sort()).toEqual(['agent_id', 'checkpoint_interval_seconds', 'jti', 'last_activity_at', 'operator_id']);
    expect(silent.last_activity_at).toBeInstanceOf(Date);
    expect(silent.last_activity_at.getTime()).toBe(ago(1200).getTime());
  });

  it('honours the limit', async () => {
    const rows = await repo.findCheckpointSilent({ limit: 1, now });
    expect(rows).toHaveLength(1);
  });

  it('reads Passports that expired in the window without a checkout and have no event yet', async () => {
    const rows = ours(await repo.findExpiredWithoutCheckout({ sinceHoursAgo: 24, limit: 1000, now }));
    expect(rows.map((row) => row.jti)).toEqual([jti('expired')]);
    expect(Object.keys(rows[0]!).sort()).toEqual(['agent_id', 'expires_at', 'jti', 'operator_id']);
  });

  it('writes one event per Passport and signal however many times it is raised, and the scan then leaves it out', async () => {
    const first = await event('silent', 'checkpoint_silence');
    const again = await event('silent', 'checkpoint_silence');
    const [a, b] = await Promise.all([event('never', 'checkpoint_silence'), event('never', 'checkpoint_silence')]);
    expect(first).not.toBeNull();
    expect(again).toBeNull();
    expect([a, b].filter(Boolean)).toHaveLength(1);
    const stored = await db.select({ id: securityEvents.id }).from(securityEvents).where(and(
      eq(securityEvents.signal_type, 'checkpoint_silence'),
      inArray(securityEvents.passport_jti, [jti('silent'), jti('never')]),
    ));
    expect(stored).toHaveLength(2);
    expect(ours(await repo.findCheckpointSilent({ limit: 1000, now }))).toEqual([]);

    await event('expired', 'expired_no_checkout');
    expect(ours(await repo.findExpiredWithoutCheckout({ sinceHoursAgo: 24, limit: 1000, now }))).toEqual([]);
  });
});
