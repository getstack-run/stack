import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { and, eq, sql } from 'drizzle-orm';
import { createDb, llmSpendCaps, llmSpendHolds, operators, type Database } from '@stack/shared';
import { LlmSpendCapRepository } from './llm-spend-cap-repo.js';
import { isDedicatedVaultTestDatabase } from '../test/dedicated-test-database.js';

// The spend cap on an operator's own key: parallel reservations never pass it together, a settled or released hold
// moves the row once, a settlement above the reservation still counts in full, and a monthly cap starts again in a new
// month and takes the deployment's setting on every call.
const fixtureUrl = process.env['DATABASE_URL'];
const run = isDedicatedVaultTestDatabase(fixtureUrl) ? describe : describe.skip;
run('the LLM spend cap in isolated PostgreSQL', () => {
  let db: Database;
  let repo: LlmSpendCapRepository;
  const suffix = Math.random().toString(36).slice(2);
  const operatorId = `op_spendcap_${suffix}`;
  // Operators of their own for the race, the stale holds and the turn of a month, so each starts from an empty row.
  const raceOperator = `op_spendcap_race_${suffix}`;
  const staleOperator = `op_spendcap_stale_${suffix}`;
  const monthOperator = `op_spendcap_month_${suffix}`;
  const others = [raceOperator, staleOperator, monthOperator];
  let n = 0;
  const holdId = () => `lsh_${suffix}_${++n}`;

  beforeAll(async () => {
    db = createDb(fixtureUrl!);
    repo = new LlmSpendCapRepository(db);
    await db.insert(operators).values({ id: operatorId, email: `${operatorId}@test.invalid`, api_key_hash: `inert-fixture-hash-${suffix}` });
    for (const id of others) {
      await db.insert(operators).values({ id, email: `${id}@test.invalid`, api_key_hash: `inert-fixture-hash-${id}` });
    }
  });
  afterAll(async () => {
    if (!db) return;
    await db.delete(llmSpendHolds).where(eq(llmSpendHolds.operator_id, operatorId));
    await db.delete(llmSpendCaps).where(eq(llmSpendCaps.operator_id, operatorId));
    await db.delete(operators).where(eq(operators.id, operatorId));
    for (const id of others) {
      await db.delete(llmSpendHolds).where(eq(llmSpendHolds.operator_id, id));
      await db.delete(llmSpendCaps).where(eq(llmSpendCaps.operator_id, id));
      await db.delete(operators).where(eq(operators.id, id));
    }
    await db.$client.end();
  });

  it('makes the row at the default cap and lets parallel reservations fill it, never pass it', async () => {
    const outcomes = await Promise.all(
      Array.from({ length: 20 }, () => repo.reserve({ holdId: holdId(), operatorId, provider: 'bedrock', amountMicrocents: 100, defaultCapMicrocents: 1_000 })),
    );
    expect(outcomes.filter((o) => o.ok)).toHaveLength(10);
    const refused = outcomes.find((o) => !o.ok);
    expect(refused).toEqual({ ok: false, state: { capMicrocents: 1_000, spentMicrocents: 0, reservedMicrocents: 1_000, period: 'lifetime' } });
    expect(await repo.state(operatorId, 'bedrock')).toEqual({ capMicrocents: 1_000, spentMicrocents: 0, reservedMicrocents: 1_000, period: 'lifetime' });

    // Settle one at its real cost, release another, and settle a third above what it reserved.
    const held = outcomes.filter((o): o is { ok: true; holdId: string } => o.ok).map((o) => o.holdId);
    expect(await repo.settle(held[0]!, 40)).toBe(true);
    expect(await repo.release(held[1]!)).toBe(true);
    expect(await repo.settle(held[2]!, 250)).toBe(true);
    expect(await repo.state(operatorId, 'bedrock')).toEqual({ capMicrocents: 1_000, spentMicrocents: 290, reservedMicrocents: 700, period: 'lifetime' });

    // A hold is closed once: a second settle or a release after a settle changes nothing.
    expect(await repo.settle(held[0]!, 999)).toBe(false);
    expect(await repo.release(held[0]!)).toBe(false);
    expect(await repo.release(held[1]!)).toBe(false);
    expect(await repo.state(operatorId, 'bedrock')).toEqual({ capMicrocents: 1_000, spentMicrocents: 290, reservedMicrocents: 700, period: 'lifetime' });

    // Room is only what spent and reserved leave: 10 microcents.
    expect((await repo.reserve({ holdId: holdId(), operatorId, provider: 'bedrock', amountMicrocents: 11, defaultCapMicrocents: 1_000_000 })).ok).toBe(false);
    expect((await repo.reserve({ holdId: holdId(), operatorId, provider: 'bedrock', amountMicrocents: 10, defaultCapMicrocents: 1_000_000 })).ok).toBe(true);
  });

  it('keeps the cap of an existing row, whatever default a call passes', async () => {
    const [row] = await db.select().from(llmSpendCaps).where(eq(llmSpendCaps.operator_id, operatorId));
    expect(row?.cap_microcents).toBe(1_000);
  });

  it('refuses an amount that is not a positive whole number before touching the database', async () => {
    for (const amount of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 2]) {
      await expect(repo.reserve({ holdId: holdId(), operatorId, provider: 'bedrock', amountMicrocents: amount, defaultCapMicrocents: 1 })).rejects.toThrow(/positive whole number/);
    }
    expect(() => repo.settle('lsh_x', -1)).toThrow(/non-negative/);
  });

  it('refuses a provider the table does not cap', async () => {
    await expect(repo.reserve({ holdId: holdId(), operatorId, provider: 'openai' as 'bedrock', amountMicrocents: 1, defaultCapMicrocents: 1 })).rejects.toThrow();
  });

  it('starts a monthly cap again in a new month, keeping the holds of calls still running', async () => {
    const monthly = { operatorId, provider: 'anthropic' as const, period: 'month' as const, capFromSetting: true };
    const first = await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 600, defaultCapMicrocents: 1_000 });
    const running = await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 300, defaultCapMicrocents: 1_000 });
    expect(first.ok && running.ok).toBe(true);
    expect(await repo.settle((first as { holdId: string }).holdId, 600)).toBe(true);
    expect((await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 200, defaultCapMicrocents: 1_000 })).ok).toBe(false);

    // The row's month ends: the next call finds last month's spend gone, the running call's hold still there.
    await db
      .update(llmSpendCaps)
      .set({ period_start: sql`${llmSpendCaps.period_start} - interval '1 month'` })
      .where(and(eq(llmSpendCaps.operator_id, operatorId), eq(llmSpendCaps.provider, 'anthropic')));
    expect((await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 700, defaultCapMicrocents: 1_000 })).ok).toBe(true);
    expect(await repo.state(operatorId, 'anthropic')).toEqual({ capMicrocents: 1_000, spentMicrocents: 0, reservedMicrocents: 1_000, period: 'month' });
    // Only once a month: a second call in the same month does not start it again.
    expect(await repo.settle((running as { holdId: string }).holdId, 300)).toBe(true);
    expect((await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 1, defaultCapMicrocents: 1_000 })).ok).toBe(false);
  });

  it('takes the deployment\'s monthly cap on every call, so a lower cap holds from the next call', async () => {
    const outcome = await repo.reserve({ operatorId, provider: 'anthropic', period: 'month', capFromSetting: true, holdId: holdId(), amountMicrocents: 1, defaultCapMicrocents: 500 });
    expect(outcome).toMatchObject({ ok: false, state: { capMicrocents: 500, period: 'month' } });
  });

  it('lets exactly one of two calls racing at the edge of the cap through', async () => {
    const monthly = { operatorId: raceOperator, provider: 'anthropic' as const, period: 'month' as const, capFromSetting: true, defaultCapMicrocents: 1_000 };
    // 400 spent and settled: 600 left, and each of the two asks 600.
    const first = await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 400 });
    expect(await repo.settle((first as { holdId: string }).holdId, 400)).toBe(true);
    for (let round = 0; round < 5; round += 1) {
      const both = await Promise.all([
        repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 600 }),
        repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 600 }),
      ]);
      expect(both.filter((o) => o.ok)).toHaveLength(1);
      const won = both.find((o): o is { ok: true; holdId: string } => o.ok)!;
      // A settlement racing a third reservation: the cap row is locked first by both, and the sum never passes the cap.
      const [, third] = await Promise.all([
        repo.release(won.holdId),
        repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 601 }),
      ]);
      expect(third.ok).toBe(false);
      const state = await repo.state(raceOperator, 'anthropic');
      expect(state!.spentMicrocents + state!.reservedMicrocents).toBeLessThanOrEqual(1_000);
    }
    expect(await repo.state(raceOperator, 'anthropic')).toMatchObject({ spentMicrocents: 400, reservedMicrocents: 0 });
  });

  it('settles a hold whose process died at its worst case once the longest call has passed, and no sooner', async () => {
    const monthly = { operatorId: staleOperator, provider: 'anthropic' as const, period: 'month' as const, capFromSetting: true, defaultCapMicrocents: 1_000 };
    const dead = (await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 300, staleAfterMs: 2_700_000 })) as { holdId: string };
    // Not old enough: it stays held.
    expect((await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 1, staleAfterMs: 2_700_000 })).ok).toBe(true);
    expect(await repo.state(staleOperator, 'anthropic')).toMatchObject({ spentMicrocents: 0, reservedMicrocents: 301 });
    // Older than the longest call: the next reservation settles it at what it reserved, in this month.
    await db.update(llmSpendHolds).set({ created_at: sql`now() - interval '2 hours'` }).where(eq(llmSpendHolds.id, dead.holdId));
    expect((await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 1, staleAfterMs: 2_700_000 })).ok).toBe(true);
    expect(await repo.state(staleOperator, 'anthropic')).toMatchObject({ spentMicrocents: 300, reservedMicrocents: 2 });
    const [row] = await db.select().from(llmSpendHolds).where(eq(llmSpendHolds.id, dead.holdId));
    expect(row).toMatchObject({ state: 'settled', settled_microcents: 300 });
    // Settled once: the process coming back late changes nothing.
    expect(await repo.settle(dead.holdId, 5)).toBe(false);
    expect(await repo.state(staleOperator, 'anthropic')).toMatchObject({ spentMicrocents: 300, reservedMicrocents: 2 });
  });

  it('counts a hold in the month it was made, settled late or expired', async () => {
    const monthly = { operatorId: monthOperator, provider: 'anthropic' as const, period: 'month' as const, capFromSetting: true, defaultCapMicrocents: 1_000 };
    const late = (await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 200 })) as { holdId: string };
    const dead = (await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 300 })) as { holdId: string };
    // Both were made last month, and the row still counts last month: the dead one at its start, the late one in its last
    // minute (a call that ran over the month's end).
    const [made] = await db.execute<{ dead_at: string; late_at: string; now_ms: string }>(sql`
      SELECT (date_trunc('month', now() at time zone 'UTC') at time zone 'UTC') - interval '1 month' + interval '1 minute' AS dead_at,
             (date_trunc('month', now() at time zone 'UTC') at time zone 'UTC') - interval '1 minute' AS late_at,
             (extract(epoch FROM now()) * 1000)::bigint::text AS now_ms`);
    const deadAt = new Date(made!.dead_at);
    const lateAt = new Date(made!.late_at);
    await db.update(llmSpendHolds).set({ created_at: deadAt }).where(eq(llmSpendHolds.id, dead.holdId));
    await db.update(llmSpendHolds).set({ created_at: lateAt }).where(eq(llmSpendHolds.id, late.holdId));
    await db.update(llmSpendCaps).set({ period_start: sql`${llmSpendCaps.period_start} - interval '1 month'` })
      .where(and(eq(llmSpendCaps.operator_id, monthOperator), eq(llmSpendCaps.provider, 'anthropic')));
    // The database's clock is real, so a hold's lifetime here is set between the two ages (four weeks apart): the dead hold is
    // past it, the late one is not, as a call made a minute before the month's end is not past 45 minutes ten minutes later.
    const nowMs = Number(made!.now_ms);
    const staleAfterMs = Math.round(((nowMs - deadAt.getTime()) + (nowMs - lateAt.getTime())) / 2);
    // The new month starts with the next reservation, which also settles the dead hold: it leaves the reservations, adds nothing.
    expect((await repo.reserve({ ...monthly, holdId: holdId(), amountMicrocents: 100, staleAfterMs })).ok).toBe(true);
    expect(await repo.state(monthOperator, 'anthropic')).toMatchObject({ spentMicrocents: 0, reservedMicrocents: 300 });
    // The late one settles now, in the new month, and still adds nothing to it.
    expect(await repo.settle(late.holdId, 200)).toBe(true);
    expect(await repo.state(monthOperator, 'anthropic')).toMatchObject({ spentMicrocents: 0, reservedMicrocents: 100 });
  });
});
