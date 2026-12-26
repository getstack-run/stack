// LlmSpendCapRepository: the spend cap on an operator's own key with one model provider (`llm_spend_caps`), over all
// time or for each calendar month in UTC, and the holds calls take against it (`llm_spend_holds`). Every change is one
// transaction whose updates are conditional, so parallel calls on any number of machines cannot pass the cap together,
// and settling or releasing a hold twice changes nothing the second time. Each transaction locks the cap row before any
// hold row, so two of them never wait on each other in a circle.
//
// A hold counts in the month it was made: settled later, in a month that has started since, it adds nothing to the new
// month's spend. A hold left open by a process that died is settled at its worst case, in the month it was made, by the
// next reservation of the same key once the longest call it could be has passed (`staleAfterMs`).

import { and, eq, sql } from 'drizzle-orm';
import { llmSpendCaps, llmSpendHolds, type Database } from '@stack/shared';

export type SpendCapProvider = 'bedrock' | 'anthropic';

/** Over the key's whole life, or for each calendar month in UTC. */
export type SpendCapPeriod = 'lifetime' | 'month';

export interface SpendCapState {
  capMicrocents: number;
  spentMicrocents: number;
  reservedMicrocents: number;
  period: SpendCapPeriod;
}

/** The start of the current calendar month in UTC, as the database reads it. */
const MONTH_START = sql`(date_trunc('month', now() at time zone 'UTC') at time zone 'UTC')`;

export type ReserveOutcome =
  | { ok: true; holdId: string }
  | { ok: false; state: SpendCapState };

export class LlmSpendCapRepository {
  constructor(private readonly db: Database) {}

  /**
   * Reserve `amountMicrocents` under the cap, making the operator's row with `defaultCapMicrocents` and `period` on its
   * first call. When `capFromSetting` is set, the cap and period are the deployment's setting and replace the row's on
   * every call (a cap the deployment changed holds from the next call). A monthly row whose month has ended starts again
   * first: spent goes back to 0, holds of calls still running stay. Refused, with the row as it stands, when spent +
   * reserved + the amount would pass the cap.
   */
  async reserve(input: {
    holdId: string;
    operatorId: string;
    provider: SpendCapProvider;
    amountMicrocents: number;
    defaultCapMicrocents: number;
    period?: SpendCapPeriod;
    capFromSetting?: boolean;
    /** A hold older than this belongs to a call that cannot still be running: it is settled at its worst case first. */
    staleAfterMs?: number;
  }): Promise<ReserveOutcome> {
    if (!Number.isSafeInteger(input.amountMicrocents) || input.amountMicrocents <= 0) {
      throw new Error('A spend cap hold is a positive whole number of microcents');
    }
    if (!Number.isSafeInteger(input.defaultCapMicrocents) || input.defaultCapMicrocents < 0) {
      throw new Error('A spend cap is a non-negative whole number of microcents');
    }
    const period: SpendCapPeriod = input.period ?? 'lifetime';
    return this.db.transaction(async (tx) => {
      const insert = tx
        .insert(llmSpendCaps)
        .values({ operator_id: input.operatorId, provider: input.provider, cap_microcents: input.defaultCapMicrocents, period });
      if (input.capFromSetting === true) {
        await insert.onConflictDoUpdate({
          target: [llmSpendCaps.operator_id, llmSpendCaps.provider],
          set: { cap_microcents: input.defaultCapMicrocents, period, updated_at: sql`now()` },
        });
      } else {
        await insert.onConflictDoNothing();
      }
      // A new month: what was spent in the last one no longer counts. The row lock this takes orders it before the
      // reservation below and before any other call's; a second call in the same month finds nothing to start again.
      await tx
        .update(llmSpendCaps)
        .set({ spent_microcents: 0, period_start: MONTH_START, updated_at: sql`now()` })
        .where(
          and(
            eq(llmSpendCaps.operator_id, input.operatorId),
            eq(llmSpendCaps.provider, input.provider),
            eq(llmSpendCaps.period, 'month'),
            sql`${llmSpendCaps.period_start} < ${MONTH_START}`,
          ),
        );
      // A hold whose call cannot still be running (its process died between the reservation and the settlement) is
      // settled at its worst case: it leaves the reservations and counts as spent in the month it was made, which is
      // nothing for a month already over. The cap row is locked by the updates above, so no other change runs between.
      if (input.staleAfterMs !== undefined) {
        if (!Number.isSafeInteger(input.staleAfterMs) || input.staleAfterMs <= 0) {
          throw new Error('A hold\'s lifetime is a positive whole number of milliseconds');
        }
        await tx.execute(sql`
          WITH expired AS (
            UPDATE llm_spend_holds
            SET state = 'settled', settled_microcents = amount_microcents, closed_at = now()
            WHERE operator_id = ${input.operatorId} AND provider = ${input.provider} AND state = 'held'
              AND created_at < now() - make_interval(secs => ${input.staleAfterMs / 1000})
            RETURNING amount_microcents, created_at
          )
          UPDATE llm_spend_caps AS c
          SET reserved_microcents = greatest(c.reserved_microcents - (SELECT coalesce(sum(e.amount_microcents), 0) FROM expired e), 0),
              spent_microcents = c.spent_microcents + (
                SELECT coalesce(sum(e.amount_microcents), 0) FROM expired e
                WHERE c.period = 'lifetime' OR e.created_at >= c.period_start
              ),
              updated_at = now()
          WHERE c.operator_id = ${input.operatorId} AND c.provider = ${input.provider}
            AND EXISTS (SELECT 1 FROM expired)`);
      }
      const [row] = await tx
        .update(llmSpendCaps)
        .set({
          reserved_microcents: sql`${llmSpendCaps.reserved_microcents} + ${input.amountMicrocents}`,
          updated_at: sql`now()`,
        })
        .where(
          and(
            eq(llmSpendCaps.operator_id, input.operatorId),
            eq(llmSpendCaps.provider, input.provider),
            sql`${llmSpendCaps.spent_microcents} + ${llmSpendCaps.reserved_microcents} + ${input.amountMicrocents} <= ${llmSpendCaps.cap_microcents}`,
          ),
        )
        .returning({ operator_id: llmSpendCaps.operator_id });
      if (!row) {
        const [state] = await tx
          .select()
          .from(llmSpendCaps)
          .where(and(eq(llmSpendCaps.operator_id, input.operatorId), eq(llmSpendCaps.provider, input.provider)));
        return {
          ok: false as const,
          state: {
            capMicrocents: state?.cap_microcents ?? 0,
            spentMicrocents: state?.spent_microcents ?? 0,
            reservedMicrocents: state?.reserved_microcents ?? 0,
            period: state?.period === 'month' ? ('month' as const) : ('lifetime' as const),
          },
        };
      }
      await tx.insert(llmSpendHolds).values({
        id: input.holdId,
        operator_id: input.operatorId,
        provider: input.provider,
        amount_microcents: input.amountMicrocents,
      });
      return { ok: true as const, holdId: input.holdId };
    });
  }

  /**
   * Close a held hold as spent at `spentMicrocents` (any amount, the hold's or another). A closed hold is left alone. A
   * monthly row counts it in the month the hold was made: settled after a new month has started, it adds nothing to it.
   */
  settle(holdId: string, spentMicrocents: number): Promise<boolean> {
    if (!Number.isSafeInteger(spentMicrocents) || spentMicrocents < 0) {
      throw new Error('A settled spend is a non-negative whole number of microcents');
    }
    return this.close(holdId, 'settled', spentMicrocents);
  }

  /** Close a held hold with nothing spent. A closed hold is left alone. */
  release(holdId: string): Promise<boolean> {
    return this.close(holdId, 'released', 0);
  }

  private close(holdId: string, state: 'settled' | 'released', spentMicrocents: number): Promise<boolean> {
    return this.db.transaction(async (tx) => {
      // The cap row first, as a reservation locks it, then the hold: two transactions never wait on each other in a circle.
      const [owner] = await tx
        .select({ operator_id: llmSpendHolds.operator_id, provider: llmSpendHolds.provider })
        .from(llmSpendHolds)
        .where(eq(llmSpendHolds.id, holdId));
      if (!owner) return false;
      await tx.execute(sql`
        SELECT 1 FROM llm_spend_caps WHERE operator_id = ${owner.operator_id} AND provider = ${owner.provider} FOR UPDATE`);
      const [hold] = await tx
        .update(llmSpendHolds)
        .set({
          state,
          settled_microcents: state === 'settled' ? spentMicrocents : null,
          closed_at: sql`now()`,
        })
        .where(and(eq(llmSpendHolds.id, holdId), eq(llmSpendHolds.state, 'held')))
        .returning({
          operator_id: llmSpendHolds.operator_id,
          provider: llmSpendHolds.provider,
          amount_microcents: llmSpendHolds.amount_microcents,
          created_at: llmSpendHolds.created_at,
        });
      if (!hold) return false;
      const madeAt = hold.created_at instanceof Date ? hold.created_at.toISOString() : String(hold.created_at);
      await tx
        .update(llmSpendCaps)
        .set({
          reserved_microcents: sql`greatest(${llmSpendCaps.reserved_microcents} - ${hold.amount_microcents}, 0)`,
          // The month the hold was made: a month already over is not this row's to count any more.
          spent_microcents: sql`${llmSpendCaps.spent_microcents} + CASE WHEN ${llmSpendCaps.period} = 'lifetime' OR ${madeAt}::timestamptz >= ${llmSpendCaps.period_start} THEN ${spentMicrocents}::bigint ELSE 0 END`,
          updated_at: sql`now()`,
        })
        .where(and(eq(llmSpendCaps.operator_id, hold.operator_id), eq(llmSpendCaps.provider, hold.provider)));
      return true;
    });
  }

  /** The operator's cap row, or null before its first call. */
  async state(operatorId: string, provider: SpendCapProvider): Promise<SpendCapState | null> {
    const [row] = await this.db
      .select()
      .from(llmSpendCaps)
      .where(and(eq(llmSpendCaps.operator_id, operatorId), eq(llmSpendCaps.provider, provider)));
    return row
      ? {
          capMicrocents: row.cap_microcents,
          spentMicrocents: row.spent_microcents,
          reservedMicrocents: row.reserved_microcents,
          period: row.period === 'month' ? 'month' : 'lifetime',
        }
      : null;
  }
}
