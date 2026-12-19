import { afterAll, describe, expect, it, vi } from 'vitest';
import { eq, inArray } from 'drizzle-orm';
import { agents, auditLog, createDb, operators, passports } from '@stack/shared';
import { maybeRunBehavioralGenomeRollup } from './behavioral-genome-rollup.js';
import type { BehavioralGenomeService } from './behavioral-genome-service.js';

/**
 * The daily rollup reads the Passports named in yesterday's audit log. An audit row can name a token STACK never
 * stored (one it refused), and a genome claim for it breaks the claim's foreign key: the rollup lists only the
 * Passports that have a row of the same operator.
 */

const DATABASE_URL = process.env['DATABASE_URL'];
const describeWithDb = DATABASE_URL ? describe : describe.skip;

describeWithDb('the behavioural baseline rollup reads only stored Passports', () => {
  const db = createDb(DATABASE_URL!);
  const suffix = Math.random().toString(36).slice(2);
  const operatorId = `op_genome_${suffix}`;
  const otherOperatorId = `op_genome_other_${suffix}`;
  const agentId = `agt_genome_${suffix}`;
  const otherAgentId = `agt_genome_other_${suffix}`;
  const stored = `pas_genome_${suffix}`;
  const othersPassport = `pas_genome_other_${suffix}`;
  const neverStored = `pas_genome_never_${suffix}`;
  const operatorIds = [operatorId, otherOperatorId];

  afterAll(async () => {
    await db.delete(auditLog).where(inArray(auditLog.operator_id, operatorIds)).catch(() => undefined);
    await db.delete(passports).where(inArray(passports.operator_id, operatorIds)).catch(() => undefined);
    await db.delete(agents).where(inArray(agents.operator_id, operatorIds)).catch(() => undefined);
    await db.delete(operators).where(inArray(operators.id, operatorIds)).catch(() => undefined);
  });

  it('skips a Passport with no row and one of another operator, and reads the stored one', async () => {
    for (const id of operatorIds) {
      await db.insert(operators).values({ id, email: `${id}@test.invalid`, api_key_hash: `hash_${id}` });
    }
    await db.insert(agents).values([
      { id: agentId, operator_id: operatorId, name: 'genome agent' },
      { id: otherAgentId, operator_id: otherOperatorId, name: 'other genome agent' },
    ]);
    const expires = new Date(Date.now() + 3_600_000);
    await db.insert(passports).values([
      { jti: stored, operator_id: operatorId, agent_id: agentId, session_id: `ses_${suffix}`, expires_at: expires },
      { jti: othersPassport, operator_id: otherOperatorId, agent_id: otherAgentId, session_id: `ses_o_${suffix}`, expires_at: expires },
    ]);

    const now = new Date();
    const yesterdayNoon = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) - 12 * 3_600_000;
    const row = (n: number, jti: string) => ({
      entry_id: `ae_genome_${suffix}_${n}`,
      trace_id: `tr_${suffix}`,
      span_id: `sp_${suffix}_${n}`,
      timestamp: yesterdayNoon + n,
      operator_id: operatorId,
      agent_id: agentId,
      passport_jti: jti,
      layer: 'vault',
      action: 'proxy.request',
      outcome: 'success',
      prev_entry_hash: `prev_${n}`,
      entry_hash: `hash_${suffix}_${n}`,
      hash_version: 3,
      claim_binding_status: 'not_applicable',
    });
    // The other operator's Passport, named on this operator's chain, is no Passport of this operator.
    await db.insert(auditLog).values([row(1, stored), row(2, neverStored), row(3, othersPassport)]);

    const emitForWindow = vi.fn(async () => ({ claimId: null, callCount: 0, emitted: false, deduped: false }));
    const genome = { emitForWindow } as unknown as BehavioralGenomeService;
    const redis = { set: vi.fn(async () => 'OK') } as never;
    await maybeRunBehavioralGenomeRollup(genome, db, redis, { eligible: async (id) => id === operatorId });

    const asked = emitForWindow.mock.calls.map((call) => (call as unknown[])[1]);
    expect(asked).toContain(stored);
    expect(asked).not.toContain(neverStored);
    expect(asked).not.toContain(othersPassport);
    expect((await db.select().from(passports).where(eq(passports.jti, neverStored))).length).toBe(0);
  });
});
