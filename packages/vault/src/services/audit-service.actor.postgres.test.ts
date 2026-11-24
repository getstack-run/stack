import { afterAll, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import { AUDIT_CHAIN_GENESIS, AUDIT_HASH_VERSION_CURRENT, auditLog, computeAuditEntryHash, createDb, operators } from '@stack/shared';
import { AuditService, resolveAuditActor, type AuditContext } from './audit-service.js';

const DATABASE_URL = process.env['DATABASE_URL'];
const describeWithDb = DATABASE_URL ? describe : describe.skip;

const base = (operator: string, extra: Partial<AuditContext> = {}): AuditContext => ({
  trace_id: 'tr_actor',
  span_id: `sp_${Math.random().toString(36).slice(2)}`,
  operator_id: operator,
  agent_id: 'system',
  passport_jti: 'none',
  ...extra,
});

describe('resolveAuditActor', () => {
  it('uses the actor the caller names', () => {
    expect(resolveAuditActor(base('op_1', { agent_id: 'agt_subject', actor: { kind: 'owner', id: 'op_1' } })))
      .toEqual({ kind: 'owner', id: 'op_1' });
  });
  it('names the agent when the call ran under its Passport', () => {
    expect(resolveAuditActor(base('op_1', { agent_id: 'agt_a', passport_jti: 'ppt_1' }))).toEqual({ kind: 'agent', id: 'agt_a' });
  });
  it('names STACK when there is no Passport and no actor, even with a subject agent', () => {
    expect(resolveAuditActor(base('op_1', { agent_id: 'agt_a' }))).toEqual({ kind: 'system', id: 'system' });
  });
});

describeWithDb('AuditService binds who acted into the hash chain', () => {
  const db = createDb(DATABASE_URL!);
  const suffix = Math.random().toString(36).slice(2);
  const operatorId = `op_audit_actor_${suffix}`;

  afterAll(async () => {
    await db.delete(auditLog).where(eq(auditLog.operator_id, operatorId)).catch(() => undefined);
    await db.delete(operators).where(eq(operators.id, operatorId)).catch(() => undefined);
  });

  it('stores actor_kind and actor_id on every row as hash version 3, and the chain verifies', async () => {
    await db.insert(operators).values({ id: operatorId, email: `${operatorId}@test.invalid`, api_key_hash: `hash_${operatorId}` });
    const audit = new AuditService(db);
    const write = (action: string, ctx: AuditContext) => audit.write({ ctx, layer: 'vault', action, outcome: 'success' });
    await write('agent.update', base(operatorId, { agent_id: 'agt_subject', actor: { kind: 'owner', id: operatorId } }));
    await write('agent.update', base(operatorId, { agent_id: 'agt_subject', actor: { kind: 'member', id: 'mem_1' } }));
    await write('mission.open', base(operatorId, { agent_id: 'agt_subject', actor: { kind: 'agent', id: 'agt_subject' }, passport_jti: 'none' }));
    await write('wake.delivered.queue', base(operatorId));

    const rows = await db.select().from(auditLog).where(eq(auditLog.operator_id, operatorId));
    const byAction = rows.map((row) => `${row.action}:${row.agent_id}:${row.actor_kind}:${row.actor_id}`).sort();
    expect(byAction).toEqual([
      `agent.update:agt_subject:member:mem_1`,
      `agent.update:agt_subject:owner:${operatorId}`,
      'mission.open:agt_subject:agent:agt_subject',
      'wake.delivered.queue:system:system:system',
    ].sort());
    expect(AUDIT_HASH_VERSION_CURRENT).toBe(3);
    expect(rows.every((row) => row.hash_version === 3)).toBe(true);

    const verdict = await audit.verifyChain(operatorId);
    expect(verdict.valid).toBe(true);
    expect(verdict.total_checked).toBe(4);
  });
  it('breaks the chain at the row whose actor_kind or actor_id was changed afterwards', async () => {
    const tamperOperator = `${operatorId}_t`;
    await db.insert(operators).values({ id: tamperOperator, email: `${tamperOperator}@test.invalid`, api_key_hash: `hash_${tamperOperator}` });
    try {
      const audit = new AuditService(db);
      const write = (ctx: AuditContext) => audit.write({ ctx, layer: 'vault', action: 'agent.update', outcome: 'success' });
      await write(base(tamperOperator, { agent_id: 'agt_subject', actor: { kind: 'agent', id: 'agt_subject' } }));
      await write(base(tamperOperator, { agent_id: 'agt_subject', actor: { kind: 'member', id: 'mem_1' } }));
      await write(base(tamperOperator, { agent_id: 'agt_subject', actor: { kind: 'owner', id: tamperOperator } }));
      expect((await audit.verifyChain(tamperOperator)).valid).toBe(true);

      const rows = await db.select().from(auditLog).where(eq(auditLog.operator_id, tamperOperator));
      const target = rows.find((row) => row.actor_kind === 'member')!;

      await db.update(auditLog).set({ actor_kind: 'owner' }).where(eq(auditLog.entry_id, target.entry_id));
      const kindVerdict = await audit.verifyChain(tamperOperator);
      expect(kindVerdict.valid).toBe(false);
      expect(kindVerdict.first_break).toMatchObject({ entry_id: target.entry_id, reason: 'hash_mismatch' });

      await db.update(auditLog).set({ actor_kind: 'member', actor_id: 'mem_2' }).where(eq(auditLog.entry_id, target.entry_id));
      const idVerdict = await audit.verifyChain(tamperOperator);
      expect(idVerdict.valid).toBe(false);
      expect(idVerdict.first_break).toMatchObject({ entry_id: target.entry_id, reason: 'hash_mismatch' });

      await db.update(auditLog).set({ actor_id: 'mem_1' }).where(eq(auditLog.entry_id, target.entry_id));
      expect((await audit.verifyChain(tamperOperator)).valid).toBe(true);
    } finally {
      await db.delete(auditLog).where(eq(auditLog.operator_id, tamperOperator)).catch(() => undefined);
      await db.delete(operators).where(eq(operators.id, tamperOperator)).catch(() => undefined);
    }
  });

  it('still verifies rows written under hash versions 1 and 2, followed by a version 3 row', async () => {
    const legacyOperator = `${operatorId}_l`;
    await db.insert(operators).values({ id: legacyOperator, email: `${legacyOperator}@test.invalid`, api_key_hash: `hash_${legacyOperator}` });
    try {
      const t0 = Date.now() - 10_000;
      const v1 = {
        entry_id: `aud_${suffix}_v1`, trace_id: 'tr_l', span_id: 'sp_l1', parent_span_id: null, timestamp: t0,
        operator_id: legacyOperator, agent_id: 'system', passport_jti: 'none', layer: 'vault', action: 'old.one', outcome: 'success',
        duration_ms: null, payload_hash: null, error_code: null, error_message: null, prev_entry_hash: AUDIT_CHAIN_GENESIS,
      };
      const v1Hash = computeAuditEntryHash({ ...v1, hash_version: 1 });
      await db.insert(auditLog).values({ ...v1, entry_hash: v1Hash, hash_version: 1, claim_binding_status: 'legacy_unbound' });
      const v2 = {
        ...v1, entry_id: `aud_${suffix}_v2`, span_id: 'sp_l2', timestamp: t0 + 1000, action: 'old.two', prev_entry_hash: v1Hash,
      };
      const v2Hash = computeAuditEntryHash({ ...v2, hash_version: 2, claim_binding_status: 'not_applicable' });
      await db.insert(auditLog).values({ ...v2, entry_hash: v2Hash, hash_version: 2, claim_binding_status: 'not_applicable' });

      const audit = new AuditService(db);
      await audit.write({ ctx: base(legacyOperator, { agent_id: 'agt_x', actor: { kind: 'owner', id: legacyOperator } }), layer: 'vault', action: 'new.three', outcome: 'success' });

      const verdict = await audit.verifyChain(legacyOperator);
      expect(verdict).toMatchObject({ valid: true, total_checked: 3 });
      const rows = await db.select().from(auditLog).where(eq(auditLog.operator_id, legacyOperator));
      expect(rows.map((row) => row.hash_version).sort()).toEqual([1, 2, 3]);
    } finally {
      await db.delete(auditLog).where(eq(auditLog.operator_id, legacyOperator)).catch(() => undefined);
      await db.delete(operators).where(eq(operators.id, legacyOperator)).catch(() => undefined);
    }
  });
  it('refuses a row that leaves out its hash version or names one that does not exist', async () => {
    const guardOperator = `${operatorId}_g`;
    await db.insert(operators).values({ id: guardOperator, email: `${guardOperator}@test.invalid`, api_key_hash: `hash_${guardOperator}` });
    try {
      const row = {
        trace_id: 'tr_g', span_id: 'sp_g', parent_span_id: null, timestamp: Date.now(), operator_id: guardOperator, agent_id: 'system',
        passport_jti: 'none', layer: 'vault', action: 'guard.row', outcome: 'success', prev_entry_hash: AUDIT_CHAIN_GENESIS,
        claim_binding_status: 'not_applicable',
      };
      await expect(db.insert(auditLog).values({ ...row, entry_id: `aud_${suffix}_g1`, entry_hash: 'g1' } as never)).rejects.toThrow();
      await expect(db.insert(auditLog).values({ ...row, entry_id: `aud_${suffix}_g2`, entry_hash: 'g2', hash_version: 4 })).rejects.toThrow();
      await expect(db.insert(auditLog).values({ ...row, entry_id: `aud_${suffix}_g3`, entry_hash: 'g3', hash_version: 3 })).resolves.toBeDefined();
    } finally {
      await db.delete(auditLog).where(eq(auditLog.operator_id, guardOperator)).catch(() => undefined);
      await db.delete(operators).where(eq(operators.id, guardOperator)).catch(() => undefined);
    }
  });
});
