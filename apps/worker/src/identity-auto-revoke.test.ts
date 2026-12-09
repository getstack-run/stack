import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AutoRevokeIncompleteError, autoRevokeExpiredClaims } from './jobs/identity-auto-revoke.js';

type Claim = { id: string; operator_id: string };

/**
 * A stand-in for the two selects (pending claims first, then expired ones), the claim's revoke, and the transaction that
 * clears the mark with the audit row. Every update and the transaction are recorded.
 */
function fakeDb(opts: { pending?: Claim[]; expired?: Claim[]; take?: boolean; clear?: boolean }) {
  const selects = [opts.pending ?? [], opts.expired ?? []];
  const updates: Array<{ set: Record<string, unknown>; inTx: boolean }> = [];
  let selectIndex = 0;
  const select = vi.fn(() => {
    const rows = selects[selectIndex++] ?? [];
    const q: Record<string, unknown> = {};
    for (const step of ['from', 'innerJoin', 'where', 'orderBy']) q[step] = vi.fn(() => q);
    q.limit = vi.fn(async () => rows);
    return q;
  });
  const makeUpdate = (inTx: boolean) =>
    vi.fn(() => {
      const entry = { set: {} as Record<string, unknown>, inTx };
      const q: Record<string, unknown> = {};
      q.set = vi.fn((values: Record<string, unknown>) => {
        entry.set = values;
        updates.push(entry);
        return q;
      });
      q.where = vi.fn(() => q);
      q.returning = vi.fn(async () => {
        if (inTx) return opts.clear === false ? [] : [{ id: 'x' }];
        return opts.take === false ? [] : (opts.expired ?? []).slice(0, 1);
      });
      return q;
    });
  const tx = { update: makeUpdate(true) };
  const transaction = vi.fn(async (fn: (t: typeof tx) => Promise<unknown>) => fn(tx));
  return { db: { select, update: makeUpdate(false), transaction }, updates, tx, transaction };
}

function fakeRedis(opts: { flagsFail?: boolean } = {}) {
  // A pipeline answers one [error, result] per command; a failed flag is an entry that carries an error.
  const pipeline = {
    set: vi.fn(),
    exec: vi.fn(async () => (opts.flagsFail ? [[new Error('timed out'), null]] : [])),
  };
  pipeline.set.mockReturnValue(pipeline);
  const publish = vi.fn(async () => 1);
  return { redis: { pipeline: () => pipeline, publish }, pipeline, publish };
}

const passportRepo = () => ({
  revokeByCarriedClaim: vi.fn(async () => ({ rows: [{ jti: 'ppt_one', expires_at: new Date(Date.now() + 60_000) }] })),
});

describe('identity claim auto-revocation', () => {
  beforeEach(() => {
    vi.spyOn(console, 'log').mockImplementation(() => undefined);
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => vi.restoreAllMocks());

  it('revokes and marks the claim in one statement, then revokes, flags, announces and audits, clearing the mark with the audit row', async () => {
    const claim = { id: 'clm_expired', operator_id: 'op_one' };
    const { db, updates, tx } = fakeDb({ expired: [claim] });
    const repo = passportRepo();
    const { redis, pipeline, publish } = fakeRedis();
    const auditWrite = vi.fn(async () => 'aud_1');
    const now = new Date('2026-08-16T12:00:00Z');

    await autoRevokeExpiredClaims(db as never, {
      passportRepo: repo as never,
      redis: redis as never,
      audit: { write: auditWrite } as never,
      now,
    });

    expect(updates[0]).toEqual({ set: { revoked_at: now, auto_revoke_pending_at: now }, inTx: false });
    expect(repo.revokeByCarriedClaim).toHaveBeenCalledWith('op_one', 'clm_expired', 'Claim expired (auto-revoke)');
    expect(pipeline.set).toHaveBeenCalledWith('revoked:ppt_one', '1', 'EX', expect.any(Number));
    expect(publish).toHaveBeenCalledWith('stack:revoked', expect.stringContaining('"type":"bulk_claim"'));
    expect(updates[1]).toEqual({ set: { auto_revoke_pending_at: null }, inTx: true });
    expect(auditWrite).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'identity.claim.auto_revoke', outcome: 'success', payload_hash: 'clm_expired' }),
      tx,
    );
  });

  it('leaves the claim marked when a step after the revoke fails, and says so', async () => {
    const claim = { id: 'clm_expired', operator_id: 'op_one' };
    const { db, updates, transaction } = fakeDb({ expired: [claim] });
    const { redis } = fakeRedis({ flagsFail: true });
    const auditWrite = vi.fn();

    await expect(
      autoRevokeExpiredClaims(db as never, {
        passportRepo: passportRepo() as never,
        redis: redis as never,
        audit: { write: auditWrite } as never,
      }),
    ).rejects.toBeInstanceOf(AutoRevokeIncompleteError);

    // The claim was revoked and marked; the mark was never cleared and nothing was audited.
    expect(updates).toHaveLength(1);
    expect(updates[0]!.set).toHaveProperty('auto_revoke_pending_at');
    expect(transaction).not.toHaveBeenCalled();
    expect(auditWrite).not.toHaveBeenCalled();
  });

  it('finishes a claim an earlier pass left marked, without reading the operator setting again', async () => {
    const claim = { id: 'clm_left', operator_id: 'op_one' };
    const { db, updates, tx } = fakeDb({ pending: [claim] });
    const repo = passportRepo();
    const { redis, publish } = fakeRedis();
    const auditWrite = vi.fn(async () => 'aud_1');

    await autoRevokeExpiredClaims(db as never, {
      passportRepo: repo as never,
      redis: redis as never,
      audit: { write: auditWrite } as never,
    });

    expect(repo.revokeByCarriedClaim).toHaveBeenCalledWith('op_one', 'clm_left', 'Claim expired (auto-revoke)');
    expect(publish).toHaveBeenCalledTimes(1);
    // No new revoke of the claim: only the clearing, in the audit transaction.
    expect(updates).toEqual([{ set: { auto_revoke_pending_at: null }, inTx: true }]);
    expect(auditWrite).toHaveBeenCalledWith(expect.objectContaining({ payload_hash: 'clm_left' }), tx);
  });

  it('writes no second audit row when another machine cleared the mark first', async () => {
    const { db } = fakeDb({ pending: [{ id: 'clm_left', operator_id: 'op_one' }], clear: false });
    const auditWrite = vi.fn();

    await autoRevokeExpiredClaims(db as never, {
      passportRepo: passportRepo() as never,
      redis: fakeRedis().redis as never,
      audit: { write: auditWrite } as never,
    });

    expect(auditWrite).not.toHaveBeenCalled();
  });

  it('carries on with the other claims when one fails, and the failed one stays pending', async () => {
    const { db } = fakeDb({ pending: [{ id: 'clm_a', operator_id: 'op_one' }, { id: 'clm_b', operator_id: 'op_one' }] });
    const repo = {
      revokeByCarriedClaim: vi
        .fn()
        .mockRejectedValueOnce(new Error('db blip'))
        .mockResolvedValueOnce({ rows: [] }),
    };
    const auditWrite = vi.fn(async () => 'aud');

    await expect(
      autoRevokeExpiredClaims(db as never, {
        passportRepo: repo as never,
        redis: fakeRedis().redis as never,
        audit: { write: auditWrite } as never,
      }),
    ).rejects.toMatchObject({ failed: 1 });
    expect(auditWrite).toHaveBeenCalledTimes(1);
    expect(auditWrite).toHaveBeenCalledWith(expect.objectContaining({ payload_hash: 'clm_b' }), expect.anything());
  });

  it('does not revoke twice when another worker already took the row', async () => {
    const { db } = fakeDb({ expired: [{ id: 'clm_expired', operator_id: 'op_one' }], take: false });
    const repo = { revokeByCarriedClaim: vi.fn() };

    await autoRevokeExpiredClaims(db as never, {
      passportRepo: repo as never,
      redis: {} as never,
      audit: {} as never,
    });

    expect(repo.revokeByCarriedClaim).not.toHaveBeenCalled();
  });
});
