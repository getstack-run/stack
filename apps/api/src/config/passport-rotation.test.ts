import { describe, expect, it, vi } from 'vitest';
import { kmsSuccessorSealer, passportRotationFromEnv } from './passport-rotation.js';
import {
  takeTokenExchangeSlot,
  TOKEN_EXCHANGE_PER_ADDRESS_PER_MINUTE,
  TOKEN_EXCHANGE_PER_AGENT_PER_MINUTE,
  type TokenExchangeRateStore,
} from '../lib/token-exchange-rate-limit.js';
import { refreshCallerOf } from '../routes/passports.js';

describe('passport rotation settings', () => {
  it('reads the two named values and defaults nothing itself', () => {
    expect(passportRotationFromEnv({ PASSPORT_ROTATION_MODE: 'observe', PASSPORT_TOKEN_EXCHANGE_EXPIRED: 'refuse' }))
      .toEqual({ mode: 'observe', tokenExchangeRefusesExpired: true });
    expect(passportRotationFromEnv({ PASSPORT_ROTATION_MODE: ' enforce ', PASSPORT_TOKEN_EXCHANGE_EXPIRED: 'allow' }))
      .toEqual({ mode: 'enforce', tokenExchangeRefusesExpired: false });
  });

  it('refuses to start on any other value', () => {
    expect(() => passportRotationFromEnv({ PASSPORT_ROTATION_MODE: 'on', PASSPORT_TOKEN_EXCHANGE_EXPIRED: 'refuse' }))
      .toThrow(/PASSPORT_ROTATION_MODE/);
    expect(() => passportRotationFromEnv({ PASSPORT_ROTATION_MODE: 'observe', PASSPORT_TOKEN_EXCHANGE_EXPIRED: '' }))
      .toThrow(/PASSPORT_TOKEN_EXCHANGE_EXPIRED/);
  });
});

describe('the successor sealer', () => {
  it('binds the sealed token to the operator, the purpose and the jti it replaced', async () => {
    const kms = {
      encrypt: vi.fn(async (_value: string, _ctx: Record<string, string>) => ({ ciphertext: 'sealed' })),
      decrypt: vi.fn(async (_sealed: string, _ctx: Record<string, string>) => 'token'),
    };
    const sealer = kmsSuccessorSealer(kms as never);
    expect(await sealer.seal({ operatorId: 'op_a', sourceJti: 'ppt_1', token: 'token' })).toBe('sealed');
    expect(await sealer.open({ operatorId: 'op_a', sourceJti: 'ppt_1', sealed: 'sealed' })).toBe('token');
    const context = { operator_id: 'op_a', purpose: 'passport_successor', jti: 'ppt_1' };
    expect(kms.encrypt).toHaveBeenCalledWith('token', context);
    expect(kms.decrypt).toHaveBeenCalledWith('sealed', context);
  });
});

describe('who is renewing a Passport', () => {
  it('names the proof the request carried, strongest first', () => {
    expect(refreshCallerOf({ passportContext: { jti: 'ppt_1' }, agentId: 'agt_1' })).toEqual({ kind: 'passport', jti: 'ppt_1' });
    expect(refreshCallerOf({ agentId: 'agt_1', freshAgentProof: true })).toEqual({ kind: 'agent_key' });
    expect(refreshCallerOf({ agentId: 'agt_1' })).toEqual({ kind: 'agent_session' });
    expect(refreshCallerOf({})).toEqual({ kind: 'owner' });
  });
});

describe('the token exchange rate limit', () => {
  function store(fail = false): TokenExchangeRateStore & { counts: Map<string, number> } {
    const counts = new Map<string, number>();
    return {
      counts,
      multi() {
        let key = '';
        const pipeline = {
          incr(k: string) { key = k; return pipeline; },
          expire() { return pipeline; },
          async exec(): Promise<Array<[Error | null, unknown]>> {
            if (fail) throw new Error('redis down');
            const next = (counts.get(key) ?? 0) + 1;
            counts.set(key, next);
            return [[null, next], [null, 1]];
          },
        };
        return pipeline;
      },
    };
  }

  it('refuses past the minute limit of each scope, and never keys on the raw subject', async () => {
    const redis = store();
    const now = new Date('2026-12-13T10:00:30Z');
    for (let i = 0; i < TOKEN_EXCHANGE_PER_AGENT_PER_MINUTE; i += 1) {
      await takeTokenExchangeSlot({ redis, scope: 'agent', subject: 'agt_1', now });
    }
    await expect(takeTokenExchangeSlot({ redis, scope: 'agent', subject: 'agt_1', now }))
      .rejects.toMatchObject({ statusCode: 429 });
    // Another agent and the next minute have their own counters.
    await expect(takeTokenExchangeSlot({ redis, scope: 'agent', subject: 'agt_2', now })).resolves.toBeUndefined();
    await expect(takeTokenExchangeSlot({ redis, scope: 'agent', subject: 'agt_1', now: new Date('2026-12-13T10:01:00Z') }))
      .resolves.toBeUndefined();
    expect(TOKEN_EXCHANGE_PER_ADDRESS_PER_MINUTE).toBeGreaterThan(TOKEN_EXCHANGE_PER_AGENT_PER_MINUTE);
    expect([...redis.counts.keys()].some((key) => key.includes('agt_1'))).toBe(false);
  });

  it('fails closed when the counter cannot be read', async () => {
    await expect(takeTokenExchangeSlot({ redis: store(true), scope: 'address', subject: '203.0.113.9' }))
      .rejects.toMatchObject({ statusCode: 503 });
  });
});
