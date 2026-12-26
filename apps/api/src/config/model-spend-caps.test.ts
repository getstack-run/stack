import { describe, expect, it } from 'vitest';
import { spendCapRuleFor } from '@stack/vault';
import { readModelMonthlyCaps, spendCapBootLines } from './model-spend-caps.js';

describe('the monthly cap on a named Anthropic key', () => {
  it('caps no key unless operators are named', () => {
    expect(readModelMonthlyCaps({})).toEqual({});
    expect(readModelMonthlyCaps({ MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: '  ' })).toEqual({});
  });

  it('caps the named operators at $450 a month unless a cap is given', () => {
    const caps = readModelMonthlyCaps({ MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_self, op_two' });
    expect(caps.anthropic?.capCents).toBe(45_000);
    expect([...(caps.anthropic?.operatorIds ?? [])]).toEqual(['op_self', 'op_two']);
    expect(readModelMonthlyCaps({ MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_self', MODEL_MONTHLY_CAP_ANTHROPIC_CENTS: '20000' }).anthropic?.capCents).toBe(20_000);
    expect(readModelMonthlyCaps({ MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_self', MODEL_MONTHLY_CAP_ANTHROPIC_CENTS: '0' }).anthropic?.capCents).toBe(0);
  });

  it('stops the boot on a value it cannot read, never runs uncapped', () => {
    for (const env of [
      { MODEL_MONTHLY_CAP_ANTHROPIC_CENTS: '45000' },
      { MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'self' },
      { MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_self', MODEL_MONTHLY_CAP_ANTHROPIC_CENTS: '450.00' },
      { MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_self', MODEL_MONTHLY_CAP_ANTHROPIC_CENTS: '-1' },
      { MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_self', MODEL_MONTHLY_CAP_ANTHROPIC_CENTS: '$450' },
    ]) {
      expect(() => readModelMonthlyCaps(env), JSON.stringify(env)).toThrow(/\[BOOT\] MODEL_MONTHLY_CAP_ANTHROPIC/);
    }
  });

  it('says at boot, one fixed line each, whether each cap is on', () => {
    const off = spendCapBootLines(readModelMonthlyCaps({}));
    expect(off).toHaveLength(2);
    expect(off[0]).toBe('[BOOT] spend cap bedrock: off, MODEL_BEDROCK_OPERATORS names no operator, so Bedrock is refused to every operator');
    expect(off[1]).toBe('[BOOT] spend cap anthropic: off, MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS names no operator');
    const on = spendCapBootLines(readModelMonthlyCaps({ MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_two,op_self', MODEL_MONTHLY_CAP_ANTHROPIC_CENTS: '45000' }));
    expect(on[1]).toBe('[BOOT] spend cap anthropic: on, 45000 cents a calendar month (UTC), for op_self, op_two');
  });
});

describe("Bedrock, STACK's own and nobody else's", () => {
  it('is open to nobody unless operators are named, and a bad value stops the boot', () => {
    expect(readModelMonthlyCaps({ MODEL_BEDROCK_OPERATORS: ' ' })).toEqual({});
    expect([...(readModelMonthlyCaps({ MODEL_BEDROCK_OPERATORS: 'op_self' }).bedrockOperatorIds ?? [])]).toEqual(['op_self']);
    for (const value of ['self', 'op_self,stack', 'op_a b']) {
      expect(() => readModelMonthlyCaps({ MODEL_BEDROCK_OPERATORS: value }), value).toThrow(/\[BOOT\] MODEL_BEDROCK_OPERATORS/);
    }
  });

  it("holds a named operator's key to the lifetime cap and gives every other operator no Bedrock at all", () => {
    const caps = readModelMonthlyCaps({ MODEL_BEDROCK_OPERATORS: 'op_self', MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS: 'op_self' });
    expect(spendCapRuleFor(caps, 'op_self', 'bedrock')).toMatchObject({ period: 'lifetime', fromSetting: false });
    expect(spendCapRuleFor(caps, 'op_customer', 'bedrock')).toBeNull();
    expect(spendCapRuleFor({}, 'op_self', 'bedrock')).toBeNull();
    expect(spendCapRuleFor(undefined, 'op_self', 'bedrock')).toBeNull();
    // The Anthropic cap is its own list: naming an operator for Bedrock caps nobody's Anthropic key.
    expect(spendCapRuleFor(readModelMonthlyCaps({ MODEL_BEDROCK_OPERATORS: 'op_self' }), 'op_self', 'anthropic')).toBeNull();
  });

  it('says on, for whom, at boot', () => {
    const lines = spendCapBootLines(readModelMonthlyCaps({ MODEL_BEDROCK_OPERATORS: 'op_two,op_self' }));
    expect(lines[0]).toMatch(/^\[BOOT\] spend cap bedrock: on, \d+ cents over each key's lifetime, for op_self, op_two; Bedrock is refused to every other operator$/);
    expect(lines[1]).toBe('[BOOT] spend cap anthropic: off, MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS names no operator');
  });
});
