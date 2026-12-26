import { describe, expect, it, vi } from 'vitest';
import { BEDROCK_PRICING } from '@stack/shared';
import { LlmUsageService, SPEND_CAPPED_PROVIDERS, type ModelMonthlyCaps } from './llm-usage-service.js';
import type { LlmSpendCapRepository } from '../repositories/llm-spend-cap-repo.js';

// The engine's side of the Bedrock key's lifetime spend cap: the default cap, the refusal a full cap gives, and a
// deployment with no cap table refusing rather than letting a capped call through.

function service(spendCaps?: Partial<LlmSpendCapRepository>, monthlyCaps?: ModelMonthlyCaps) {
  return new LlmUsageService({
    repo: {} as never,
    securityEvent: {} as never,
    openRouterPricing: { get: vi.fn(async () => null) } as never,
    ...(spendCaps ? { spendCaps: spendCaps as LlmSpendCapRepository } : {}),
    ...(monthlyCaps ? { monthlyCaps } : {}),
  });
}

const MONTHLY: ModelMonthlyCaps = { anthropic: { operatorIds: new Set(['op_self']), capCents: 45_000 } };
/** Bedrock is STACK's own: only an operator MODEL_BEDROCK_OPERATORS names has a Bedrock cap, and so a way to call it at all. */
const BEDROCK: ModelMonthlyCaps = { bedrockOperatorIds: new Set(['op_1']) };

describe('the spend cap of a capped provider', () => {
  it('reserves the worst case under a default of $900, as whole microcents', async () => {
    const reserve = vi.fn(async (input: { holdId: string }) => ({ ok: true as const, holdId: input.holdId }));
    const holdId = await service({ reserve }, BEDROCK).reserveSpendCap({ operatorId: 'op_1', provider: 'bedrock', worstMicrocents: 10.2 });
    expect(holdId).toMatch(/^lsh_/);
    expect(reserve).toHaveBeenCalledWith(expect.objectContaining({ operatorId: 'op_1', provider: 'bedrock', amountMicrocents: 11, defaultCapMicrocents: 90_000_000_000 }));
    expect(SPEND_CAPPED_PROVIDERS).toEqual({ bedrock: 90_000 });
  });

  it('refuses with 402 PROVIDER_SPEND_CAP_REACHED and what is left, when the cap has no room', async () => {
    const reserve = vi.fn(async () => ({ ok: false as const, state: { capMicrocents: 90_000_000_000, spentMicrocents: 89_999_000_000, reservedMicrocents: 500_000_000, period: 'lifetime' as const } }));
    const error = await service({ reserve }, BEDROCK).reserveSpendCap({ operatorId: 'op_1', provider: 'bedrock', worstMicrocents: 600_000_000 }).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: 'PROVIDER_SPEND_CAP_REACHED', statusCode: 402 });
    expect((error as { details: Record<string, number> }).details).toMatchObject({ cap_cents: 90_000, spent_cents: 89_999, reserved_cents: 500, needed_cents: 600 });
  });

  it('refuses a provider with no cap, and fails closed with no cap table', async () => {
    await expect(service({}).reserveSpendCap({ operatorId: 'op_1', provider: 'anthropic', worstMicrocents: 1 })).rejects.toThrow(/no spend cap/);
    // Bedrock for an operator nobody named has no cap, so nothing to reserve under: refused before any table is asked.
    const reserve = vi.fn();
    await expect(service({ reserve }, BEDROCK).reserveSpendCap({ operatorId: 'op_other', provider: 'bedrock', worstMicrocents: 1 })).rejects.toThrow(/bedrock has no spend cap/);
    expect(reserve).not.toHaveBeenCalled();
    await expect(service(undefined, BEDROCK).reserveSpendCap({ operatorId: 'op_1', provider: 'bedrock', worstMicrocents: 1 })).rejects.toMatchObject({ code: 'NOT_CONFIGURED' });
    await expect(service().settleSpendCap('lsh_1', 1)).rejects.toThrow();
    await expect(service().releaseSpendCap('lsh_1')).rejects.toThrow();
  });

  it('prices a Bedrock call only by its exact profile id', async () => {
    const auth = service({});
    const priced = await auth.authorizeGateway({ operatorId: 'op_1', provider: 'bedrock', model: 'global.anthropic.claude-opus-5-6', requestBytes: 100, maxOutputTokens: 10, completionCount: 1, imageCount: 0, unsupportedCostReason: null });
    expect(priced.pricing).toEqual(BEDROCK_PRICING['global.anthropic.claude-opus-5-6']);
    const unpriced = await auth.authorizeGateway({ operatorId: 'op_1', provider: 'bedrock', model: 'us.anthropic.claude-opus-5-6', requestBytes: 100, maxOutputTokens: 10, completionCount: 1, imageCount: 0, unsupportedCostReason: null });
    expect(unpriced.pricing ?? null).toBeNull();
  });
});

describe('the monthly cap on an Anthropic key the deployment names', () => {
  it('holds only the named operators, monthly, with the setting as the cap', () => {
    const usage = service({}, MONTHLY);
    expect(usage.spendCapFor('op_self', 'anthropic')).toEqual({ capCents: 45_000, period: 'month', fromSetting: true });
    expect(usage.spendCapFor('op_other', 'anthropic')).toBeNull();
    expect(usage.spendCapFor('op_self', 'openai')).toBeNull();
    expect(usage.spendCapFor('op_self', 'bedrock')).toBeNull();
    expect(service({}, { ...MONTHLY, bedrockOperatorIds: new Set(['op_self']) }).spendCapFor('op_self', 'bedrock')).toEqual({ capCents: 90_000, period: 'lifetime', fromSetting: false });
    expect(service({}).spendCapFor('op_self', 'anthropic')).toBeNull();
  });

  it('reserves under the month\'s cap and says so when it is full', async () => {
    const reserve = vi.fn(async (input: { holdId: string }) => ({ ok: true as const, holdId: input.holdId }));
    await service({ reserve }, MONTHLY).reserveSpendCap({ operatorId: 'op_self', provider: 'anthropic', worstMicrocents: 5 });
    expect(reserve).toHaveBeenCalledWith(expect.objectContaining({ provider: 'anthropic', defaultCapMicrocents: 45_000_000_000, period: 'month', capFromSetting: true }));
    const full = vi.fn(async () => ({ ok: false as const, state: { capMicrocents: 45_000_000_000, spentMicrocents: 44_990_000_000, reservedMicrocents: 0, period: 'month' as const } }));
    const error = await service({ reserve: full }, MONTHLY).reserveSpendCap({ operatorId: 'op_self', provider: 'anthropic', worstMicrocents: 20_000_000 }).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: 'PROVIDER_SPEND_CAP_REACHED', statusCode: 402 });
    expect((error as Error).message).toMatch(/monthly spend cap/);
    expect((error as { details: Record<string, unknown> }).details).toMatchObject({ provider: 'anthropic', period: 'month', cap_cents: 45_000, spent_cents: 44_990 });
  });

  it('refuses a named key\'s call when there is no cap table, never lets it through', async () => {
    await expect(service(undefined, MONTHLY).reserveSpendCap({ operatorId: 'op_self', provider: 'anthropic', worstMicrocents: 1 })).rejects.toThrow(/spend cap/);
  });
});
