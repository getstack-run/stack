import { describe, it, expect } from 'vitest';
import {
  ANTHROPIC_PRICING,
  lookupModelPricing,
  readAnthropicUsage,
  OPENAI_PRICING,
  GOOGLE_PRICING,
  BEDROCK_PRICING,
  BEDROCK_SPEND_CAP_DEFAULT_CENTS,
  ANTHROPIC_MONTHLY_SPEND_CAP_DEFAULT_CENTS,
  maximumRates,
  LLM_GATEWAY_MARKUP_BPS,
  MICROCENTS_PER_CENT,
  calculateLlmCost,
  costFromProviderReported,
  costFromHeldCents,
  costFromCatalogueUsdMicros,
} from './llm-pricing.js';

// The default fee is zero (no-markup.test.ts pins it); the arithmetic below is
// checked with an explicit 15% so a fee reintroduced later is still computed
// exactly, in whole micro-cents.
const FIFTEEN_PERCENT = 1500;

describe('calculateLlmCost — math', () => {
  it('C1 claude-opus-4-7 with (10000 prompt, 5000 completion)', () => {
    const pricing = ANTHROPIC_PRICING['claude-opus-4-7']!;
    const c = calculateLlmCost(pricing, 10000, 5000, { markup_bps: FIFTEEN_PERCENT });
    // 10000 * 1500/1e6 = 15c + 5000 * 7500/1e6 = 37.5c = 52.5c exactly.
    // held precisely rather than ceil'd up to 53.
    expect(c.provider_cost_microcents).toBe(52_500_000);
    expect(c.provider_cost_cents).toBe(53); // rounded VIEW only
    expect(c.markup_microcents).toBe(7_875_000); // 52.5 * 0.15
    expect(c.basis).toBe('catalog');
  });

  it('C2 gpt-4o-mini with (1M prompt, 0 completion)', () => {
    const pricing = OPENAI_PRICING['gpt-4o-mini']!;
    const c = calculateLlmCost(pricing, 1_000_000, 0, { markup_bps: FIFTEEN_PERCENT });
    expect(c.provider_cost_cents).toBe(15);
    expect(c.markup_microcents).toBe(2_250_000); // 2.25c, not ceil'd to 3
    expect(c.markup_cents).toBe(2);
    expect(c.total_cost_microcents).toBe(17_250_000);
  });

  it('C3 zero tokens → all zero', () => {
    const pricing = ANTHROPIC_PRICING['claude-sonnet-4-6']!;
    const c = calculateLlmCost(pricing, 0, 0);
    expect(c.provider_cost_microcents).toBe(0);
    expect(c.markup_cents).toBe(0);
    expect(c.total_cost_cents).toBe(0);
  });

  it('C5 a given markup is exactly that share of provider cost, held precisely', () => {
    for (const provider of [1, 7, 100, 999, 6666]) {
      const pricing = { input_cents_per_1m: provider, output_cents_per_1m: 0 };
      const c = calculateLlmCost(pricing, 1_000_000, 0, { markup_bps: FIFTEEN_PERCENT });
      expect(c.provider_cost_microcents).toBe(provider * MICROCENTS_PER_CENT);
      expect(c.markup_microcents).toBe(Math.round(provider * MICROCENTS_PER_CENT * 0.15));
    }
  });
});

// ── the two errors that made recorded cost several times the real bill ──
describe('calculateLlmCost — cost truth', () => {
  it('C7 a sub-cent call is NOT rounded up to a whole cent', () => {
    // A classifier call: 9 prompt tokens on a cheap model. The old ceil()
    // recorded this as a full cent, ~300x over, and billed a cent of markup on
    // top of it. Both figures now survive at their real size.
    const pricing = { input_cents_per_1m: 100, output_cents_per_1m: 500 };
    const c = calculateLlmCost(pricing, 9, 4);
    expect(c.provider_cost_microcents).toBe(9 * 100 + 4 * 500); // 2900 microcents
    expect(c.provider_cost_cents).toBe(0); // rounds to nothing, and should
    expect(c.provider_cost_microcents).toBeGreaterThan(0); // but is not nothing
  });

  it('C8 cached prompt tokens bill at the cache-read rate, not list price', () => {
    const pricing = {
      input_cents_per_1m: 300,
      output_cents_per_1m: 1500,
      cached_input_cents_per_1m: 30, // 10% of base, the published shape
    };
    const fresh = calculateLlmCost(pricing, 1_000_000, 0);
    const cached = calculateLlmCost(pricing, 1_000_000, 0, { cached_prompt_tokens: 900_000 });
    expect(fresh.provider_cost_microcents).toBe(300_000_000);
    // 100k fresh at 300 + 900k cached at 30.
    expect(cached.provider_cost_microcents).toBe(30_000_000 + 27_000_000);
    // This ratio IS the bug: a cache-heavy workload costed at list price.
    expect(fresh.provider_cost_microcents / cached.provider_cost_microcents).toBeCloseTo(5.26, 1);
  });

  it('C9 cached tokens are clamped to the prompt count and never go negative', () => {
    const pricing = {
      input_cents_per_1m: 300,
      output_cents_per_1m: 0,
      cached_input_cents_per_1m: 30,
    };
    const over = calculateLlmCost(pricing, 1000, 0, { cached_prompt_tokens: 999_999 });
    expect(over.provider_cost_microcents).toBe(1000 * 30); // all of it cached
    const negative = calculateLlmCost(pricing, 1000, 0, { cached_prompt_tokens: -5 });
    expect(negative.provider_cost_microcents).toBe(1000 * 300); // none of it
  });

  it('C10 a cache rate we do not have falls back to the full input rate', () => {
    // Never invent a price: with no published cache-read figure the estimate
    // stays high rather than guessing low.
    const pricing = { input_cents_per_1m: 300, output_cents_per_1m: 0 };
    const c = calculateLlmCost(pricing, 1_000_000, 0, { cached_prompt_tokens: 1_000_000 });
    expect(c.provider_cost_microcents).toBe(300_000_000);
  });

  it('C11 provider-reported cost is used verbatim and marked as such', () => {
    // The real shape of an OpenRouter response: usage.cost = 0.000029 USD.
    const c = costFromProviderReported(0.000029, FIFTEEN_PERCENT);
    expect(c.basis).toBe('provider_reported');
    expect(c.provider_cost_microcents).toBe(2900); // 0.0029c
    expect(c.markup_microcents).toBe(435); // 15%
    expect(c.provider_cost_cents).toBe(0);
  });

  it('C12 the provider-reported figure matches the bill; catalog math overstates it', () => {
    // 1,000,000 prompt + 10,000 completion tokens on a 300/1500 model: catalog
    // math gives $3.15 and the provider reports $0.60 (mostly cache reads).
    const sonnet = { input_cents_per_1m: 300, output_cents_per_1m: 1500 };
    const estimated = calculateLlmCost(sonnet, 1_000_000, 10_000);
    const estimatedUsd = estimated.provider_cost_microcents / MICROCENTS_PER_CENT / 100;
    const actual = costFromProviderReported(0.6);
    expect(estimatedUsd).toBeGreaterThan(3); // the number we recorded
    expect(actual.provider_cost_microcents / MICROCENTS_PER_CENT / 100).toBeCloseTo(0.6, 2);
    expect(estimatedUsd / 0.6).toBeGreaterThan(5); // the overstatement, ~5x
  });
});

describe('LLM pricing catalog integrity', () => {
  it('C6 no duplicate model IDs across catalogs (collisions would shadow)', () => {
    const all = [...Object.keys(ANTHROPIC_PRICING), ...Object.keys(OPENAI_PRICING), ...Object.keys(GOOGLE_PRICING), ...Object.keys(BEDROCK_PRICING)];
    const unique = new Set(all);
    expect(unique.size).toBe(all.length);
  });

  it('C6 any cache-read rate is below the input rate it discounts', () => {
    for (const [model, p] of Object.entries({ ...ANTHROPIC_PRICING, ...OPENAI_PRICING, ...GOOGLE_PRICING, ...BEDROCK_PRICING })) {
      if (p.cached_input_cents_per_1m === undefined) continue;
      expect(p.cached_input_cents_per_1m, `${model} cached < input`).toBeLessThan(
        p.input_cents_per_1m,
      );
    }
  });
});

describe('costFromHeldCents', () => {
  it('splits a whole-cent hold into provider cost and a 15% fee, totalling the hold exactly', () => {
    const c = costFromHeldCents(115, FIFTEEN_PERCENT);
    expect(c.total_cost_microcents).toBe(115 * MICROCENTS_PER_CENT);
    expect(c.provider_cost_microcents).toBe(100 * MICROCENTS_PER_CENT);
    expect(c.markup_microcents).toBe(15 * MICROCENTS_PER_CENT);
    expect(c.basis).toBe('catalog');
  });

  it('never rounds the total away from the held amount', () => {
    for (const cents of [1, 2, 7, 33, 999, 123_457]) {
      const c = costFromHeldCents(cents);
      expect(c.provider_cost_microcents + c.markup_microcents).toBe(cents * MICROCENTS_PER_CENT);
      expect(c.markup_microcents).toBeGreaterThanOrEqual(0);
    }
  });

  it('refuses a non-positive or fractional hold', () => {
    expect(() => costFromHeldCents(0)).toThrow();
    expect(() => costFromHeldCents(1.5)).toThrow();
  });
});

describe('costFromCatalogueUsdMicros', () => {
  it('turns catalogue micro-dollars into micro-cents with the catalog basis and no fee at the default markup', () => {
    // 36,000 micro-dollars = $0.036 = 3.6 cents = 3,600,000 micro-cents.
    expect(costFromCatalogueUsdMicros(36_000)).toMatchObject({
      provider_cost_microcents: 3_600_000,
      markup_microcents: LLM_GATEWAY_MARKUP_BPS === 0 ? 0 : expect.any(Number),
      total_cost_cents: 4,
      basis: 'catalog',
    });
  });

  it('adds an explicit markup exactly', () => {
    expect(costFromCatalogueUsdMicros(10_000, FIFTEEN_PERCENT)).toMatchObject({
      provider_cost_microcents: 1_000_000,
      markup_microcents: 150_000,
      total_cost_microcents: 1_150_000,
      basis: 'catalog',
    });
  });
});

describe('Anthropic price list for the current models', () => {
  const expected: Array<[string, number, number, number | undefined]> = [
    ['claude-opus-5-6', 400, 2000, 20],
    ['claude-opus-5-5', 400, 2000, 20],
    ['claude-opus-5', 500, 2500, undefined],
    ['claude-opus-4-8', 500, 2500, undefined],
    ['claude-opus-4-6', 500, 2500, undefined],
    ['claude-sonnet-5-6', 200, 1000, 10],
    ['claude-sonnet-5-5', 200, 1000, 10],
    ['claude-sonnet-5', 200, 1000, undefined],
    ['claude-haiku-5-5', 10, 50, undefined],
    ['claude-haiku-4-5', 100, 500, undefined],
    ['claude-fable-5-2', 800, 4000, 20],
    ['claude-fable-5-1', 1000, 5000, undefined],
    ['claude-fable-5', 1000, 5000, undefined],
  ];

  it.each(expected)('%s resolves at its published price', (model, input, output, cached) => {
    const p = lookupModelPricing(ANTHROPIC_PRICING, model);
    expect(p?.input_cents_per_1m).toBe(input);
    expect(p?.output_cents_per_1m).toBe(output);
    expect(p?.cached_input_cents_per_1m).toBeCloseTo(cached ?? input * 0.1, 6);
    expect(p?.cache_write_cents_per_1m).toBeCloseTo(input * 1.25, 6);
    expect(p?.cache_write_1h_cents_per_1m).toBeCloseTo(input * 2, 6);
  });

  it('a Haiku 5.5 prompt above 100,000 tokens is priced at the long rates, and its worst case at the highest', () => {
    const haiku = lookupModelPricing(ANTHROPIC_PRICING, 'claude-haiku-5-5')!;
    expect(calculateLlmCost(haiku, 100_000, 1_000).provider_cost_microcents).toBe(100_000 * 10 + 1_000 * 50);
    expect(calculateLlmCost(haiku, 100_001, 1_000).provider_cost_microcents).toBe(100_001 * 50 + 1_000 * 250);
    expect(maximumRates(haiku)).toEqual({ input_cents_per_1m: 100, output_cents_per_1m: 250 });
  });

  it('a dated id resolves to its undated price, and an undated id to its dated one', () => {
    expect(lookupModelPricing(ANTHROPIC_PRICING, 'claude-haiku-4-5-20251001')).toBeTruthy();
    expect(lookupModelPricing(ANTHROPIC_PRICING, 'claude-haiku-4-5')).toBeTruthy();
    expect(lookupModelPricing(ANTHROPIC_PRICING, 'claude-opus-5-20261101')).toEqual(
      ANTHROPIC_PRICING['claude-opus-5'],
    );
    expect(lookupModelPricing(ANTHROPIC_PRICING, 'claude-3-5-sonnet')).toEqual(
      ANTHROPIC_PRICING['claude-3-5-sonnet-20241022'],
    );
  });

  it('an unknown id still misses', () => {
    expect(lookupModelPricing(ANTHROPIC_PRICING, 'claude-nothing-9')).toBeNull();
    expect(lookupModelPricing(ANTHROPIC_PRICING, 'claude-opus')).toBeNull();
  });
});

describe('cache tokens', () => {
  const opus = ANTHROPIC_PRICING['claude-opus-5-5']!;

  it('prices fresh input, cache reads and 5-minute and 1-hour cache writes each at its own rate', () => {
    // 1M fresh at 400c, 1M read at 20c, 1M 5-minute write at 500c, 1M 1-hour write at 800c.
    const c = calculateLlmCost(opus, 4_000_000, 0, { cached_prompt_tokens: 1_000_000, cache_write_tokens: 1_000_000, cache_write_1h_tokens: 1_000_000, markup_bps: 0 });
    expect(c.provider_cost_microcents).toBe((400 + 20 + 500 + 800) * MICROCENTS_PER_CENT);
  });

  it('never bills more cache tokens than there are prompt tokens', () => {
    const c = calculateLlmCost(opus, 1_000_000, 0, { cached_prompt_tokens: 900_000, cache_write_tokens: 900_000, markup_bps: 0 });
    expect(c.provider_cost_microcents).toBe(900_000 * 20 + 100_000 * 500);
  });
});

describe('readAnthropicUsage', () => {
  it('adds the cache tokens back to the input Anthropic reports without them', () => {
    // A real-shaped answer of an agent that caches its context: 2 fresh tokens, a large cached prefix.
    const usage = readAnthropicUsage({
      input_tokens: 2,
      cache_creation_input_tokens: 1200,
      cache_read_input_tokens: 48000,
      cache_creation: { ephemeral_5m_input_tokens: 1000, ephemeral_1h_input_tokens: 200 },
      output_tokens: 310,
      service_tier: 'standard',
    });
    expect(usage).toEqual({
      prompt_tokens: 49202,
      completion_tokens: 310,
      cached_prompt_tokens: 48000,
      cache_write_prompt_tokens: 1000,
      cache_write_1h_prompt_tokens: 200,
    });
  });

  it('counts the whole write as 5-minute when the answer does not split it, and omits absent cache fields', () => {
    expect(readAnthropicUsage({ input_tokens: 5, output_tokens: 1, cache_creation_input_tokens: 700 })).toEqual({
      prompt_tokens: 705, completion_tokens: 1, cache_write_prompt_tokens: 700,
    });
    expect(readAnthropicUsage({ input_tokens: 5, output_tokens: 1 })).toEqual({ prompt_tokens: 5, completion_tokens: 1 });
  });

  it('is null without an input and an output count', () => {
    expect(readAnthropicUsage({ output_tokens: 4 })).toBeNull();
    expect(readAnthropicUsage(null)).toBeNull();
    expect(readAnthropicUsage('x')).toBeNull();
  });
});

describe('Google Gemini prices', () => {
  it('gemini-helium is $1.50 in, $7.50 out and $0.075 cached per million tokens (aistudio.google.com/docs/pricing)', () => {
    expect(GOOGLE_PRICING['gemini-helium']).toEqual({ input_cents_per_1m: 150, output_cents_per_1m: 750, cached_input_cents_per_1m: 7.5 });
  });

  it('a call of 1M fresh input, 200k cached input and 100k output costs $1.50 + $0.015 + $0.75, on the catalog basis', () => {
    const cost = calculateLlmCost(GOOGLE_PRICING['gemini-helium']!, 1_200_000, 100_000, { cached_prompt_tokens: 200_000 });
    expect(cost.basis).toBe('catalog');
    expect(cost.provider_cost_microcents).toBe(150 * 1_000_000 + 1.5 * 1_000_000 + 75 * 1_000_000);
  });
});

describe('Claude on Amazon Bedrock prices', () => {
  // AWS Price List API, AmazonBedrockFoundationModels, eu-north-1 and eu-central-1 (the same), read 22 Dec 2026.
  it('B1 holds the list prices per million tokens, in cents', () => {
    expect(BEDROCK_PRICING['global.anthropic.claude-opus-5-6']).toEqual({
      input_cents_per_1m: 400, output_cents_per_1m: 2000, cached_input_cents_per_1m: 20, cache_write_cents_per_1m: 500, cache_write_1h_cents_per_1m: 800,
    });
    expect(BEDROCK_PRICING['global.anthropic.claude-sonnet-5-6']).toMatchObject({ input_cents_per_1m: 200, output_cents_per_1m: 1000 });
    expect(BEDROCK_PRICING['eu.anthropic.claude-haiku-5-5']).toMatchObject({ input_cents_per_1m: 11, output_cents_per_1m: 55 });
    expect(BEDROCK_SPEND_CAP_DEFAULT_CENTS).toBe(90_000);
    expect(ANTHROPIC_MONTHLY_SPEND_CAP_DEFAULT_CENTS).toBe(45_000);
  });

  it('B2 prices a Haiku prompt above 100,000 tokens at the long tier, every token of it', () => {
    const haiku = BEDROCK_PRICING['global.anthropic.claude-haiku-5-5']!;
    expect(calculateLlmCost(haiku, 100_000, 1_000).provider_cost_microcents).toBe((100_000 * 10 + 1_000 * 50) * 1);
    // 100,001 prompt tokens at 50 c/M and 1,000 output tokens at 250 c/M, in microcents (1 c/M per token = 1 microcent).
    expect(calculateLlmCost(haiku, 100_001, 1_000).provider_cost_microcents).toBe(100_001 * 50 + 1_000 * 250);
  });

  it('B3 the worst-case rates are the highest input-side and output-side rates of every tier', () => {
    expect(maximumRates(BEDROCK_PRICING['global.anthropic.claude-opus-5-6']!)).toEqual({ input_cents_per_1m: 800, output_cents_per_1m: 2000 });
    expect(maximumRates(BEDROCK_PRICING['eu.anthropic.claude-haiku-5-5']!)).toEqual({ input_cents_per_1m: 110, output_cents_per_1m: 275 });
  });

  it('B4 a worst case is never below the real cost of the same tokens, whatever the cache split', () => {
    for (const pricing of Object.values(BEDROCK_PRICING)) {
      const worst = calculateLlmCost(maximumRates(pricing), 150_000, 8_000).provider_cost_microcents;
      for (const split of [{}, { cached_prompt_tokens: 150_000 }, { cache_write_1h_tokens: 150_000 }, { cache_write_tokens: 75_000, cached_prompt_tokens: 75_000 }]) {
        expect(calculateLlmCost(pricing, 150_000, 8_000, split).provider_cost_microcents).toBeLessThanOrEqual(worst);
      }
    }
  });
});
