import {
  ids,
  ANTHROPIC_PRICING,
  BEDROCK_PRICING,
  BEDROCK_SPEND_CAP_DEFAULT_CENTS,
  GOOGLE_PRICING,
  MICROCENTS_PER_CENT,
  NotConfiguredError,
  SpendRefusedError,
  lookupModelPricing,
  OPENAI_PRICING,
  calculateLlmCost,
  costFromProviderReported,
  type LlmCostBreakdown,
  type LlmModelPricing,
} from '@stack/shared';
import type {
  LlmUsageRepository,
  ListArgs as RepoListArgs,
  SummaryArgs as RepoSummaryArgs,
  LlmUsageRowSelect,
  SummaryBucket,
} from '../repositories/llm-usage-repo.js';
import type { LlmSpendCapRepository, SpendCapPeriod, SpendCapProvider } from '../repositories/llm-spend-cap-repo.js';
import type { SecurityEventService } from './security-event-service.js';
import type { OpenRouterPricingResolver } from './openrouter-pricing.js';
import { LLM_FORWARD_TIMEOUT_MS, LLM_STREAM_TOTAL_TIMEOUT_MS, type LlmProvider, type LlmUsage } from './llm-gateway-service.js';

/**
 * What a gateway call was authorized against: whether its cost can be bounded, the price it was computed
 * from, and the worst case something holds for it. On the customer's own key nothing is held, so the worst
 * case is zero; a deployment that runs a call on a key of its own extends this with what it holds.
 */
export interface GatewayAuthorization {
  bounded: boolean;
  denyReason: string | null;
  heldCents: number;
  pricing: LlmModelPricing | null;
}

export interface AuthorizeGatewayInput {
  operatorId: string;
  provider: LlmProvider;
  model: string;
  requestBytes: number;
  maxOutputTokens: number | null;
  completionCount: number;
  imageCount: number;
  unsupportedCostReason?: string | null;
  /** The agent making the call. A deployment may count the call against that agent's budget; the engine does not. */
  agentId?: string;
}

export interface RecordUsageInput {
  operatorId: string;
  agentId: string;
  passportJti: string;
  missionId: string | null;
  provider: LlmProvider;
  model: string;
  usage: LlmUsage;
  streaming: boolean;
  authorization: GatewayAuthorization;
}

export interface RecordUsageResult {
  llmUsageId: string;
  cost: LlmCostBreakdown | null;
}

export interface LlmUsageServiceDeps {
  repo: LlmUsageRepository;
  securityEvent: SecurityEventService;
  openRouterPricing: OpenRouterPricingResolver;
  /** The spend caps on an operator's own provider key; without it a capped call (Bedrock, a named Anthropic key) is refused. */
  spendCaps?: LlmSpendCapRepository;
  /** The monthly caps the deployment sets on some operators' own key (`readModelMonthlyCaps`); none when absent. */
  monthlyCaps?: ModelMonthlyCaps;
}

/**
 * How long a spend cap hold can belong to a call still running: the longest a gateway call can take (a stream's whole
 * time, `LLM_STREAM_TOTAL_TIMEOUT_MS`, is longer than a plain call's) and 15 minutes for what runs before and after it.
 * A hold older than this was left by a process that died, and the next reservation settles it at its worst case.
 */
export const SPEND_HOLD_LIFETIME_MS = Math.max(LLM_STREAM_TOTAL_TIMEOUT_MS, LLM_FORWARD_TIMEOUT_MS) + 15 * 60 * 1000;

/**
 * The providers whose calls on an operator's own key are held to a lifetime cap, and each one's default cap in cents.
 * Only for the operators the deployment names (`ModelMonthlyCaps.bedrockOperatorIds`); nobody else reaches them.
 */
export const SPEND_CAPPED_PROVIDERS: Readonly<Partial<Record<LlmProvider, number>>> = {
  bedrock: BEDROCK_SPEND_CAP_DEFAULT_CENTS,
};

/** The providers a deployment may hold to a monthly cap for the operators it names. */
export const MONTHLY_CAPPABLE_PROVIDERS = ['anthropic'] as const;
export type MonthlyCappableProvider = (typeof MONTHLY_CAPPABLE_PROVIDERS)[number];

/** For each provider, the operators whose own key with it stops at a monthly cap, and that cap in cents. */
export type ModelMonthlyCaps = Readonly<Partial<Record<MonthlyCappableProvider, { operatorIds: ReadonlySet<string>; capCents: number }>>> & {
  /**
   * The operators that may use Bedrock at all (`MODEL_BEDROCK_OPERATORS`), each on its own key held to the lifetime cap.
   * Bedrock is STACK's own, not a provider offered to customers: for every other operator it is an unknown provider.
   */
  readonly bedrockOperatorIds?: ReadonlySet<string>;
};

/** The cap one operator's calls with one provider are held to. */
export interface SpendCapRule {
  capCents: number;
  period: SpendCapPeriod;
  /** The deployment's setting: it replaces the cap row's cap on every call. A default only makes the row. */
  fromSetting: boolean;
}

/**
 * The cap an operator's calls with a provider are held to, or null when they have none: Bedrock (a lifetime cap) and
 * Anthropic (a monthly cap) only for an operator the deployment names. Pure: the gateway's reservation, the Bedrock
 * route's admission and the vault's refusal to hand such a key to anything but the gateway
 * (ServiceConnectionHooks.spendCapped) all ask it. A Bedrock call of an operator with no Bedrock cap is never made.
 */
export function spendCapRuleFor(monthlyCaps: ModelMonthlyCaps | undefined, operatorId: string, provider: string): SpendCapRule | null {
  const lifetimeCents = Object.hasOwn(SPEND_CAPPED_PROVIDERS, provider) ? SPEND_CAPPED_PROVIDERS[provider as LlmProvider] : undefined;
  if (lifetimeCents !== undefined) {
    return monthlyCaps?.bedrockOperatorIds?.has(operatorId) ? { capCents: lifetimeCents, period: 'lifetime', fromSetting: false } : null;
  }
  const monthly = (MONTHLY_CAPPABLE_PROVIDERS as readonly string[]).includes(provider)
    ? monthlyCaps?.[provider as MonthlyCappableProvider]
    : undefined;
  if (monthly && monthly.operatorIds.has(operatorId)) return { capCents: monthly.capCents, period: 'month', fromSetting: true };
  return null;
}

/**
 * The cost ledger of the model gateway. A call on the customer's own key is priced from the provider's own
 * published price (or the cost the provider reports) and recorded; nothing is held or charged for it. A
 * deployment that also runs calls on a key of its own extends this class with the holds and charges those need.
 */
export class LlmUsageService {
  constructor(protected readonly deps: LlmUsageServiceDeps) {}

  /** Check that this request's cost can be bounded, and say what it was priced from. */
  async authorizeGateway(input: AuthorizeGatewayInput): Promise<GatewayAuthorization> {
    this.assertGatewayInput(input);
    const pricing = await this.lookup(input.provider, input.model);
    const denyReason = gatewayDenyReason(input, pricing);
    return {
      bounded: denyReason === null,
      denyReason,
      heldCents: 0,
      pricing: denyReason ? null : pricing,
    };
  }

  /** Nothing was held for a call on the customer's own key, so there is nothing to release. */
  async releaseGatewayAuthorization(
    _operatorId: string,
    _authorization: GatewayAuthorization,
  ): Promise<void> {}

  async record(input: RecordUsageInput): Promise<RecordUsageResult> {
    const reported = input.usage.provider_cost_usd;
    const pricing = reported === undefined
      ? input.authorization.pricing ?? await this.lookup(input.provider, input.model)
      : null;
    const cost = reported !== undefined
      ? costFromProviderReported(reported)
      : pricing
        ? calculateLlmCost(pricing, input.usage.prompt_tokens, input.usage.completion_tokens, {
            ...(input.usage.cached_prompt_tokens !== undefined
              ? { cached_prompt_tokens: input.usage.cached_prompt_tokens }
              : {}),
            ...(input.usage.cache_write_prompt_tokens !== undefined
              ? { cache_write_tokens: input.usage.cache_write_prompt_tokens }
              : {}),
            ...(input.usage.cache_write_1h_prompt_tokens !== undefined
              ? { cache_write_1h_tokens: input.usage.cache_write_1h_prompt_tokens }
              : {}),
          })
        : null;

    if (reported === undefined && !pricing) await this.recordPricingMiss(input);

    const llmUsageId = ids.llmUsage();
    await this.deps.repo.insert({
      id: llmUsageId,
      operator_id: input.operatorId,
      agent_id: input.agentId,
      passport_jti: input.passportJti,
      mission_id: input.missionId,
      provider: input.provider,
      model: input.model,
      prompt_tokens: input.usage.prompt_tokens,
      completion_tokens: input.usage.completion_tokens,
      total_tokens: input.usage.total_tokens,
      provider_cost_cents: cost?.provider_cost_cents ?? null,
      markup_cents: cost?.markup_cents ?? null,
      total_cost_cents: cost?.total_cost_cents ?? null,
      provider_cost_microcents: cost?.provider_cost_microcents ?? null,
      markup_microcents: cost?.markup_microcents ?? null,
      total_cost_microcents: cost?.total_cost_microcents ?? null,
      cost_basis: cost?.basis ?? null,
      cached_prompt_tokens: input.usage.cached_prompt_tokens ?? null,
      wallet_debited: false,
      surface: 'gateway',
      provider_payer: 'customer_provider',
      stack_fee_payer: 'none',
      wallet_hold_id: null,
      wallet_fee_kind: null,
      wallet_fee_microcents: null,
      streaming: input.streaming,
    });
    return { llmUsageId, cost };
  }

  protected assertGatewayInput(input: AuthorizeGatewayInput): void {
    if (!Number.isInteger(input.requestBytes) || input.requestBytes < 0) {
      throw new Error(`requestBytes must be a non-negative integer, got ${input.requestBytes}`);
    }
    if (input.maxOutputTokens !== null &&
        (!Number.isInteger(input.maxOutputTokens) || input.maxOutputTokens <= 0)) {
      throw new Error(`maxOutputTokens must be a positive integer or null, got ${input.maxOutputTokens}`);
    }
    if (!Number.isInteger(input.completionCount) || input.completionCount <= 0) {
      throw new Error(`completionCount must be a positive integer, got ${input.completionCount}`);
    }
    if (!Number.isInteger(input.imageCount) || input.imageCount < 0) {
      throw new Error(`imageCount must be a non-negative integer, got ${input.imageCount}`);
    }
  }

  protected async recordPricingMiss(input: {
    operatorId: string;
    agentId?: string | null;
    passportJti?: string | null;
    provider: LlmProvider;
    model: string;
  }): Promise<void> {
    await this.deps.securityEvent
      .record({
        operatorId: input.operatorId,
        agentId: input.agentId ?? 'none',
        passportJti: input.passportJti ?? 'none',
        signalType: 'upstream_not_found',
        severity: 'info',
        message: `LLM pricing lookup miss for ${input.provider}/${input.model}`,
        metadata: {
          provider: input.provider,
          model: input.model,
          pricing_lookup_miss: true,
        },
      })
      .catch(() => {});
  }

  /**
   * The cap an operator's calls with a provider are held to, or null when they have none: Bedrock (a lifetime cap) and
   * Anthropic (a monthly cap) only for an operator the deployment names. Answered from memory, before anything is read
   * or decrypted.
   */
  spendCapFor(operatorId: string, provider: LlmProvider): SpendCapRule | null {
    return spendCapRuleFor(this.deps.monthlyCaps, operatorId, provider);
  }

  /**
   * Reserve a call's worst case under its provider's cap for the operator (`spendCapFor`), before the call's credential
   * is decrypted. Answers the hold's id; refuses with 402 `PROVIDER_SPEND_CAP_REACHED` when the cap has no room for it.
   */
  async reserveSpendCap(input: { operatorId: string; provider: LlmProvider; worstMicrocents: number }): Promise<string> {
    const rule = this.spendCapFor(input.operatorId, input.provider);
    if (rule === null) throw new Error(`${input.provider} has no spend cap`);
    if (!this.deps.spendCaps) throw new NotConfiguredError(`The spend cap of ${input.provider} calls`);
    const outcome = await this.deps.spendCaps.reserve({
      holdId: ids.llmSpendHold(),
      operatorId: input.operatorId,
      provider: input.provider as SpendCapProvider,
      amountMicrocents: Math.max(1, Math.ceil(input.worstMicrocents)),
      defaultCapMicrocents: rule.capCents * MICROCENTS_PER_CENT,
      ...(rule.period === 'month' ? { period: rule.period } : {}),
      ...(rule.fromSetting ? { capFromSetting: true } : {}),
      staleAfterMs: SPEND_HOLD_LIFETIME_MS,
    });
    if (outcome.ok) return outcome.holdId;
    const cents = (microcents: number) => Math.ceil(microcents / MICROCENTS_PER_CENT);
    const which = rule.period === 'month' ? `monthly spend cap (this calendar month, UTC)` : 'spend cap';
    throw new SpendRefusedError(
      `This call could cost up to ${cents(input.worstMicrocents)} cents, and the ${input.provider} key's ${which} has ` +
        `${Math.max(0, cents(outcome.state.capMicrocents - outcome.state.spentMicrocents - outcome.state.reservedMicrocents))} cents left ` +
        `(cap ${cents(outcome.state.capMicrocents)}, spent ${cents(outcome.state.spentMicrocents)}, held by calls running ${cents(outcome.state.reservedMicrocents)}).`,
      'PROVIDER_SPEND_CAP_REACHED',
      {
        provider: input.provider,
        period: rule.period,
        cap_cents: cents(outcome.state.capMicrocents),
        spent_cents: cents(outcome.state.spentMicrocents),
        reserved_cents: cents(outcome.state.reservedMicrocents),
        needed_cents: cents(input.worstMicrocents),
      },
    );
  }

  /** Count a held call as spent at `microcents`. Settling a closed hold does nothing. */
  async settleSpendCap(holdId: string, microcents: number): Promise<void> {
    if (!this.deps.spendCaps) throw new NotConfiguredError('The spend cap of capped model calls');
    await this.deps.spendCaps.settle(holdId, Math.max(0, Math.ceil(microcents)));
  }

  /** Give a held call's reservation back: the provider refused it, so nothing was spent. */
  async releaseSpendCap(holdId: string): Promise<void> {
    if (!this.deps.spendCaps) throw new NotConfiguredError('The spend cap of capped model calls');
    await this.deps.spendCaps.release(holdId);
  }

  protected async lookup(provider: LlmProvider, model: string): Promise<LlmModelPricing | null> {
    if (provider === 'anthropic') return lookupModelPricing(ANTHROPIC_PRICING, model);
    if (provider === 'openai') return lookupModelPricing(OPENAI_PRICING, model);
    if (provider === 'openrouter') return this.deps.openRouterPricing.get(model);
    if (provider === 'google') return lookupModelPricing(GOOGLE_PRICING, model);
    // An exact profile id only: a Bedrock id names where the call is processed, so no near match stands in for it.
    if (provider === 'bedrock') return Object.hasOwn(BEDROCK_PRICING, model) ? BEDROCK_PRICING[model] ?? null : null;
    return null;
  }

  async list(args: RepoListArgs): Promise<{ items: LlmUsageRowSelect[]; nextCursor: string | null }> {
    return this.deps.repo.list(args);
  }

  async summary(args: RepoSummaryArgs): Promise<SummaryBucket[]> {
    return this.deps.repo.summary(args);
  }
}

/** Why a gateway request's cost cannot be bounded, or null when it can. */
export function gatewayDenyReason(input: AuthorizeGatewayInput, pricing: LlmModelPricing | null): string | null {
  return input.unsupportedCostReason
    ?? (!pricing ? 'Pricing is unavailable for this model.' : null)
    ?? (input.maxOutputTokens === null ? 'The request has no output token limit.' : null)
    ?? (input.imageCount > 0 && pricing?.image_cents === undefined
      ? 'Image pricing is unavailable for this provider and model.'
      : null);
}
