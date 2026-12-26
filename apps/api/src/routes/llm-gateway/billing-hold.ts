// Stage 10, first half: shape the provider body, check the call's cost can be
// bounded, take whatever hold the deployment puts on a call on the customer's
// own key, and reserve the fleet spend. Runs before the provider credential is
// decrypted, so a refused hold never touches the secret.
//
// This is the pipeline of Anthropic and OpenAI, which run on the customer's own
// key. OpenRouter has its own route (`./openrouter/`): any endpoint, held at a flat
// amount and charged at the cost OpenRouter reports.

import type { FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  BEDROCK_PRICING,
  MICROCENTS_PER_CENT,
  OPENROUTER_HOLD_HEADER,
  OPENROUTER_HOLD_MIN_CENTS,
  StackError,
  calculateLlmCost,
  maximumRates,
  type LlmModelPricing,
} from '@stack/shared';
import type { FleetAdmission } from '@stack/vault';
import type { Services } from '../../config/services.js';
import type { LlmHandlerConfig } from './provider-configs.js';
import {
  BILLING_ENVELOPE_BYTES,
  completionCount,
  countImageInputs,
  maxOutputTokens,
  prepareProviderBody,
  unsupportedVariableCost,
} from './request-shaping.js';
import type { AdmittedCall, BillingHold } from './types.js';
import { cappedCallRefusal } from './capped-body.js';

const MaxCostCents = z.coerce.number().int().min(OPENROUTER_HOLD_MIN_CENTS);

/**
 * Release whatever hold the call took: for a call that never reached the provider, or that the provider refused.
 * Repeated releases are safe, and a spend cap hold already settled is left as it was settled.
 */
export async function releaseBillingHold(
  services: Services,
  operatorId: string,
  hold: BillingHold,
): Promise<void> {
  await services.llmUsage.releaseGatewayAuthorization(operatorId, hold.authorization);
  if (hold.spendCap) await services.llmUsage.releaseSpendCap(hold.spendCap.holdId);
}

/**
 * Count a capped call against its provider's cap (Bedrock's lifetime one, a named Anthropic key's monthly one): at its real cost when it is known, else at the worst case it
 * reserved (a call that may have been billed but whose bill cannot be read). Does nothing for an uncapped call, and
 * nothing a second time.
 */
export async function settleSpendCap(services: Services, hold: BillingHold, microcents: number | 'worst'): Promise<void> {
  if (!hold.spendCap) return;
  await services.llmUsage.settleSpendCap(hold.spendCap.holdId, microcents === 'worst' ? hold.spendCap.worstMicrocents : microcents);
}

/**
 * The most this call can cost on its provider's prices: every byte of the request as a prompt token at the highest
 * input-side rate of the model (a cache write, the long-prompt tier), every output token it allows at the highest
 * output-side rate. A byte is never fewer than one token's worth, so this is an upper bound for text; an image is far
 * fewer tokens than its bytes.
 */
export function worstCaseMicrocents(model: string, requestBytes: number, outputTokens: number): number {
  const pricing = Object.hasOwn(BEDROCK_PRICING, model) ? BEDROCK_PRICING[model] : undefined;
  return worstCaseFromPricing(pricing ?? null, model, requestBytes, outputTokens);
}

/** The same worst case from a price the gateway already looked up (an Anthropic call's); no price is refused, never guessed. */
export function worstCaseFromPricing(pricing: LlmModelPricing | null, model: string, requestBytes: number, outputTokens: number): number {
  if (!pricing) throw new StackError(`STACK has no price for "${model}"`, 'MODEL_COST_UNBOUNDED', 422, { reason: 'model_not_priced' });
  return calculateLlmCost(maximumRates(pricing), requestBytes, outputTokens, { request_count: 1, markup_bps: 0 }).total_cost_microcents;
}

/**
 * The caller's own cap on what this call can cost (`X-Max-Cost-Cents`, whole
 * cents, any size: it only lowers a hold), or null when it names none. A value that
 * is not a whole number of cents is a validation error, never read as no cap.
 */
export function readCostCap(request: FastifyRequest): number | null {
  const raw = request.headers[OPENROUTER_HOLD_HEADER.toLowerCase()];
  if (raw === undefined) return null;
  return MaxCostCents.parse(Array.isArray(raw) ? raw[0] : raw);
}

export async function authorizeBillingHold(
  services: Services,
  config: LlmHandlerConfig,
  call: AdmittedCall,
  fleetAdmission: FleetAdmission | null,
  redactedBody: unknown,
): Promise<BillingHold> {
  const { body, isStreaming, operatorId } = call;
  // A Bedrock call is only ever made under its cap, and only an operator the deployment names has one: the route refuses
  // everybody else first, and this holds even if another path ever reached the handler.
  if (config.provider === 'bedrock' && services.llmUsage.spendCapFor(operatorId, 'bedrock') === null) {
    throw new StackError('Not found', 'NOT_FOUND', 404);
  }
  // 10. Forward — streaming or non-streaming.
  // Audit log records what STACK ACTUALLY SENT upstream (redactedBody),
  // not what the agent submitted (body). Critical for forensic accuracy:
  // a chain-of-custody audit needs the post-redaction
  // request bytes.
  let providerBody = prepareProviderBody(
    config.provider,
    redactedBody as Record<string, unknown>,
    isStreaming,
  );
  const authorization = await services.llmUsage.authorizeGateway({
    operatorId,
    provider: config.provider,
    model: typeof body.model === 'string' ? body.model : '',
    requestBytes: Buffer.byteLength(JSON.stringify(providerBody), 'utf8') + BILLING_ENVELOPE_BYTES,
    maxOutputTokens: maxOutputTokens(body),
    completionCount: completionCount(body),
    imageCount: countImageInputs(body),
    unsupportedCostReason: unsupportedVariableCost(body),
    agentId: call.agentId,
  });
  providerBody = prepareProviderBody(config.provider, providerBody, isStreaming);
  const requestBodyStr = JSON.stringify(providerBody);
  const hold: BillingHold = { providerBody, authorization, requestBodyStr };
  let fleetMaximumSpend: number | undefined;
  if (fleetAdmission && authorization.bounded && authorization.pricing && maxOutputTokens(body) !== null) {
    const price = authorization.pricing;
    const upper = calculateLlmCost(maximumRates(price), Buffer.byteLength(requestBodyStr) + BILLING_ENVELOPE_BYTES, maxOutputTokens(body)! * completionCount(body),
    { request_count: 1, image_count: countImageInputs(body) });
    fleetMaximumSpend = Math.ceil(upper.total_cost_microcents / MICROCENTS_PER_CENT);
  }
  // A key that does not stop by itself is held to a cap: Bedrock's for its lifetime (past its credit AWS bills on), an
  // Anthropic key the deployment names for each month (past its credit Anthropic charges the card). The call's worst
  // case is reserved before the credential is decrypted, and a cap without room refuses it (402) with nothing sent.
  if (services.llmUsage.spendCapFor(operatorId, config.provider) !== null) {
    const outputTokens = maxOutputTokens(body);
    if (outputTokens === null) {
      await releaseBillingHold(services, operatorId, hold).catch(() => {});
      throw new StackError('A call held to a spend cap names its max_tokens, so its worst case can be reserved', 'MODEL_COST_UNBOUNDED', 422, { reason: 'no_output_limit' });
    }
    // Only what can be priced from the body itself: content by reference, Anthropic's own tools, images, PDFs and
    // dearer processing options are refused (an allow list, `capped-body.ts`), before anything is reserved or decrypted.
    const notPriceable = cappedCallRefusal(config.provider, providerBody);
    if (notPriceable !== null) {
      await releaseBillingHold(services, operatorId, hold).catch(() => {});
      throw new StackError(
        `A call held to a spend cap carries only what its worst case can be priced from: ${notPriceable}`,
        'MODEL_COST_UNBOUNDED',
        422,
        { reason: 'not_priced_from_request', detail: notPriceable },
      );
    }
    try {
      const model = typeof body.model === 'string' ? body.model : '';
      const bytes = Buffer.byteLength(requestBodyStr) + BILLING_ENVELOPE_BYTES;
      const tokens = outputTokens * completionCount(body);
      // Bedrock is priced by its exact profile id; any other capped provider by the price the gateway looked up for
      // this call, which is null when it could not bound the call (no price, a cost it cannot count): refused.
      const worstMicrocents = config.provider === 'bedrock'
        ? worstCaseMicrocents(model, bytes, tokens)
        : worstCaseFromPricing(authorization.bounded ? authorization.pricing : null, model, bytes, tokens);
      const holdId = await services.llmUsage.reserveSpendCap({ operatorId, provider: config.provider, worstMicrocents });
      hold.spendCap = { holdId, worstMicrocents };
      fleetMaximumSpend = Math.max(fleetMaximumSpend ?? 0, Math.ceil(worstMicrocents / MICROCENTS_PER_CENT));
    } catch (error) {
      await releaseBillingHold(services, operatorId, hold).catch(() => {});
      throw error;
    }
  }
  // Reserve the exact operation and its maximum spend before decrypting a
  // provider credential. A rejected reservation cannot access the secret.
  try {
    if (fleetAdmission) await services.fleetAdmission.reserve(fleetAdmission, fleetMaximumSpend);
  } catch (error) {
    await releaseBillingHold(services, operatorId, hold).catch(() => {});
    throw error;
  }
  return hold;
}
