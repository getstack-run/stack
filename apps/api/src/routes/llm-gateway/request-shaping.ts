// Pure request-shaping helpers for the LLM gateway: counting what a request
// asks for, refusing cost the gateway cannot bound, and shaping the body that
// goes upstream. No I/O, so each one is unit-testable on its own.

import type { LlmModelPricing } from '@stack/shared';
import type { LlmProvider } from '@stack/vault';

export const BILLING_ENVELOPE_BYTES = 4_096;

/** A Google part that carries a picture: inline bytes or a file, of an `image/` type. */
function isGoogleImagePart(part: Record<string, unknown>): boolean {
  for (const key of ['inlineData', 'fileData'] as const) {
    const data = part[key];
    if (data && typeof data === 'object' && String((data as { mimeType?: unknown }).mimeType ?? '').startsWith('image/')) return true;
  }
  return false;
}

export function countImageInputs(body: Record<string, unknown>): number {
  const messages = Array.isArray(body.messages) ? body.messages : [];
  let count = 0;
  // Google's `contents`: each part is a field of its own, not a typed block.
  for (const content of Array.isArray(body.contents) ? body.contents : []) {
    const parts = content && typeof content === 'object' ? (content as { parts?: unknown }).parts : undefined;
    if (!Array.isArray(parts)) continue;
    for (const part of parts) if (part && typeof part === 'object' && isGoogleImagePart(part as Record<string, unknown>)) count += 1;
  }
  for (const message of messages) {
    if (!message || typeof message !== 'object') continue;
    const content = (message as { content?: unknown }).content;
    if (!Array.isArray(content)) continue;
    for (const part of content) {
      if (!part || typeof part !== 'object') continue;
      const type = (part as { type?: unknown }).type;
      if (type === 'image' || type === 'image_url') count += 1;
    }
  }
  return count;
}

export function unsupportedVariableCost(body: Record<string, unknown>): string | null {
  const model = typeof body.model === 'string' ? body.model : '';
  if (model.includes(':online')) {
    return 'Online model variants can create an unknown number of paid searches.';
  }
  if ('web_search_options' in body) {
    return 'Web search can create an unknown number of provider charges.';
  }
  const modalities = Array.isArray(body.modalities) ? body.modalities : [];
  if (modalities.includes('image') || modalities.includes('audio')) {
    return 'Generated image and audio costs are not bounded by the text token limit.';
  }
  const generation = googleGenerationConfig(body);
  const googleModalities = Array.isArray(generation.responseModalities) ? generation.responseModalities.map((m) => String(m).toUpperCase()) : [];
  if (googleModalities.includes('IMAGE') || googleModalities.includes('AUDIO')) {
    return 'Generated image and audio costs are not bounded by the text token limit.';
  }
  const plugins = Array.isArray(body.plugins) ? body.plugins : [];
  if (plugins.some((plugin) =>
    plugin && typeof plugin === 'object' && (plugin as { id?: unknown }).id === 'web')) {
    return 'The web plugin can create an unknown number of provider charges.';
  }
  const tools = Array.isArray(body.tools) ? body.tools : [];
  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    // A provider's own tool always names its type. A tool with no type is one the caller runs itself (Anthropic's custom
    // tools): the provider charges nothing for it, whatever it is called.
    const { type } = tool as { type?: unknown };
    const value = typeof type === 'string' ? type : '';
    if (value.includes('web_search') || value.includes('web_fetch')) {
      return 'Provider web tools can create an unknown number of provider charges.';
    }
    // Google's grounding tools (a field each on a tool object): searches and fetches Google bills per request.
    if (['googleSearch', 'googleSearchRetrieval', 'urlContext', 'googleMaps'].some((key) => key in tool)) {
      return 'Provider web tools can create an unknown number of provider charges.';
    }
  }
  return null;
}

/** Google's `generationConfig`, or an empty object. */
function googleGenerationConfig(body: Record<string, unknown>): Record<string, unknown> {
  const config = body.generationConfig;
  return config && typeof config === 'object' && !Array.isArray(config) ? config as Record<string, unknown> : {};
}

/**
 * The most output tokens one answer can have. Google's `maxOutputTokens` counts the thinking tokens too ("the maximum
 * number of tokens a response can generate, including thought tokens", aistudio.google.com/docs/thinking, read
 * 21 Dec 2026), and Google bills thinking at the output price, so this times `completionCount` bounds a Gemini call's
 * whole output, thinking included.
 */
export function maxOutputTokens(body: Record<string, unknown>): number | null {
  const value = body.max_completion_tokens ?? body.max_tokens ?? googleGenerationConfig(body).maxOutputTokens;
  return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : null;
}

/** How many answers the call asks for: OpenAI's `n`, Google's `candidateCount`, else one. */
export function completionCount(body: Record<string, unknown>): number {
  const value = body.n ?? googleGenerationConfig(body).candidateCount;
  return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : 1;
}

function lowerPrice(existing: unknown, ceiling: number): number {
  return typeof existing === 'number' && Number.isFinite(existing) && existing >= 0
    ? Math.min(existing, ceiling)
    : ceiling;
}

export function applyOpenRouterPriceCeiling(
  body: Record<string, unknown>,
  pricing: LlmModelPricing,
): Record<string, unknown> {
  const currentProvider = body.provider && typeof body.provider === 'object' && !Array.isArray(body.provider)
    ? body.provider as Record<string, unknown>
    : {};
  const currentMax = currentProvider.max_price &&
      typeof currentProvider.max_price === 'object' &&
      !Array.isArray(currentProvider.max_price)
    ? currentProvider.max_price as Record<string, unknown>
    : {};
  const maxPrice: Record<string, unknown> = {
    ...currentMax,
    prompt: lowerPrice(currentMax.prompt, pricing.input_cents_per_1m / 100),
    completion: lowerPrice(currentMax.completion, pricing.output_cents_per_1m / 100),
  };
  if (pricing.request_cents !== undefined) {
    maxPrice.request = lowerPrice(currentMax.request, pricing.request_cents / 100);
  }
  if (pricing.image_cents !== undefined) {
    maxPrice.image = lowerPrice(currentMax.image, pricing.image_cents / 100);
  }
  return {
    ...body,
    provider: {
      ...currentProvider,
      max_price: maxPrice,
    },
  };
}

export function prepareProviderBody(
  provider: LlmProvider,
  body: Record<string, unknown>,
  streaming: boolean,
  authorization?: { pricing: LlmModelPricing | null },
): Record<string, unknown> {
  let prepared = { ...body };
  if (provider === 'google') {
    // The model and the streaming choice go upstream in the address, not the body: the route put them there for the
    // stages to read, and they leave here.
    delete prepared.model;
    delete prepared.stream;
    return prepared;
  }
  if (provider === 'bedrock') {
    // Bedrock's Anthropic body: the model and the streaming choice are in the address, and the version is Bedrock's own.
    delete prepared.model;
    delete prepared.stream;
    prepared.anthropic_version = 'bedrock-2023-05-31';
    return prepared;
  }
  if (streaming && provider !== 'anthropic') {
    const current = prepared.stream_options &&
        typeof prepared.stream_options === 'object' &&
        !Array.isArray(prepared.stream_options)
      ? prepared.stream_options as Record<string, unknown>
      : {};
    prepared = { ...prepared, stream_options: { ...current, include_usage: true } };
  }
  if (provider === 'openrouter' && authorization?.pricing) {
    prepared = applyOpenRouterPriceCeiling(prepared, authorization.pricing);
  }
  return prepared;
}
