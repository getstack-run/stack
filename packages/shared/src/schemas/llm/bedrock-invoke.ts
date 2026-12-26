// Claude on Amazon Bedrock: the InvokeModel and InvokeModelWithResponseStream request, on the customer's own AWS key.
//
// Mirrors https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InvokeModel.html with an Anthropic body
// (https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-anthropic-claude-messages.html):
//   POST /model/{modelId}/invoke
//   POST /model/{modelId}/invoke-with-response-stream   (answered as an AWS event stream)
// Bedrock puts the model and whether the answer streams in the PATH, and the body is Anthropic's Messages body with
// `anthropic_version` ("bedrock-2023-05-31") and `anthropic_beta` (a list) in place of the headers and without `model`
// and `stream`. The gateway route reads both from its own path (POST /v1/llm/bedrock/model/{modelId}/{method}) and adds
// them to the body it validates as `model` and `stream`, so every stage reads a Bedrock call the way it reads an
// Anthropic one; they are taken out again before the body goes upstream.
//
// The region is not the caller's to choose: it is the connection's, read from its one allowed host
// (`bedrock-runtime.<region>.amazonaws.com`), and only a region STACK has prices for is taken.

import { z } from 'zod';
import { AnthropicMessagesRequest } from './anthropic-messages.js';

/**
 * A Claude model id or inference profile id as it goes in the path: an optional profile prefix (`global.`, `eu.`, `us.`
 * and the other geographies), `anthropic.claude-`, then lowercase letters, digits and hyphens, and an optional `:N`
 * version. No slash and no other provider: a model can name neither another path nor another vendor's model.
 */
export const BEDROCK_MODEL_ID_PATTERN = /^(?:(?:global|eu|us|apac|jp|au|ca|in)\.)?anthropic\.claude-[a-z0-9-]{1,80}(?::\d{1,3})?$/;

/** The two calls of the route: one answer, or the same answer streamed. */
export const BEDROCK_INVOKE_METHODS = ['invoke', 'invoke-with-response-stream'] as const;
export type BedrockInvokeMethod = (typeof BEDROCK_INVOKE_METHODS)[number];

/**
 * The regions a Bedrock connection may name: the ones whose prices `BEDROCK_PRICING` was read from (Stockholm and
 * Frankfurt, which have the same prices). A connection in any other region is refused rather than priced by guess.
 */
export const BEDROCK_REGIONS = ['eu-north-1', 'eu-central-1'] as const;
export type BedrockRegion = (typeof BEDROCK_REGIONS)[number];

const BEDROCK_RUNTIME_HOST = /^bedrock-runtime\.([a-z0-9-]+)\.amazonaws\.com$/;

/** The Bedrock runtime host of a region. */
export function bedrockRuntimeHost(region: BedrockRegion): string {
  return `bedrock-runtime.${region}.amazonaws.com`;
}

/**
 * The region of a connection's allowed hosts: exactly one host, the Bedrock runtime host of a region STACK has prices
 * for, or null. Null is a refusal: a connection with no host, two hosts or any other host is not sent anywhere.
 */
export function bedrockRegionOfHosts(hosts: readonly string[] | null | undefined): BedrockRegion | null {
  if (!hosts || hosts.length !== 1) return null;
  const match = BEDROCK_RUNTIME_HOST.exec(hosts[0]!.toLowerCase());
  const region = match?.[1];
  return region && (BEDROCK_REGIONS as readonly string[]).includes(region) ? (region as BedrockRegion) : null;
}

/**
 * The model and method of a route path's tail (`global.anthropic.claude-opus-5-6/invoke-with-response-stream`), or null
 * when it is anything else. The one parser of that tail: the API route and the local proxy both use it. A `:` in the
 * model id may arrive percent-encoded, as an AWS client sends it.
 */
export function parseBedrockModelPath(tail: string): { model: string; method: BedrockInvokeMethod } | null {
  const at = tail.lastIndexOf('/');
  if (at <= 0) return null;
  const method = tail.slice(at + 1);
  if (!(BEDROCK_INVOKE_METHODS as readonly string[]).includes(method)) return null;
  const raw = tail.slice(0, at);
  let model: string;
  try {
    model = decodeURIComponent(raw);
  } catch {
    return null;
  }
  if (!BEDROCK_MODEL_ID_PATTERN.test(model)) return null;
  return { model, method: method as BedrockInvokeMethod };
}

/**
 * The body, as the route hands it on: Anthropic's Messages body with the model and the streaming choice from the path.
 * `anthropic_version` is set by the gateway whatever the caller sent; `anthropic_beta` is Bedrock's list of beta names.
 */
export const BedrockInvokeRequest = AnthropicMessagesRequest.extend({
  /** From the route path, never from the caller's body. */
  model: z.string().regex(BEDROCK_MODEL_ID_PATTERN),
  /** From the route path: true for invoke-with-response-stream. */
  stream: z.boolean(),
  anthropic_version: z.string().optional(),
  anthropic_beta: z.array(z.string().max(100)).max(50).optional(),
}).passthrough();

export type BedrockInvokeRequest = z.infer<typeof BedrockInvokeRequest>;
