// The Bedrock route's request, as every stage after it reads it.
//
// Bedrock names the model and whether the answer streams in the path (`global.anthropic.claude-opus-5-6/invoke` or
// `/invoke-with-response-stream`). They are read here, before anything else runs, and put in the body as `model` and
// `stream`, over anything the caller's body said: the path is what Bedrock is asked for, so it is what every gate reads.
// A tail that is not a Claude model id and one of the two methods, and a body that is not an object, are refused before
// anything is counted.
//
// So is a call whose cost STACK cannot bound from Bedrock's token counts (fail closed, 422 `MODEL_COST_UNBOUNDED`, before
// anything is counted or forwarded): a model with no price in `BEDROCK_PRICING` (an exact profile id: `global.` and `eu.`
// are priced apart), a call with no output limit, web search, and code execution, which is billed by the hour. Every
// Bedrock call is held to its operator's lifetime spend cap, and a worst case that cannot be worked out cannot be held.

import { BEDROCK_PRICING, StackError, parseBedrockModelPath } from '@stack/shared';
import { z } from 'zod';
import { unsupportedVariableCost } from './request-shaping.js';

/** The version Bedrock's Anthropic body names; the gateway sets it whatever the caller sent. */
export const BEDROCK_ANTHROPIC_VERSION = 'bedrock-2023-05-31';

function unboundedCost(reason: 'model_not_priced' | 'variable_cost', message: string): StackError {
  return new StackError(message, 'MODEL_COST_UNBOUNDED', 422, { reason });
}

/** Why STACK cannot bound what this Bedrock call costs, or null when it can. */
export function bedrockCostProblem(body: Record<string, unknown>, model: string): StackError | null {
  if (!Object.hasOwn(BEDROCK_PRICING, model)) {
    return unboundedCost('model_not_priced', `STACK has no price for the Bedrock model "${model}", so it cannot hold the call to the key's spend cap. The priced models are: ${Object.keys(BEDROCK_PRICING).join(', ')}.`);
  }
  const variable = unsupportedVariableCost(body);
  if (variable) return unboundedCost('variable_cost', variable);
  for (const tool of Array.isArray(body.tools) ? body.tools : []) {
    const type = tool && typeof tool === 'object' ? (tool as { type?: unknown }).type : undefined;
    if (typeof type === 'string' && type.includes('code_execution')) {
      return unboundedCost('variable_cost', 'Code execution is billed by the hour, which the call\'s tokens do not show.');
    }
  }
  return null;
}

/** The route's path parameters: the wildcard after /v1/llm/bedrock/, read by `bedrockRequestBody`. */
export const BedrockModelParams = z.object({ '*': z.string() });

export function bedrockRequestBody(tail: string, body: unknown): Record<string, unknown> {
  const call = parseBedrockModelPath(tail);
  if (!call) {
    throw new StackError(
      'The Bedrock route is POST /v1/llm/bedrock/model/{modelId}/invoke or /invoke-with-response-stream, with a Claude model or inference profile id (for example global.anthropic.claude-opus-5-6).',
      'INVALID_REQUEST',
      400,
    );
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new StackError('The body is a JSON object', 'INVALID_REQUEST', 400);
  const shaped = { ...(body as Record<string, unknown>), model: call.model, stream: call.method === 'invoke-with-response-stream' };
  const problem = bedrockCostProblem(shaped, call.model);
  if (problem) throw problem;
  return shaped;
}
