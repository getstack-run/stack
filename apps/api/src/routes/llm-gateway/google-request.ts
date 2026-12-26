// The Google route's request, as every stage after it reads it.
//
// Google names the model and whether the answer streams in the path (`gemini-helium:streamGenerateContent`). They are
// read here, before anything else runs, and put in the body as `model` and `stream`, over anything the caller's body
// said: the path is what Google is asked for, so it is what every gate reads. The body is rewritten to Google's
// camelCase field names (`normalizeGoogleRequest`): Google also takes snake_case, and every check reads camelCase, so the
// rewritten body is what is checked and what is forwarded. A tail that is not a Gemini model id and one of the two
// methods, a body that is not an object, and a body naming one field in both spellings are refused before anything is
// counted.
//
// So is a call whose cost STACK cannot work out from Google's token counts (fail closed, 422 `MODEL_COST_UNBOUNDED`,
// before anything is counted or forwarded): a model with no price in `GOOGLE_PRICING`, picture or sound output, and any
// tool but the two whose use Google bills as tokens (`functionDeclarations`, the caller's own functions, and
// `codeExecution`). Grounding with Search or Maps, URL context and every tool Google adds later have prices of their own.

import { GOOGLE_PRICING, StackError, lookupModelPricing, normalizeGoogleRequest, parseGoogleModelPath } from '@stack/shared';
import { z } from 'zod';
import { unsupportedVariableCost } from './request-shaping.js';

/** The route's path parameters: the wildcard after /v1/llm/google/models/, read by `googleRequestBody`. */
export const GoogleModelParams = z.object({ '*': z.string() });

/** The tool fields whose use Google bills as tokens of the call itself. */
const GOOGLE_TOKEN_PRICED_TOOLS = new Set(['functionDeclarations', 'codeExecution']);

function unboundedCost(reason: 'model_not_priced' | 'variable_cost', message: string): StackError {
  return new StackError(message, 'MODEL_COST_UNBOUNDED', 422, { reason });
}

/** Why STACK cannot work out what this Google call costs, or null when it can. */
function googleCostProblem(body: Record<string, unknown>, model: string): StackError | null {
  if (!lookupModelPricing(GOOGLE_PRICING, model)) {
    return unboundedCost('model_not_priced', `STACK has no price for the Gemini model "${model}", so it cannot record what the call costs. The priced models are: ${Object.keys(GOOGLE_PRICING).join(', ')}.`);
  }
  const variable = unsupportedVariableCost(body);
  if (variable) return unboundedCost('variable_cost', variable);
  const tools = Array.isArray(body.tools) ? body.tools : [];
  for (const tool of tools) {
    const keys = tool && typeof tool === 'object' && !Array.isArray(tool) ? Object.keys(tool) : ['(not an object)'];
    const other = keys.find((key) => !GOOGLE_TOKEN_PRICED_TOOLS.has(key));
    if (other) return unboundedCost('variable_cost', `The tool "${other}" has a price of its own that the call's tokens do not show. Only functionDeclarations and codeExecution are taken.`);
  }
  return null;
}

export function googleRequestBody(tail: string, body: unknown): Record<string, unknown> {
  const call = parseGoogleModelPath(tail);
  if (!call) {
    throw new StackError(
      'The Google route is POST /v1/llm/google/models/{model}:generateContent or :streamGenerateContent, with a Gemini model id (lowercase letters, digits, dots and hyphens).',
      'INVALID_REQUEST',
      400,
    );
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new StackError('The body is a JSON object', 'INVALID_REQUEST', 400);
  const normalized = normalizeGoogleRequest(body as Record<string, unknown>);
  if ('conflict' in normalized) {
    throw new StackError(
      `The body names "${normalized.conflict}" twice, in camelCase and in snake_case, in the same object. Send one.`,
      'INVALID_REQUEST',
      400,
    );
  }
  const shaped = { ...normalized.body, model: call.model, stream: call.method === 'streamGenerateContent' };
  const problem = googleCostProblem(shaped, call.model);
  if (problem) throw problem;
  return shaped;
}
