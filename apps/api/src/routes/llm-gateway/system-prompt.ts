// The system prompt of a model call, handed to the deployment's observers (`registries.systemPromptObservers`).
//
// STACK adds no system prompt and changes none: this only reads the one the agent sent. Every shape the three routes
// carry is read: Anthropic's `system` (a string or text blocks), the `system` and `developer` messages of a chat
// completion, the Responses API's `instructions` and its `system` and `developer` input items, and Google's
// `systemInstruction` (its parts' text). The text goes to the
// observers and nowhere else: never to a log, an audit row or an answer.

import { safeErrorSummary } from '@stack/shared';
import type { EngineRegistries } from '../../config/registries.js';

/** Characters of system prompt handed on from one call. */
const SYSTEM_PROMPT_MAX_CHARS = 256 * 1024;
const SYSTEM_ROLES: ReadonlySet<string> = new Set(['system', 'developer']);

function textOf(content: unknown, out: string[]): void {
  if (typeof content === 'string') {
    out.push(content);
    return;
  }
  if (!Array.isArray(content)) return;
  for (const part of content) {
    if (typeof part === 'string') out.push(part);
    else if (part && typeof part === 'object' && typeof (part as { text?: unknown }).text === 'string') {
      out.push((part as { text: string }).text);
    }
  }
}

function systemMessages(list: unknown, out: string[]): void {
  if (!Array.isArray(list)) return;
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const role = (item as { role?: unknown }).role;
    if (typeof role === 'string' && SYSTEM_ROLES.has(role)) textOf((item as { content?: unknown }).content, out);
  }
}

/** The system prompt a call's body carries, joined; empty when it carries none. */
export function systemPromptText(body: Record<string, unknown>): string {
  const parts: string[] = [];
  textOf(body['system'], parts);
  if (typeof body['instructions'] === 'string') parts.push(body['instructions']);
  systemMessages(body['messages'], parts);
  systemMessages(body['input'], parts);
  const instruction = body['systemInstruction'];
  if (instruction && typeof instruction === 'object') textOf((instruction as { parts?: unknown }).parts, parts);
  return parts.join('\n').slice(0, SYSTEM_PROMPT_MAX_CHARS);
}

/**
 * Hand a call's system prompt to every observer the deployment registered. Called after the call is admitted and the
 * customer's decider allowed it, before anything is sent. An observer that fails is logged and the call goes on: a
 * prompt not recorded now is recorded by the agent's next call.
 */
export async function observeSystemPrompt(
  services: { registries?: Pick<EngineRegistries, 'systemPromptObservers'> },
  call: { operatorId: string; agentId: string; body: Record<string, unknown> },
): Promise<void> {
  // A test double of the services may carry no registries, as for `outputDeliveries` (`save-output.ts`).
  const observers = services.registries?.systemPromptObservers.list() ?? [];
  if (observers.length === 0) return;
  const text = systemPromptText(call.body);
  if (text.trim() === '') return;
  for (const observe of observers) {
    try {
      await observe({ operatorId: call.operatorId, agentId: call.agentId, text });
    } catch (error) {
      console.error('[llm-gateway] system prompt not recorded:', safeErrorSummary(error));
    }
  }
}
