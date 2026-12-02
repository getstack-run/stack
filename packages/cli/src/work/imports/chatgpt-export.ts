import { buildTranscriptParts } from '../transcript.js';
import type { WorkEvent } from '../types.js';
import { iterateConversations, isoFromSeconds } from './json-array.js';
import type { ImportedTranscript } from './claude-export.js';

/**
 * Reads a ChatGPT export (`conversations.json`: conversations with a `mapping` tree and a `current_node`). The
 * visible conversation is the path from `current_node` up through `parent`, reversed. System messages, hidden messages
 * and reasoning are dropped; a tool message is one step line; a part that is not text is named by its type and dropped.
 */

type Json = Record<string, unknown>;
const asString = (value: unknown): string | null => (typeof value === 'string' ? value : null);
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const asObject = (value: unknown): Json | null => (value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : null);

/** The nodes of the current branch, oldest first. Without a usable `current_node` the newest leaf is the end. */
function branch(mapping: Json, current: string | null): Json[] {
  let node = current && asObject(mapping[current]) ? current : null;
  if (!node) {
    let newest = Number.NEGATIVE_INFINITY;
    for (const [id, value] of Object.entries(mapping)) {
      const entry = asObject(value);
      if (!entry || asArray(entry.children).length > 0) continue;
      const time = Number(asObject(entry.message)?.create_time ?? 0);
      if (time >= newest) {
        newest = time;
        node = id;
      }
    }
  }
  const path: Json[] = [];
  const seen = new Set<string>();
  while (node && !seen.has(node)) {
    seen.add(node);
    const entry = asObject(mapping[node]);
    if (!entry) break;
    path.push(entry);
    node = asString(entry.parent);
  }
  return path.reverse();
}

function partsText(content: Json): string {
  const type = asString(content.content_type) ?? 'text';
  const out: string[] = [];
  for (const part of asArray(content.parts)) {
    if (typeof part === 'string') {
      if (part.trim()) out.push(part.trim());
    } else {
      out.push(`[${asString(asObject(part)?.content_type) ?? type}]`);
    }
  }
  return out.join('\n');
}

/** The events of one conversation object. */
export function chatgptConversationEvents(conversation: Json): WorkEvent[] {
  const mapping = asObject(conversation.mapping) ?? {};
  const events: WorkEvent[] = [];
  for (const node of branch(mapping, asString(conversation.current_node))) {
    const message = asObject(node.message);
    if (!message) continue;
    const role = asString(asObject(message.author)?.role);
    const metadata = asObject(message.metadata) ?? {};
    if (!role || role === 'system' || metadata.is_visually_hidden_from_conversation === true) continue;
    const content = asObject(message.content) ?? {};
    const type = asString(content.content_type) ?? 'text';
    const at = isoFromSeconds(message.create_time);
    if (role === 'tool') {
      events.push({ at, kind: 'step', tool: asString(asObject(message.author)?.name) ?? 'tool', summary: type });
    } else if (role === 'assistant' && ['thoughts', 'reasoning_recap'].includes(type)) {
      continue;
    } else if (role === 'assistant' && (type === 'code' || (asString(message.recipient) && message.recipient !== 'all'))) {
      const recipient = asString(message.recipient);
      events.push({ at, kind: 'step', tool: recipient && recipient !== 'all' ? recipient : 'code', summary: type === 'code' ? (asString(content.language) ?? 'code') : type });
    } else if (role === 'user' || role === 'assistant') {
      const text = partsText(content);
      if (text) events.push({ at, kind: role, text });
    }
  }
  return events;
}

/** One transcript (all parts closed) per conversation of an export folder or file, streamed. */
export function* chatgptExportTranscripts(path: string, options: { project?: string } = {}): Generator<ImportedTranscript> {
  for (const conversation of iterateConversations(path)) {
    const id = asString(conversation.conversation_id) ?? asString(conversation.id);
    if (!id) continue;
    const events = chatgptConversationEvents(conversation);
    if (events.length === 0) continue;
    const title = asString(conversation.title)?.trim() || null;
    const parts = buildTranscriptParts(
      events,
      { clientLabel: 'chatgpt', replyLabel: 'ChatGPT', project: options.project ?? 'chatgpt', sessionId: id, title },
      { closeLast: true },
    );
    yield { id, title, startedAt: isoFromSeconds(conversation.create_time) ?? events[0]?.at ?? null, account: null, eventCount: events.length, parts };
  }
}
