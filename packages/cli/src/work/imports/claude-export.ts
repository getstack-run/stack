import { buildTranscriptParts, type TranscriptPart } from '../transcript.js';
import type { WorkEvent } from '../types.js';
import { summarizeInput, toolDisplayName } from '../records/shared.js';
import { iterateConversations } from './json-array.js';

/**
 * Reads a Claude data export (`conversations.json`, a JSON array of conversations) into the same events a session
 * record gives, then into transcript parts. Thinking blocks and tool results are dropped, a tool call is one step
 * line, an attachment is named and its content dropped. A zip is not read: extract it first (the CLI has no zip
 * reader and this adds none).
 */

type Json = Record<string, unknown>;
const asString = (value: unknown): string | null => (typeof value === 'string' ? value : null);
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

function attachmentNames(message: Json): string[] {
  const names: string[] = [];
  for (const attachment of asArray(message.attachments) as Json[]) {
    const name = asString(attachment?.file_name);
    if (name) names.push(name);
  }
  for (const file of asArray(message.files) as Json[]) {
    const name = asString(file?.file_name);
    if (name) names.push(name);
  }
  return names;
}

/** The events of one conversation object. */
export function claudeConversationEvents(conversation: Json): WorkEvent[] {
  const events: WorkEvent[] = [];
  for (const message of asArray(conversation.chat_messages) as Json[]) {
    if (!message || typeof message !== 'object') continue;
    const at = asString(message.created_at);
    const human = message.sender === 'human';
    const blocks = asArray(message.content) as Json[];
    const texts: string[] = [];
    const steps: WorkEvent[] = [];
    if (blocks.length > 0) {
      for (const block of blocks) {
        if (block?.type === 'text' && typeof block.text === 'string' && block.text.trim()) texts.push(block.text.trim());
        else if (block?.type === 'tool_use' && !human) {
          steps.push({ at, kind: 'step', tool: toolDisplayName(asString(block.name) ?? 'tool'), ...(summarizeInput(block.input) ? { summary: summarizeInput(block.input) } : {}) });
        }
      }
    } else if (typeof message.text === 'string' && message.text.trim()) {
      texts.push(message.text.trim());
    }
    const names = human ? attachmentNames(message) : [];
    if (names.length > 0) texts.push(`[attachments: ${names.join(', ')}]`);
    if (human) {
      if (texts.length > 0) events.push({ at, kind: 'user', text: texts.join('\n') });
    } else {
      // Text and steps keep their order only approximately: a message's text comes before its tool calls.
      if (texts.length > 0) events.push({ at, kind: 'assistant', text: texts.join('\n\n') });
      events.push(...steps);
    }
  }
  return events;
}

export interface ImportedTranscript {
  id: string;
  title: string | null;
  startedAt: string | null;
  account: string | null;
  eventCount: number;
  parts: TranscriptPart[];
}

const accountOf = (conversation: Json): string | null => {
  const account = conversation.account;
  if (typeof account === 'string') return account;
  return account && typeof account === 'object' ? asString((account as Json).uuid) : null;
};

/** One transcript (all parts closed) per conversation of an export folder or file, streamed. Conversations with no message are skipped. */
export function* claudeExportTranscripts(path: string, options: { project?: string } = {}): Generator<ImportedTranscript> {
  for (const conversation of iterateConversations(path)) {
    const id = asString(conversation.uuid);
    if (!id) continue;
    const events = claudeConversationEvents(conversation);
    if (events.length === 0) continue;
    const title = asString(conversation.name)?.trim() || null;
    const account = accountOf(conversation);
    const parts = buildTranscriptParts(
      events,
      { clientLabel: 'claude.ai', replyLabel: 'Claude', project: options.project ?? 'claude-ai', sessionId: id, title, account },
      { closeLast: true },
    );
    yield { id, title, startedAt: asString(conversation.created_at) ?? events[0]?.at ?? null, account, eventCount: events.length, parts };
  }
}
