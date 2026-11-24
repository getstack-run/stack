// The lists a model reads, in the shape it can afford (the MCP tools stack_list_services, stack_list_active_passports,
// stack_list_security_events, stack_list_account_messages and stack_list_intents). Every record of these lists runs to
// hundreds of characters, and a tool result is sent to the model again on every later call, so a model gets what it needs
// to choose (ids, names, status, a short line) and opens one item, or asks for full records, when it needs more. The REST
// routes answer their full lists as ever when no query asks for a page or a view (the SDK, the CLI and the Console read
// them); the summaries are projections, so each is the same on the route and in the tool.

import { pageSorted, truncateText } from './list-page.js';

export type LeanView = 'summary' | 'full';

const SHORT_TEXT_CHARS = 100;

// ─── The service catalogue ───────────────────────────────────────────

export const SERVICE_LIST_DEFAULT_LIMIT = 50;
export const SERVICE_LIST_MAX_LIMIT = 200;

export interface ServiceListQuery {
  limit?: number | undefined;
  after?: string | undefined;
  view?: LeanView | undefined;
  /** Services whose provider, name or description contains this text (case-insensitive). */
  q?: string | undefined;
}

export interface ServiceListPage {
  services: Array<Record<string, unknown>>;
  next_cursor: string | null;
  /** How many services match `q`, whatever the page. */
  total: number;
}

export function asksForServicePage(query: ServiceListQuery): boolean {
  return query.limit !== undefined || query.after !== undefined || query.view !== undefined || query.q !== undefined;
}

type ServiceRow = { id: string; provider: string } & Record<string, unknown>;

/** A catalogue row without its OAuth addresses and scope lists: what a model needs to pick a service to connect. */
export function serviceSummaryOf(row: Record<string, unknown>): Record<string, unknown> {
  const summary: Record<string, unknown> = {};
  for (const field of ['id', 'provider', 'name', 'description'] as const) {
    if (!(field in row)) continue;
    const value = row[field];
    summary[field] = field === 'description' && typeof value === 'string' ? truncateText(value, SHORT_TEXT_CHARS) : value;
  }
  return summary;
}

export function pageServiceList(rows: readonly ServiceRow[], query: ServiceListQuery): ServiceListPage {
  const text = query.q?.trim().toLowerCase();
  const matching = text
    ? rows.filter((row) => ['provider', 'name', 'description'].some((field) => typeof row[field] === 'string' && (row[field] as string).toLowerCase().includes(text)))
    : rows;
  const page = pageSorted(matching, { limit: query.limit, after: query.after, defaultLimit: SERVICE_LIST_DEFAULT_LIMIT, maxLimit: SERVICE_LIST_MAX_LIMIT, key: (row) => row.provider, id: (row) => row.id });
  return {
    services: query.view === 'full' ? page.items : page.items.map(serviceSummaryOf),
    next_cursor: page.next_cursor,
    total: matching.length,
  };
}

// ─── Active Passports ────────────────────────────────────────────────

export const PASSPORT_LIST_DEFAULT_LIMIT = 50;
export const PASSPORT_LIST_MAX_LIMIT = 200;

export interface PassportListQuery {
  limit?: number | undefined;
  after?: string | undefined;
  view?: LeanView | undefined;
}

export interface PassportListPage {
  passports: Array<Record<string, unknown>>;
  next_cursor: string | null;
  total: number;
}

export function asksForPassportPage(query: PassportListQuery): boolean {
  return query.limit !== undefined || query.after !== undefined || query.view !== undefined;
}

/** Who holds the Passport, which session it belongs to, when it ends and what it is for. */
export function passportSummaryOf(passport: Record<string, unknown>): Record<string, unknown> {
  const summary: Record<string, unknown> = {};
  for (const field of ['jti', 'agent_id', 'session_id', 'delegation_depth', 'expires_at', 'intent_summary'] as const) {
    if (!(field in passport)) continue;
    const value = passport[field];
    summary[field] = field === 'intent_summary' && typeof value === 'string' ? truncateText(value, SHORT_TEXT_CHARS) : value;
  }
  return summary;
}

/** Newest first (by when it was issued), the order a person looks for a Passport in. */
export function pagePassportList(passports: ReadonlyArray<{ jti: string; issued_at: string } & Record<string, unknown>>, query: PassportListQuery): PassportListPage {
  const page = pageSorted(passports, { limit: query.limit, after: query.after, defaultLimit: PASSPORT_LIST_DEFAULT_LIMIT, maxLimit: PASSPORT_LIST_MAX_LIMIT, order: 'desc', key: (passport) => passport.issued_at, id: (passport) => passport.jti });
  return {
    passports: query.view === 'full' ? page.items : page.items.map(passportSummaryOf),
    next_cursor: page.next_cursor,
    total: passports.length,
  };
}

// ─── Security events ─────────────────────────────────────────────────

/** An event without its metadata and ids of what it fired on (stack_get_security_event has them). */
export function securityEventSummaryOf(event: Record<string, unknown>): Record<string, unknown> {
  const summary: Record<string, unknown> = {};
  for (const field of ['id', 'agent_id', 'signal_type', 'severity', 'message', 'created_at'] as const) {
    if (!(field in event)) continue;
    const value = event[field];
    summary[field] = field === 'message' && typeof value === 'string' ? truncateText(value, SHORT_TEXT_CHARS) : value;
  }
  return summary;
}

/** The answer of the events route with its events as summaries. Anything that is not that answer is returned as it is. */
export function summarizeSecurityEventsAnswer(answer: unknown): unknown {
  if (typeof answer !== 'object' || answer === null || !Array.isArray((answer as { events?: unknown }).events)) return answer;
  const { events, ...rest } = answer as { events: Array<Record<string, unknown>> } & Record<string, unknown>;
  return { ...rest, events: events.map(securityEventSummaryOf) };
}

// ─── Account messages ────────────────────────────────────────────────

export const MESSAGE_PREVIEW_CHARS = 100;

/**
 * A received message without its body: who, when, what about, the first line, and everything the screening and the sender
 * checks said (status, withheld notice, flag, sender tags), unchanged. A withheld message has no content and so no preview.
 * The body, the recipients and the attachments' details are one read of the message away (stack_get_account_message). An
 * entry that is already a summary is returned as it is.
 */
export function messageSummaryOf(message: Record<string, unknown>): Record<string, unknown> {
  if (!('content' in message)) return message;
  const content = message['content'] as { from?: string; subject?: string | null; body_text?: string; thread_id?: string | null; attachments?: unknown[]; truncated?: boolean } | null;
  const summary: Record<string, unknown> = {};
  for (const field of ['id', 'channel', 'direction', 'status', 'received_at', 'read_at', 'sender_tags', 'sender_resembles', 'withheld', 'flag'] as const) {
    if (field in message) summary[field] = message[field];
  }
  if (content) {
    summary['from'] = content.from ?? null;
    summary['subject'] = content.subject ?? null;
    const firstLine = (content.body_text ?? '').split('\n').map((line) => line.trim()).find((line) => line !== '') ?? '';
    summary['preview'] = truncateText(firstLine, MESSAGE_PREVIEW_CHARS);
    if (content.thread_id) summary['thread_id'] = content.thread_id;
    summary['attachment_count'] = content.attachments?.length ?? 0;
  }
  return summary;
}

/** The answer of the message list with its messages as summaries. Anything that is not that answer is returned as it is. */
export function summarizeMessagesAnswer(answer: unknown): unknown {
  if (typeof answer !== 'object' || answer === null || !Array.isArray((answer as { messages?: unknown }).messages)) return answer;
  const { messages, ...rest } = answer as { messages: Array<Record<string, unknown>> } & Record<string, unknown>;
  return { ...rest, messages: messages.map(messageSummaryOf) };
}

// ─── Named intents ───────────────────────────────────────────────────

export const INTENT_LIST_DEFAULT_LIMIT = 50;
export const INTENT_LIST_MAX_LIMIT = 200;
export const INTENT_DESCRIPTION_CHARS = 110;

export interface IntentListQuery {
  /** Only the intents of this provider (the part of the name before the dot). */
  provider?: string | undefined;
  /** Only intents whose name or description contains this text (case-insensitive). */
  q?: string | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
  /** Whole descriptions instead of the first line. */
  full?: boolean | undefined;
}

export interface IntentListPage {
  intents: Array<{ name: string; description: string }>;
  next_cursor: string | null;
  /** How many intents match the filter, whatever the page. */
  total: number;
  /** On the first page of an unfiltered list: every provider with how many intents it has, to ask for one by name. */
  providers?: Array<{ provider: string; count: number }>;
}

/** One page of the named intents, by name, filtered by provider and text; the registry has thousands, so there is no whole list. */
export function pageIntentList(intents: ReadonlyArray<{ name: string; description: string }>, query: IntentListQuery): IntentListPage {
  const provider = query.provider?.trim().toLowerCase();
  const text = query.q?.trim().toLowerCase();
  const matching = intents.filter((intent) => {
    if (provider && intent.name.split('.')[0]!.toLowerCase() !== provider) return false;
    return !text || intent.name.toLowerCase().includes(text) || intent.description.toLowerCase().includes(text);
  });
  const page = pageSorted(matching, { limit: query.limit, after: query.cursor, defaultLimit: INTENT_LIST_DEFAULT_LIMIT, maxLimit: INTENT_LIST_MAX_LIMIT, key: (intent) => intent.name, id: () => '' });
  const result: IntentListPage = {
    intents: page.items.map((intent) => ({ name: intent.name, description: query.full ? intent.description : truncateText(intent.description, INTENT_DESCRIPTION_CHARS) })),
    next_cursor: page.next_cursor,
    total: matching.length,
  };
  if (!provider && !text && query.cursor === undefined) {
    const counts = new Map<string, number>();
    for (const intent of intents) counts.set(intent.name.split('.')[0]!, (counts.get(intent.name.split('.')[0]!) ?? 0) + 1);
    result.providers = [...counts].sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, count]) => ({ provider: name, count }));
  }
  return result;
}
