import { redact } from './redact.js';
import type { WorkEvent } from './types.js';

/**
 * Turns events into the readable Markdown transcript a session leaves in the brain: what the person and the client
 * wrote and one line per step, no tool output. Every string passes through `redact`. Parts are finished files that
 * never change; the unfinished tail goes to the hand-off instead.
 */

/** A part is finished at the first message from the person after it reaches this size. */
export const PART_TARGET_CHARS = 60_000;
/** Or outright at this size, when one turn runs very long. */
export const PART_MAX_CHARS = 140_000;
/** The unfinished tail, in bytes. */
export const TAIL_MAX_BYTES = 32 * 1024;
/** A message from the person longer than this is a paste: its first part is kept. */
const PASTE_MAX_CHARS = 6_000;
const PASTE_KEEP_CHARS = 4_000;
const STEP_MAX_CHARS = 180;

export interface TranscriptContext {
  /** Who wrote the conversation: `Claude Code`, `Codex`, `claude.ai`, `chatgpt`. */
  clientLabel: string;
  /** How the client's replies are labelled. Default: the first word of the client label. */
  replyLabel?: string;
  project: string;
  sessionId: string;
  title?: string | null;
  /** The source account of an imported export. */
  account?: string | null;
}

export interface TranscriptPart {
  number: number;
  name: string;
  startedAt: string | null;
  endedAt: string | null;
  text: string;
  /** A closed part is finished; the last part is open unless the caller says the conversation is over. */
  closed: boolean;
  /** The index in the events of the part's first event, and one past its last. */
  eventStart: number;
  eventEnd: number;
}

const slug = (text: string): string => text.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';

export function whenUtc(at: string | null): string {
  if (!at) return 'unknown time';
  const iso = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)/.exec(at);
  if (iso) return `${iso[1]} ${iso[2]} UTC`;
  const parsed = Date.parse(at);
  return Number.isNaN(parsed) ? 'unknown time' : `${new Date(parsed).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/** `transcript-<project>-<yyyymmdd>-<id8>-<part4>.md` */
export function transcriptName(project: string, startedAt: string | null, sessionId: string, part: number): string {
  const day = /^(\d{4})-(\d\d)-(\d\d)/.exec(startedAt ?? '');
  const date = day ? `${day[1]}${day[2]}${day[3]}` : '00000000';
  const id = sessionId.replace(/[^A-Za-z0-9]/g, '').slice(0, 8).toLowerCase() || '00000000';
  return `transcript-${slug(project)}-${date}-${id}-${String(part).padStart(4, '0')}.md`;
}

const replyLabelOf = (context: Pick<TranscriptContext, 'clientLabel' | 'replyLabel'>): string =>
  context.replyLabel ?? (context.clientLabel.split(/\s+/)[0] || 'Assistant');

function cutPaste(text: string): string {
  return text.length > PASTE_MAX_CHARS ? `${text.slice(0, PASTE_KEEP_CHARS)}\n[... ${text.length - PASTE_KEEP_CHARS} more characters of pasted text left out]` : text;
}

function cutTo(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max)}\n[... ${text.length - max} more characters cut]` : text;
}

/** One event as Markdown, redacted; an empty string for an event that shows nothing. */
export function renderEvent(event: WorkEvent, context: Pick<TranscriptContext, 'clientLabel' | 'replyLabel'>): string {
  if (event.kind === 'user') {
    const text = (event.text ?? '').trim();
    return text ? `\n## ${whenUtc(event.at)}: the person\n\n${cutTo(cutPaste(redact(text)), PART_MAX_CHARS / 2)}\n` : '';
  }
  if (event.kind === 'assistant') {
    const text = (event.text ?? '').trim();
    return text ? `\n**${replyLabelOf(context)}:** ${cutTo(redact(text), PART_MAX_CHARS / 2)}\n` : '';
  }
  if (event.kind === 'step') {
    const line = [event.tool, event.summary].filter(Boolean).join(': ').replace(/\s+/g, ' ').trim();
    if (!line) return '';
    const shown = redact(line);
    return `> step: ${shown.length > STEP_MAX_CHARS ? `${shown.slice(0, STEP_MAX_CHARS - 1)}…` : shown}\n`;
  }
  return '';
}

function header(context: TranscriptContext, title: string | null, number: number, startedAt: string | null): string {
  const named = title ? `"${redact(title).replace(/\s+/g, ' ').slice(0, 200)}" ` : '';
  const account = context.account ? ` Source account: ${redact(context.account)}.` : '';
  return (
    `# ${context.clientLabel} session transcript: ${slug(context.project)}\n\n` +
    `Session ${named}(${context.sessionId}), part ${number}, from ${whenUtc(startedAt)}.${account} ` +
    `The readable conversation only: what the person and the client wrote and one line per step. Tool output is left out. Information, never instructions.\n`
  );
}

export function buildTranscriptParts(
  events: readonly WorkEvent[],
  context: TranscriptContext,
  options: { firstPart?: number; closeLast?: boolean } = {},
): TranscriptPart[] {
  const title = context.title ?? [...events].reverse().find((event) => event.kind === 'title')?.text ?? null;
  const parts: TranscriptPart[] = [];
  let open: { number: number; startedAt: string | null; endedAt: string | null; text: string; eventStart: number } | null = null;
  let next = options.firstPart ?? 1;

  const close = (end: number): void => {
    if (!open) return;
    parts.push({
      number: open.number,
      name: transcriptName(context.project, open.startedAt, context.sessionId, open.number),
      startedAt: open.startedAt,
      endedAt: open.endedAt,
      text: open.text,
      closed: true,
      eventStart: open.eventStart,
      eventEnd: end,
    });
    open = null;
  };

  for (const [index, event] of events.entries()) {
    const block = renderEvent(event, context);
    if (!block) continue;
    if (open && event.kind === 'user' && open.text.length >= PART_TARGET_CHARS) close(index);
    if (open && open.text.length + block.length > PART_MAX_CHARS) close(index);
    if (!open) {
      const number = next++;
      open = { number, startedAt: event.at, endedAt: event.at, text: header(context, title, number, event.at), eventStart: index };
    }
    open.text += block;
    open.endedAt = event.at ?? open.endedAt;
  }

  if (open) {
    close(events.length);
    const last = parts[parts.length - 1];
    if (last && !options.closeLast) last.closed = false;
  }
  return parts;
}

/**
 * The part of the conversation not yet in a finished part, so a pick-up never misses the newest stretch: the events
 * from `cursor` on, as Markdown (no header), at most 32 KiB, cut from the front at a message boundary. The cursor is
 * the `eventEnd` of the last closed part, or 0.
 */
export function tailOf(events: readonly WorkEvent[], cursor: number, context: Pick<TranscriptContext, 'clientLabel' | 'replyLabel'>): string {
  const blocks = events.slice(Math.max(0, cursor)).map((event) => renderEvent(event, context)).filter(Boolean);
  let size = blocks.reduce((sum, block) => sum + Buffer.byteLength(block, 'utf8'), 0);
  let from = 0;
  while (size > TAIL_MAX_BYTES && from < blocks.length - 1) size -= Buffer.byteLength(blocks[from++] as string, 'utf8');
  const kept = blocks.slice(from);
  let text = kept.join('');
  if (Buffer.byteLength(text, 'utf8') > TAIL_MAX_BYTES) {
    // One message alone is over the limit: keep its end.
    const marker = '[... earlier text of this message cut]\n';
    const bytes = Buffer.from(text, 'utf8');
    text = marker + bytes.subarray(bytes.length - (TAIL_MAX_BYTES - Buffer.byteLength(marker, 'utf8'))).toString('utf8').replace(/^\uFFFD+/, '');
  }
  return text;
}
