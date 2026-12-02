import type { SessionFacts, WorkEvent } from '../types.js';
import {
  TASK_TOOL,
  TaskList,
  TurnTracker,
  clip,
  completeLines,
  emptyFacts,
  parseLine,
  pushBytes,
  stripReminders,
  summarizeInput,
  toolDisplayName,
  turnKey,
} from './shared.js';

/**
 * Reader for Claude Code session records (`~/.claude/projects/<folder>/<session-id>.jsonl`). Pure: it is given text
 * and returns events and facts. It tolerates a truncated last line and line types it does not know.
 */

export interface ClaudeReaderOptions {
  /** The session's own id (the record's file name). Entries that carry another id are a resumed session's copied history. */
  sessionId?: string;
  /** Asked with a user turn's key; false when another session's transcript already holds that turn. */
  claimTurn?: (key: string) => boolean;
}

const NOT_A_PERSON = /^\s*(?:<system-reminder>|<task-notification>|\[SYSTEM NOTIFICATION|<command-|<local-command|Caveat:|\[Request interrupted)/;
const CONTINUED = /^\s*This session is being continued from a previous conversation/;
const INTERRUPTED = /^\s*\[Request interrupted/;

type Json = Record<string, unknown>;
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const asString = (value: unknown): string | null => (typeof value === 'string' ? value : null);

function userText(content: unknown): string {
  if (typeof content === 'string') return content;
  const blocks = asArray(content) as Json[];
  if (blocks.some((block) => block?.type === 'tool_result')) return '';
  const images = blocks.filter((block) => block?.type === 'image').length;
  const text = blocks
    .filter((block) => block?.type === 'text' && typeof block.text === 'string')
    .map((block) => block.text as string)
    .join('\n');
  return images ? `${text}\n[${images} image${images > 1 ? 's' : ''} attached]` : text;
}

export class ClaudeCodeReader {
  private readonly tasks = new TaskList();
  private readonly turns = new TurnTracker();
  private readonly facts_ = emptyFacts('claude_code');
  private customTitle: string | null = null;
  private aiTitle: string | null = null;
  private skipping = false;
  private bytes: number;

  constructor(private readonly options: ClaudeReaderOptions = {}, startByte = 0) {
    this.bytes = startByte;
    this.facts_.sessionId = options.sessionId ?? null;
  }

  /** Bytes of the record consumed so far: where the next slice starts. */
  get cursor(): number {
    return this.bytes;
  }

  /** Reads the next slice of the record (starting at `cursor`). A last line that is not finished is left for the next slice. */
  push(slice: string): WorkEvent[] {
    const { lines, bytes } = completeLines(slice);
    this.bytes += bytes;
    const events: WorkEvent[] = [];
    for (const line of lines) {
      const entry = parseLine(line);
      if (entry) this.entry(entry, events);
    }
    return events;
  }

  facts(): SessionFacts {
    return {
      ...this.facts_,
      title: this.customTitle ?? this.aiTitle,
      turnFinished: this.turns.finished() && !this.turns.interrupted(),
      tasks: this.tasks.list(),
      lastAsked: this.turns.lastAsked(),
      lastReported: this.turns.lastReported(),
      inFlight: this.turns.inFlight(),
      interrupted: this.turns.interrupted(),
    };
  }

  private entry(entry: Json, events: WorkEvent[]): void {
    const type = asString(entry.type);
    if (type === 'custom-title' || type === 'ai-title') {
      const before = this.customTitle ?? this.aiTitle;
      if (type === 'custom-title' && asString(entry.customTitle)) this.customTitle = entry.customTitle as string;
      if (type === 'ai-title' && asString(entry.aiTitle)) this.aiTitle = entry.aiTitle as string;
      const after = this.customTitle ?? this.aiTitle;
      if (after && after !== before) events.push({ at: asString(entry.timestamp), kind: 'title', text: after });
      return;
    }
    if (type !== 'user' && type !== 'assistant') return;
    if (entry.isSidechain === true) return;

    const at = asString(entry.timestamp);
    if (at) this.facts_.lastAt = at;
    const cwd = asString(entry.cwd);
    if (cwd) this.facts_.cwd = cwd;
    const sid = asString(entry.sessionId);
    if (sid && !this.options.sessionId) this.facts_.sessionId = sid;
    const foreign = Boolean(this.options.sessionId && sid && sid !== this.options.sessionId);
    const message = (entry.message ?? {}) as Json;

    if (type === 'user') this.user(entry, message, at, foreign, events);
    else this.assistant(message, at, foreign || this.skipping, events);
  }

  private user(entry: Json, message: Json, at: string | null, foreign: boolean, events: WorkEvent[]): void {
    for (const block of asArray(message.content) as Json[]) {
      if (block?.type === 'tool_result' && asString(block.tool_use_id)) this.turns.endTool(block.tool_use_id as string);
    }
    const raw = userText(message.content);
    if (!raw) return;
    if (CONTINUED.test(raw)) return;
    if (INTERRUPTED.test(raw)) {
      this.turns.interrupt();
      if (!foreign && !this.skipping) events.push({ at, kind: 'step', summary: 'interrupted by the person' });
      return;
    }
    if (entry.isMeta === true) return;
    const origin = (entry.origin ?? null) as Json | null;
    if (origin && asString(origin.kind) ? origin.kind !== 'human' : NOT_A_PERSON.test(raw)) return;
    const text = stripReminders(raw);
    if (!text) return;

    let duplicate = foreign;
    if (!duplicate && this.options.claimTurn && !this.options.claimTurn(turnKey(at, text))) duplicate = true;
    this.skipping = duplicate;
    this.turns.startTurn(text, at);
    if (!duplicate) events.push({ at, kind: 'user', text });
  }

  private assistant(message: Json, at: string | null, quiet: boolean, events: WorkEvent[]): void {
    const stop = asString(message.stop_reason);
    if (stop) this.turns.setStop(stop);
    for (const block of asArray(message.content) as Json[]) {
      if (block?.type === 'text' && typeof block.text === 'string' && block.text.trim()) {
        const text = block.text.trim();
        this.turns.addText(text, at);
        if (!quiet) events.push({ at, kind: 'assistant', text });
      } else if (block?.type === 'tool_use') {
        const name = asString(block.name) ?? 'tool';
        if (/wrap_up$/.test(name)) {
          const recap = asString((block.input as Json | undefined)?.recap);
          this.turns.wrap(recap);
          if (recap && !quiet) events.push({ at, kind: 'assistant', text: recap });
        } else if (TASK_TOOL.test(name)) {
          this.tasks.apply(name, block.input);
        } else {
          const tool = toolDisplayName(name);
          const summary = summarizeInput(block.input);
          this.turns.addStep();
          const id = asString(block.id);
          if (id) this.turns.startTool(id, clip(summary ? `${tool} ${summary}` : tool, 200));
          if (!quiet) events.push({ at, kind: 'step', tool, ...(summary ? { summary } : {}) });
        }
      }
    }
  }
}

/** Reads a whole record, or the slice of one that starts at `fromByte`. */
export function readClaudeCodeRecord(
  text: string | Uint8Array,
  options: ClaudeReaderOptions & { fromByte?: number } = {},
): { events: WorkEvent[]; facts: SessionFacts; cursor: number } {
  const reader = new ClaudeCodeReader(options, options.fromByte ?? 0);
  const events = typeof text === 'string' ? reader.push(text) : pushBytes(reader, text);
  return { events, facts: reader.facts(), cursor: reader.cursor };
}
