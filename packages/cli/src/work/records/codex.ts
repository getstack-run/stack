import { zstdDecompressSync } from 'node:zlib';
import type { SessionFacts, WorkEvent } from '../types.js';
import {
  TaskList,
  TurnTracker,
  clip,
  completeLines,
  emptyFacts,
  parseLine,
  pushBytes,
  stripReminders,
  summarizeInput,
} from './shared.js';

/**
 * Reader for Codex rollout files (`~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`, plain or `.jsonl.zst`). Each line is
 * `{ timestamp, ordinal?, type, payload }`. Pure: it is given text (or bytes) and returns the same events and facts as
 * the Claude Code reader.
 */

type Json = Record<string, unknown>;
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const asString = (value: unknown): string | null => (typeof value === 'string' ? value : null);

const ZSTD_MAGIC = [0x28, 0xb5, 0x2f, 0xfd];

/** The text of a rollout file's bytes: Zstandard when it starts with the Zstandard magic number, plain otherwise. */
export function decodeRollout(bytes: Uint8Array): string {
  const compressed = ZSTD_MAGIC.every((byte, index) => bytes[index] === byte);
  return Buffer.from(compressed ? zstdDecompressSync(bytes) : bytes).toString('utf8');
}

/** The bytes of a rollout file, decompressed when they are Zstandard. */
export function decodeRolloutBytes(bytes: Uint8Array): Uint8Array {
  return ZSTD_MAGIC.every((byte, index) => bytes[index] === byte) ? zstdDecompressSync(bytes) : bytes;
}

/** What the client puts into a person's message that the person did not write. */
const WRAPPER =
  /^\s*(?:<(?:environment_context|recommended_plugins|user_instructions|command-name|command-message|command-args|local-command-stdout|local-command-stderr|task-notification|permissions|collaboration_mode|external_codex_apps_writing_block_edits|send_user_message_question_reply|subagent_notification|skills_instructions|INSTRUCTIONS)\b|# AGENTS\.md instructions)/;
const ABORTED = /^\s*<turn_aborted>/;
const IDE_REQUEST = /(?:^|\n)## My request for Codex:\s*\n/;

function skipReason(meta: Json): string | null {
  const thread = asString(meta.thread_source);
  if (thread === 'subagent' || thread === 'guardian_review') return thread;
  const source = meta.source;
  if (typeof source === 'string' && (source === 'subagent' || source === 'guardian_review')) return source;
  if (source && typeof source === 'object') {
    const keys = Object.keys(source as Json);
    if (keys.includes('subagent')) return 'subagent';
    if (keys.includes('guardian_review')) return 'guardian_review';
  }
  return null;
}

function contentText(content: unknown, type: 'input_text' | 'output_text'): string {
  return (asArray(content) as Json[])
    .filter((part) => part?.type === type && typeof part.text === 'string')
    .map((part) => part.text as string)
    .join('\n');
}

/** File names a patch touches; the patch's lines are never quoted. */
function patchSummary(input: string): string {
  const names = [...input.matchAll(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm)].map((m) => (m[1] ?? '').trim().split(/[\\/]/).pop() ?? '');
  return clip(names.filter(Boolean).join(', '), 160);
}

export class CodexReader {
  private readonly tasks = new TaskList();
  private readonly turns = new TurnTracker();
  private readonly facts_ = emptyFacts('codex');
  private bytes: number;
  private lines = 0;
  private firstMs = Number.POSITIVE_INFINITY;
  private lastMs = Number.NEGATIVE_INFINITY;
  private messages = 0;
  private firstAsked: string | null = null;

  constructor(startByte = 0) {
    this.bytes = startByte;
  }

  get cursor(): number {
    return this.bytes;
  }

  push(slice: string): WorkEvent[] {
    const { lines, bytes } = completeLines(slice);
    this.bytes += bytes;
    const events: WorkEvent[] = [];
    for (const text of lines) {
      const entry = parseLine(text);
      if (entry) this.line(entry, events);
    }
    return this.facts_.skipped ? [] : events;
  }

  facts(): SessionFacts {
    const span = this.lastMs - this.firstMs;
    return {
      ...this.facts_,
      title: this.firstAsked,
      turnFinished: this.turns.finished() && !this.turns.interrupted(),
      tasks: this.tasks.list(),
      lastAsked: this.turns.lastAsked(),
      lastReported: this.turns.lastReported(),
      inFlight: this.turns.inFlight(),
      interrupted: this.turns.interrupted(),
      imported: this.lines >= 3 && this.messages > 0 && span >= 0 && span < 1000,
    };
  }

  private line(entry: Json, events: WorkEvent[]): void {
    const at = asString(entry.timestamp);
    const ms = at ? Date.parse(at) : Number.NaN;
    this.lines += 1;
    if (!Number.isNaN(ms)) {
      this.firstMs = Math.min(this.firstMs, ms);
      this.lastMs = Math.max(this.lastMs, ms);
    }
    if (at) this.facts_.lastAt = at;
    const payload = (entry.payload && typeof entry.payload === 'object' ? entry.payload : {}) as Json;
    if (this.facts_.skipped) return;

    switch (entry.type) {
      case 'session_meta': {
        this.facts_.sessionId = asString(payload.id) ?? asString(payload.session_id) ?? this.facts_.sessionId;
        this.facts_.cwd = asString(payload.cwd) ?? this.facts_.cwd;
        this.facts_.skipped = skipReason(payload);
        return;
      }
      case 'turn_context': {
        this.facts_.cwd = asString(payload.cwd) ?? this.facts_.cwd;
        this.facts_.model = asString(payload.model) ?? this.facts_.model;
        return;
      }
      case 'event_msg': {
        if (payload.type === 'task_started') this.turns.startTask(at);
        else if (payload.type === 'task_complete') this.turns.setEnd(true);
        else if (payload.type === 'turn_aborted') this.abort(at, events);
        return;
      }
      case 'response_item':
        this.item(payload, at, events);
        return;
      default:
    }
  }

  private abort(at: string | null, events: WorkEvent[]): void {
    this.turns.interrupt();
    events.push({ at, kind: 'step', summary: 'interrupted by the person' });
  }

  private item(payload: Json, at: string | null, events: WorkEvent[]): void {
    const type = asString(payload.type);
    if (type === 'message') {
      const role = asString(payload.role);
      if (role === 'user') {
        const raw = contentText(payload.content, 'input_text');
        if (!raw.trim()) return;
        if (ABORTED.test(raw)) return this.abort(at, events);
        if (WRAPPER.test(raw)) return;
        const request = IDE_REQUEST.exec(raw);
        const text = stripReminders(request ? raw.slice(request.index + request[0].length) : raw);
        if (!text) return;
        this.messages += 1;
        this.firstAsked ??= clip((text.split('\n').find((l) => l.trim()) ?? '').trim(), 80);
        this.turns.startTurn(text, at);
        events.push({ at, kind: 'user', text });
      } else if (role === 'assistant') {
        const text = contentText(payload.content, 'output_text').trim();
        if (!text) return;
        this.messages += 1;
        this.turns.addText(text, at);
        events.push({ at, kind: 'assistant', text });
      }
      return;
    }
    if (type === 'function_call' || type === 'custom_tool_call') {
      const name = asString(payload.name) ?? 'tool';
      let summary: string;
      if (type === 'function_call') {
        let args: unknown;
        try {
          args = JSON.parse(asString(payload.arguments) ?? 'null');
        } catch {
          args = null;
        }
        if (name === 'update_plan') {
          this.tasks.apply(name, args);
          return;
        }
        summary = summarizeInput(args);
      } else {
        const input = asString(payload.input) ?? '';
        summary = name === 'apply_patch' ? patchSummary(input) : clip((input.split('\n').find((l) => l.trim()) ?? '').trim(), 100);
      }
      this.turns.addStep();
      const id = asString(payload.call_id);
      if (id) this.turns.startTool(id, clip(summary ? `${name} ${summary}` : name, 200));
      events.push({ at, kind: 'step', tool: name, ...(summary ? { summary } : {}) });
      return;
    }
    if (type === 'function_call_output' || type === 'custom_tool_call_output') {
      const id = asString(payload.call_id);
      if (id) this.turns.endTool(id);
    }
  }
}

/** Reads a whole rollout (text, or the bytes of a plain or `.zst` file), or the slice that starts at `fromByte`. */
export function readCodexRollout(
  input: string | Uint8Array,
  options: { fromByte?: number } = {},
): { events: WorkEvent[]; facts: SessionFacts; cursor: number } {
  const reader = new CodexReader(options.fromByte ?? 0);
  const events = typeof input === 'string' ? reader.push(input) : pushBytes(reader, decodeRolloutBytes(input));
  return { events, facts: reader.facts(), cursor: reader.cursor };
}
