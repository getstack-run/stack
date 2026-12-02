import { createHash } from 'node:crypto';
import type { SessionFacts, TaskItem, TaskStatus, WorkClient } from '../types.js';

/** Helpers both session readers use: clipping, the one-line step summary, the task list and the turn tracker. */

export const clip = (text: string, max: number): string =>
  text.length > max ? `${text.slice(0, Math.max(0, max - 1)).trimEnd()}…` : text;

export const stripReminders = (text: string): string => text.replace(/<system-reminder>[\s\S]*?<\/system-reminder>/g, '').trim();

const baseName = (path: string): string => path.split(/[\\/]/).filter(Boolean).pop() ?? path;

/** `mcp__server__tool` reads as `server: tool`. */
export function toolDisplayName(name: string): string {
  return name.replace(/^mcp__/, '').replace(/__/g, ': ');
}

const firstLine = (text: string): string => (text.split('\n').find((line) => line.trim()) ?? '').trim();

/**
 * A short summary of what a tool was asked to do, from its INPUT only. A shell command is cut to its first line; a
 * file is named by its base name; a patch or a long body is never quoted.
 */
export function summarizeInput(input: unknown): string {
  if (!input || typeof input !== 'object') return '';
  const fields = input as Record<string, unknown>;
  const text = (key: string): string | null => (typeof fields[key] === 'string' && (fields[key] as string).trim() ? (fields[key] as string) : null);
  const described = text('description') ?? text('action_summary');
  if (described) return clip(firstLine(described), 160);
  const pattern = text('pattern');
  if (pattern) return clip(`"${firstLine(pattern)}"`, 100);
  const file = text('file_path') ?? text('path') ?? text('notebook_path');
  if (file) return clip(baseName(file), 120);
  const url = text('url');
  if (url) return clip(url, 120);
  const title = text('title');
  if (title) return clip(firstLine(title), 120);
  const query = text('query');
  if (query) return clip(`"${firstLine(query)}"`, 100);
  const command = fields.command ?? fields.cmd;
  if (typeof command === 'string' && command.trim()) return clip(firstLine(command), 120);
  if (Array.isArray(command) && command.every((part) => typeof part === 'string')) return clip(firstLine(command.join(' ')), 120);
  return '';
}

export const turnKey = (at: string | null, text: string): string =>
  `${at ?? ''}|${createHash('sha1').update(text).digest('hex').slice(0, 12)}`;

// ---------------------------------------------------------------- the task list

const STATUS: Record<string, TaskStatus> = {
  pending: 'pending',
  todo: 'pending',
  in_progress: 'in_progress',
  inprogress: 'in_progress',
  active: 'in_progress',
  completed: 'completed',
  complete: 'completed',
  done: 'completed',
};
export const toStatus = (value: unknown): TaskStatus => STATUS[String(value ?? '').toLowerCase()] ?? 'pending';

/** The tools that carry the task list; they are not shown as steps. */
export const TASK_TOOL = /(?:^|__)(?:update_plan)$|^(?:TodoWrite|TaskCreate|TaskUpdate|TaskList|TaskGet)$/;

interface TrackedTask extends TaskItem {
  id: string | null;
}

export class TaskList {
  private items: TrackedTask[] = [];
  private created = 0;

  list(): TaskItem[] {
    return this.items.map(({ content, status }) => ({ content, status }));
  }

  /** Applies one tool call. Returns false when the tool is not a task tool. */
  apply(name: string, input: unknown): boolean {
    const fields = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>;
    if (/(?:^|__)update_plan$/.test(name)) {
      this.plan(fields);
      return true;
    }
    if (name === 'TodoWrite') {
      if (Array.isArray(fields.todos)) this.replace(fields.todos);
      return true;
    }
    if (name === 'TaskCreate') {
      this.created += 1;
      const content = String(fields.subject ?? fields.content ?? fields.title ?? '').trim();
      if (content) this.items.push({ id: String(fields.taskId ?? this.created), content, status: toStatus(fields.status) });
      return true;
    }
    if (name === 'TaskUpdate') {
      const id = String(fields.taskId ?? fields.id ?? '');
      const index = this.items.findIndex((item) => item.id === id);
      if (index === -1) return true;
      if (String(fields.status ?? '').toLowerCase() === 'deleted') this.items.splice(index, 1);
      else {
        const item = this.items[index] as TrackedTask;
        if (fields.status !== undefined) item.status = toStatus(fields.status);
        const subject = fields.subject ?? fields.content;
        if (typeof subject === 'string' && subject.trim()) item.content = subject.trim();
      }
      return true;
    }
    return /^(?:TaskList|TaskGet)$/.test(name);
  }

  private replace(rows: unknown[]): void {
    this.items = rows
      .map((row, index) => {
        const entry = (row ?? {}) as Record<string, unknown>;
        return {
          id: String(entry.id ?? index + 1),
          content: String(entry.content ?? entry.subject ?? entry.step ?? entry.title ?? '').trim(),
          status: toStatus(entry.status),
        };
      })
      .filter((item) => item.content);
    this.created = this.items.length;
  }

  private plan(fields: Record<string, unknown>): void {
    if (Array.isArray(fields.items)) return this.replace(fields.items);
    if (Array.isArray(fields.plan)) return this.replace(fields.plan);
    if (Array.isArray(fields.todos)) return this.replace(fields.todos);
    const done = Array.isArray(fields.done) ? fields.done : [];
    for (const number of done) {
      const item = typeof number === 'number' ? this.items[number - 1] : undefined;
      if (item) item.status = 'completed';
    }
    if (fields.advance === true) {
      const current = this.items.find((item) => item.status === 'in_progress');
      if (current) current.status = 'completed';
      const next = this.items.find((item) => item.status === 'pending');
      if (next) next.status = 'in_progress';
    }
    if (typeof fields.start === 'number' && this.items[fields.start - 1]) {
      for (const item of this.items) if (item.status === 'in_progress') item.status = 'completed';
      (this.items[fields.start - 1] as TrackedTask).status = 'in_progress';
    }
  }
}

// ---------------------------------------------------------------- turns

interface Turn {
  at: string | null;
  user: string | null;
  texts: Array<{ after: number; text: string }>;
  steps: number;
  lastStop: string | null;
  explicitEnd: boolean | null;
  interrupted: boolean;
  wrapped: boolean;
  recap: string | null;
}

const ASKED_KEPT = 20;
const REPORTED_KEPT = 10;

/** Follows turns (a request by the person and everything done until the next one) and answers whether the last one finished. */
export class TurnTracker {
  private turns: Turn[] = [];
  private current: Turn | null = null;
  private asked: string[] = [];
  private reported: string[] = [];
  private pending = new Map<string, string>();
  private order: string[] = [];

  private fresh(at: string | null, user: string | null): Turn {
    const turn: Turn = { at, user, texts: [], steps: 0, lastStop: null, explicitEnd: null, interrupted: false, wrapped: false, recap: null };
    return turn;
  }

  private settle(turn: Turn): void {
    const closing = this.closingOf(turn);
    if (this.endedOf(turn) && closing) this.reported = [...this.reported, closing].slice(-REPORTED_KEPT);
  }

  private closingOf(turn: Turn): string | null {
    const closing = turn.texts.filter((part) => part.after === turn.steps).map((part) => part.text).join('\n\n');
    return closing || (this.endedOf(turn) && turn.recap ? turn.recap : null);
  }

  private endedOf(turn: Turn): boolean {
    if (turn.interrupted) return false;
    if (turn.explicitEnd !== null) return turn.explicitEnd;
    if (turn.lastStop) return turn.lastStop !== 'tool_use';
    return turn.wrapped || turn.texts.some((part) => part.after === turn.steps);
  }

  /** A turn starts with a message from the person. An empty turn a task start opened is filled instead of replaced. */
  startTurn(user: string, at: string | null, claimsPriorEmpty = true): void {
    const open = this.current;
    if (claimsPriorEmpty && open && open.user === null && open.texts.length === 0 && open.steps === 0) {
      open.user = user;
      open.at = at ?? open.at;
    } else {
      if (open) this.settle(open);
      this.current = this.fresh(at, user);
      this.turns.push(this.current);
      if (this.turns.length > 4) this.turns.shift();
    }
    this.asked = [...this.asked, user].slice(-ASKED_KEPT);
  }

  /** A client's own start of a turn, before the person's words are read. */
  startTask(at: string | null): void {
    if (this.current) this.settle(this.current);
    this.current = this.fresh(at, null);
    this.current.explicitEnd = false;
    this.turns.push(this.current);
  }

  private open(at: string | null): Turn {
    if (!this.current) {
      this.current = this.fresh(at, null);
      this.turns.push(this.current);
    }
    return this.current;
  }

  addText(text: string, at: string | null): void {
    const turn = this.open(at);
    turn.texts.push({ after: turn.steps, text });
  }

  addStep(): void {
    this.open(null).steps += 1;
  }

  setStop(reason: string): void {
    this.open(null).lastStop = reason;
  }

  setEnd(finished: boolean): void {
    if (this.current) this.current.explicitEnd = finished;
  }

  wrap(recap: string | null): void {
    const turn = this.open(null);
    turn.wrapped = true;
    if (recap) turn.recap = recap;
  }

  interrupt(): void {
    if (this.current) this.current.interrupted = true;
  }

  startTool(id: string, label: string): void {
    this.pending.set(id, label);
    this.order = this.order.filter((other) => other !== id);
    this.order.push(id);
  }

  endTool(id: string): void {
    this.pending.delete(id);
    this.order = this.order.filter((other) => other !== id);
  }

  finished(): boolean {
    return this.current ? this.endedOf(this.current) : true;
  }

  interrupted(): boolean {
    return Boolean(this.current?.interrupted);
  }

  inFlight(): string | null {
    if (this.finished()) return null;
    const id = this.order[this.order.length - 1];
    return id ? (this.pending.get(id) ?? null) : null;
  }

  lastAsked(max = 5): string[] {
    return this.asked.slice(-max);
  }

  lastReported(max = 3): string[] {
    const open = this.current;
    const closing = open && this.endedOf(open) ? this.closingOf(open) : null;
    return [...this.reported, ...(closing ? [closing] : [])].slice(-max);
  }
}

export function emptyFacts(client: WorkClient): SessionFacts {
  return {
    client,
    sessionId: null,
    cwd: null,
    title: null,
    turnFinished: true,
    tasks: [],
    lastAsked: [],
    lastReported: [],
    inFlight: null,
    lastAt: null,
    interrupted: false,
    imported: false,
    skipped: null,
    model: null,
  };
}

/** Splits text into complete lines, holding back a last line that is not complete JSON. Returns the lines and the number of bytes they and their newlines take. */
export function completeLines(text: string): { lines: string[]; bytes: number } {
  const parts = text.split('\n');
  const last = parts.pop() ?? '';
  const lines = parts;
  let bytes = 0;
  for (const line of lines) bytes += Buffer.byteLength(line, 'utf8') + 1;
  if (last.trim()) {
    try {
      JSON.parse(last);
      lines.push(last);
      bytes += Buffer.byteLength(last, 'utf8');
    } catch {
      /* a line still being written: left for the next read */
    }
  } else {
    bytes += Buffer.byteLength(last, 'utf8');
  }
  return { lines, bytes };
}

/** Parses a JSON line; null for a line that is not JSON or not an object. */
export function parseLine(line: string): Record<string, unknown> | null {
  if (line.length < 2) return null;
  try {
    const value: unknown = JSON.parse(line);
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

const CHUNK_BYTES = 8 * 1024 * 1024;

/**
 * Feeds a reader the bytes of a record in windows that end at a line break, so a record of hundreds of megabytes never
 * becomes one string (a string over about 512 MB cannot exist in V8). Returns every event the reader produced.
 */
export function pushBytes<E>(reader: { push(slice: string): E[] }, bytes: Uint8Array, chunk = CHUNK_BYTES): E[] {
  const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const events: E[] = [];
  let position = 0;
  while (position < buffer.length) {
    let end = Math.min(buffer.length, position + chunk);
    if (end < buffer.length) {
      const back = buffer.lastIndexOf(10, end - 1);
      if (back >= position) end = back + 1;
      else {
        const forward = buffer.indexOf(10, end);
        end = forward === -1 ? buffer.length : forward + 1;
      }
    }
    for (const event of reader.push(buffer.toString('utf8', position, end))) events.push(event);
    position = end;
  }
  return events;
}
