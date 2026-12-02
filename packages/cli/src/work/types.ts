/** The words the client-side work code shares. Nothing here reads a file or calls a program. */

export type WorkClient = 'claude_code' | 'codex' | 'other';

export type EventKind = 'user' | 'assistant' | 'step' | 'title';

/** One thing that happened in a conversation, the same shape whichever client wrote the record. */
export interface WorkEvent {
  /** ISO time, or null when the record gives none. */
  at: string | null;
  kind: EventKind;
  /** The words of a person or a reply, or a title. Never tool output. */
  text?: string;
  /** For a step: the tool's name. */
  tool?: string;
  /** For a step: a short summary of the tool's input. */
  summary?: string;
}

export type TaskStatus = 'pending' | 'in_progress' | 'completed';

export interface TaskItem {
  content: string;
  status: TaskStatus;
}

/** What a session's record says about the session, as listed under "State" in the work design. */
export interface SessionFacts {
  client: WorkClient;
  sessionId: string | null;
  cwd: string | null;
  title: string | null;
  turnFinished: boolean;
  tasks: TaskItem[];
  /** The last things the person asked, oldest first (at most 5). */
  lastAsked: string[];
  /** The last closing messages of finished turns, oldest first (at most 3). */
  lastReported: string[];
  /** The step that was running when the record was last read, or null. */
  inFlight: string | null;
  /** Time of the newest line with a time. */
  lastAt: string | null;
  /** The last turn was stopped by the person. */
  interrupted: boolean;
  /** A session copied from another service: every line carries one moment. Codex only. */
  imported: boolean;
  /** Set when the whole session is to be skipped (a sub-agent or a review thread). */
  skipped: string | null;
  model: string | null;
}

/** A draft unit as the plan and import readers produce it; the API's unit fields. */
export interface DraftUnit {
  key: string;
  task: string;
  paths: string[];
  waits_for: string[];
  check: string | null;
  proves_goal: boolean;
}

export interface DraftUnitSet {
  title: string;
  outcome: string;
  units: DraftUnit[];
  warnings: string[];
}
