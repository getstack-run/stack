import { redact } from './redact.js';
import type { SessionFacts, TaskItem, WorkClient } from './types.js';

/** The watcher's state object: what a session's record and the repository say, clipped to the limits in the work design. */

export const STATE_LIMIT_BYTES = 64 * 1024;
export const ASKED_MAX = 5;
export const REPORTED_MAX = 3;
export const CHANGED_PATHS_MAX = 200;
const ASKED_CLIP = 900;
const REPORTED_CLIP_LATEST = 7000;
const REPORTED_CLIP_OLDER = 2200;
const TASKS_MAX = 100;
const TASK_CLIP = 300;
const PATH_CLIP = 260;
const IN_FLIGHT_CLIP = 300;
const TITLE_CLIP = 200;

/** What git says, gathered by the caller. */
export interface GitSummary {
  branch: string | null;
  head: string | null;
  ahead: number | null;
  behind: number | null;
  changed: string[];
}

export interface WorkState {
  client: WorkClient;
  title: string | null;
  at: string;
  asked: string[];
  reported: string[];
  tasks: TaskItem[];
  git: GitSummary | null;
  in_flight: string | null;
  turn_finished: boolean;
}

export const stateBytes = (state: WorkState): number => Buffer.byteLength(JSON.stringify(state), 'utf8');

const clean = (text: string, max: number): string => {
  const shown = redact(text).replace(/\r\n?/g, '\n').trim();
  return shown.length > max ? `${shown.slice(0, Math.max(0, max - 1)).trimEnd()}…` : shown;
};

function build(facts: SessionFacts, git: GitSummary | null, now: string): WorkState {
  const reported = facts.lastReported.slice(-REPORTED_MAX);
  return {
    client: facts.client,
    title: facts.title ? clean(facts.title, TITLE_CLIP) : null,
    at: now,
    asked: facts.lastAsked.slice(-ASKED_MAX).map((text) => clean(text, ASKED_CLIP)),
    reported: reported.map((text, index) => clean(text, index === reported.length - 1 ? REPORTED_CLIP_LATEST : REPORTED_CLIP_OLDER)),
    tasks: facts.tasks.slice(0, TASKS_MAX).map((task) => ({ content: clean(task.content, TASK_CLIP), status: task.status })),
    git: git
      ? {
          branch: git.branch ? clean(git.branch, 200) : null,
          head: git.head ? clean(git.head, 200) : null,
          ahead: git.ahead,
          behind: git.behind,
          changed: git.changed.slice(0, CHANGED_PATHS_MAX).map((path) => clean(path, PATH_CLIP)),
        }
      : null,
    in_flight: facts.inFlight ? clean(facts.inFlight, IN_FLIGHT_CLIP) : null,
    turn_finished: facts.turnFinished,
  };
}

/**
 * Builds the state and keeps it under 64 KiB. Over the limit, the oldest asked and reported entries go first, then the
 * rest of them are clipped harder, then the task list and the changed paths are shortened from the end. The result
 * never exceeds the limit.
 */
export function buildState(facts: SessionFacts, git: GitSummary | null, options: { now?: string } = {}): WorkState {
  const state = build(facts, git, options.now ?? facts.lastAt ?? new Date().toISOString());
  const over = (): boolean => stateBytes(state) > STATE_LIMIT_BYTES;

  while (over() && (state.asked.length > 1 || state.reported.length > 1)) {
    // Oldest first, from whichever list is longer (asked on a tie).
    if (state.asked.length >= state.reported.length && state.asked.length > 1) state.asked.shift();
    else state.reported.shift();
  }
  for (const limit of [4000, 1500, 500, 100]) {
    if (!over()) break;
    state.asked = state.asked.map((text) => clean(text, limit));
    state.reported = state.reported.map((text) => clean(text, limit));
  }
  while (over() && state.tasks.length > 0) state.tasks.pop();
  while (over() && state.git && state.git.changed.length > 0) state.git.changed.pop();
  while (over() && (state.asked.length > 0 || state.reported.length > 0)) {
    if (state.asked.length) state.asked.shift();
    else state.reported.shift();
  }
  if (over()) state.in_flight = null;
  if (over()) state.title = null;
  return state;
}
