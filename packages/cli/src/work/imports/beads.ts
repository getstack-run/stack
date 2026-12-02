import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import type { DraftUnit, DraftUnitSet } from '../types.js';
import { ExportReadError } from './json-array.js';

/**
 * Reads a repository's Beads tasks (https://github.com/steveyegge/beads) from the JSONL export in its `.beads/`
 * folder into a draft unit set. Beads keeps its database in Dolt; `issues.jsonl` is its export for viewers and
 * interchange. Each line is one issue with the fields id, title, description, acceptance_criteria, status,
 * dependencies [{ issue_id, depends_on_id, type }] and more. No check is invented and no path is guessed.
 */

export interface BeadsUnit extends DraftUnit {
  /** The parent issue, from a `parent-child` dependency. */
  parent: string | null;
  /** `completed` when Beads has the issue closed. */
  state: 'open' | 'completed';
  /** What Beads said that a unit state cannot (in progress, blocked, deferred). */
  note: string | null;
}

export interface BeadsDraft extends Omit<DraftUnitSet, 'units'> {
  units: BeadsUnit[];
}

type Json = Record<string, unknown>;
const asString = (value: unknown): string | null => (typeof value === 'string' && value.trim() ? value.trim() : null);
const KEY = /^[A-Za-z0-9._-]{1,40}$/;
const TASK_LIMIT = 4000;

const NOTES: Record<string, string> = {
  in_progress: 'In progress in Beads.',
  blocked: 'Marked blocked in Beads.',
  deferred: 'Deferred in Beads.',
  pinned: 'Pinned in Beads.',
  hooked: 'Hooked in Beads.',
};

export function parseBeadsIssues(jsonl: string, options: { title?: string } = {}): BeadsDraft {
  const warnings: string[] = [];
  const issues: Json[] = [];
  jsonl.split(/\r?\n/).forEach((line, index) => {
    if (!line.trim()) return;
    try {
      const value: unknown = JSON.parse(line);
      if (value && typeof value === 'object' && !Array.isArray(value)) issues.push(value as Json);
      else warnings.push(`Line ${index + 1} is not an issue and was skipped.`);
    } catch {
      warnings.push(`Line ${index + 1} is not valid JSON and was skipped.`);
    }
  });

  const live = issues.filter((issue) => {
    if (!asString(issue.id) || !asString(issue.title)) {
      warnings.push('An issue with no id or no title was skipped.');
      return false;
    }
    if (issue.status === 'tombstone') {
      warnings.push(`${issue.id}: deleted in Beads, skipped.`);
      return false;
    }
    return true;
  });
  const ids = new Set(live.map((issue) => issue.id as string));

  const units: BeadsUnit[] = live.map((issue) => {
    const key = issue.id as string;
    if (!KEY.test(key)) warnings.push(`${key}: not a valid unit key (1 to 40 letters, digits, "-", "_", "."); rename it.`);
    let task = [asString(issue.title), asString(issue.description)].filter(Boolean).join('\n\n');
    const acceptance = asString(issue.acceptance_criteria);
    if (acceptance) task += `\nAcceptance: ${acceptance}`;
    if (task.length > TASK_LIMIT) {
      warnings.push(`${key}: the text is ${task.length} characters; it was cut to ${TASK_LIMIT}.`);
      task = `${task.slice(0, TASK_LIMIT - 1)}…`;
    }
    const status = asString(issue.status) ?? 'open';
    if (!(status in NOTES) && status !== 'open' && status !== 'closed') warnings.push(`${key}: unknown status "${status}", treated as open.`);

    const waits = new Set<string>();
    let parent: string | null = null;
    for (const raw of Array.isArray(issue.dependencies) ? issue.dependencies : []) {
      const dep = (raw ?? {}) as Json;
      const owner = asString(dep.issue_id) ?? key;
      const target = asString(dep.depends_on_id);
      if (owner !== key || !target) continue;
      if (dep.type === 'blocks') {
        if (!ids.has(target)) warnings.push(`${key}: waits for ${target}, which is not in this export; dropped.`);
        else if (target !== key) waits.add(target);
      } else if (dep.type === 'parent-child') {
        if (ids.has(target)) parent = target;
        else warnings.push(`${key}: its parent ${target} is not in this export.`);
      }
    }
    return {
      key,
      task,
      paths: [],
      waits_for: [...waits],
      check: null,
      proves_goal: false,
      parent,
      state: status === 'closed' ? 'completed' : 'open',
      note: NOTES[status] ?? null,
    };
  });

  // The API refuses a cycle; say so before the set is sent.
  const byKey = new Map(units.map((unit) => [unit.key, unit]));
  const state = new Map<string, 1 | 2>();
  const visit = (key: string): boolean => {
    if (state.get(key) === 2) return false;
    if (state.get(key) === 1) return true;
    state.set(key, 1);
    for (const next of byKey.get(key)?.waits_for ?? []) if (visit(next)) return true;
    state.set(key, 2);
    return false;
  };
  if (units.some((unit) => visit(unit.key))) warnings.push('The tasks wait for each other in a circle; the set will be refused until one wait is removed.');

  warnings.push('Outcome: Beads has no one-sentence outcome; a person has to write it before the set is signed.');
  if (units.length > 0) warnings.push('No unit proves the goal; a person has to mark exactly one before the set is signed.');
  else warnings.push('There are no tasks to turn into units.');
  return { title: options.title ?? 'Beads tasks', outcome: '', units, warnings };
}

/** The issues file of a repository (its root, its `.beads` folder, or the file itself). */
export function resolveBeadsFile(path: string): string {
  let stat;
  try {
    stat = statSync(path);
  } catch {
    throw new ExportReadError(`${path} does not exist.`);
  }
  if (!stat.isDirectory()) return path;
  const folder = basename(path) === '.beads' || existsSync(join(path, 'issues.jsonl')) ? path : join(path, '.beads');
  if (!existsSync(folder)) throw new ExportReadError(`There is no .beads folder in ${path}.`);
  const preferred = join(folder, 'issues.jsonl');
  if (existsSync(preferred)) return preferred;
  const others = readdirSync(folder).filter((name) => name.endsWith('.jsonl'));
  if (others.length === 1) return join(folder, others[0] as string);
  throw new ExportReadError(`There is no issues.jsonl in ${folder}. Export the issues from Beads to JSONL first.`);
}

export function readBeads(path: string, options: { title?: string } = {}): BeadsDraft {
  return parseBeadsIssues(readFileSync(resolveBeadsFile(path), 'utf8'), options);
}
