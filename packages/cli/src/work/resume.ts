import { stderr } from 'node:process';
import { ApiRequestError, requestApi } from '../api.js';
import { getAccessToken } from '../auth.js';
import { exit } from '../exit.js';
import { takeSwitch, flag } from '../account-args.js';
import { printJson } from '../format.js';
import { repoIdentity, type RepoContext } from './git.js';
import { readWatcherState, workPaths, type SentState, type WatcherState, type WorkPaths } from './local.js';
import { FROM_EARLIER_SESSIONS, day, flagged, indent, out, safe, when, type FlaggedText } from './render.js';
import { ageOf, findPickup, recordPickup } from './pickup.js';
import { skippedNote, skippedWorkId } from './pickup-wire.js';
import type { WorkOtherWork } from '@getstackrun/sdk';
import { currentSession, sessionKey } from './session.js';

/**
 * `resume`: what an AI session reads first when a person says "continue". The server's pick-up, with this machine's own
 * newer state where the watcher has seen the work's last session more recently than the server has.
 */

interface TodoView {
  id: string;
  text: FlaggedText;
  owner_kind: string;
  owner_member: string | null;
  source: string;
  opened_at: string;
  work_id: string | null;
}

export interface ResumeResult {
  /** The to-do list. An API before the rename sends it as `owed`. */
  todos?: TodoView[];
  /** @deprecated The old name of `todos`; read only where the CLI talks to an older API. */
  owed?: TodoView[];
  /** A work born a moment ago under the asker that the pick-up left out because another work exists: it is the asker's own. */
  skipped_work_id?: string | null;
  /** The server's sentence for it. */
  skipped_note?: string | null;
  /** Other work in the repository with live claims, each named once with its areas. An API before it sends only `live_claims`. */
  other_work?: WorkOtherWork[];
  other_work_more?: number;
  work: {
    id: string;
    title: FlaggedText;
    status: string;
    repository_label: string;
    branch: string | null;
    state: Record<string, unknown> | null;
    state_at: string | null;
    notes: FlaggedText | null;
    notes_version: number;
    notes_at: string | null;
  } | null;
  tail: FlaggedText | null;
  tail_session: { client: string; machine_label: string | null; last_seen_at: string; ended_at: string | null; client_session_id: string } | null;
  transcripts: Array<{ file_id: string; name: string; part: number; started_at: string; client: string }>;
  live_claims: Array<{ title: FlaggedText; private_principal: string; client: string; area: { kind: string; value: string }; source: string }>;
  held_units: Array<{ unit_id: string; set_id: string; key: string; holder_identity: string }>;
}

export interface LocalOverride {
  state: Record<string, unknown>;
  at: string;
  tail: string | null;
  session: string;
}

/**
 * The watcher's last state for the work's last session on this machine, when it is newer than the server's. The session
 * running this command is left out: it is not an earlier one.
 */
export function newerLocalState(
  result: ResumeResult,
  local: WatcherState,
  context: Pick<RepoContext, 'key' | 'branch'>,
  currentKey: string | null,
): LocalOverride | null {
  let best: { key: string; sent: SentState } | null = null;
  for (const [key, memory] of Object.entries(local.sessions)) {
    const sent = memory.last_sent;
    if (!sent || key === currentKey) continue;
    const sameWork = result.work ? sent.work_id === result.work.id : sent.repository_key === context.key.key && sent.branch === context.branch;
    if (!sameWork) continue;
    if (!best || Date.parse(sent.at) > Date.parse(best.sent.at)) best = { key, sent };
  }
  if (!best) return null;
  const serverAt = result.work?.state_at ? Date.parse(result.work.state_at) : 0;
  if (!(Date.parse(best.sent.at) > serverAt)) return null;
  return { state: best.sent.state, at: best.sent.at, tail: best.sent.tail, session: best.key };
}

const asList = (value: unknown): string[] => (Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []);

function printState(out: (text?: string) => void, state: Record<string, unknown>, at: string | null, origin: string): void {
  out(`State (${origin}, written ${when(at)}):`);
  out(`  The last turn ${state['turn_finished'] === true ? 'finished.' : 'did NOT finish.'}`);
  const asked = asList(state['asked']);
  if (asked.length) {
    out('  Asked, oldest first:');
    for (const text of asked) out(indent(safe(text), '    - '));
  }
  const reported = asList(state['reported']);
  if (reported.length) {
    out('  Reported, oldest first:');
    for (const text of reported) out(indent(safe(text), '    - '));
  }
  const tasks = Array.isArray(state['tasks']) ? (state['tasks'] as Array<Record<string, unknown>>) : [];
  if (tasks.length) {
    out('  Task list:');
    for (const task of tasks) {
      const status = String(task['state'] ?? task['status'] ?? 'pending');
      const mark = status === 'completed' ? 'x' : status === 'in_progress' ? '>' : ' ';
      out(`    [${mark}] ${safe(String(task['text'] ?? task['content'] ?? ''))}`);
    }
  }
  const git = (state['git'] ?? null) as Record<string, unknown> | null;
  if (git) {
    const files = asList(git['changed_files'] ?? git['changed']);
    out(`  Git: branch ${safe(String(git['branch'] ?? 'none (detached)'))}, head ${safe(String(git['head'] ?? 'unknown')).slice(0, 12)}, ahead ${git['ahead'] ?? '?'}, behind ${git['behind'] ?? '?'}, ${files.length} changed file${files.length === 1 ? '' : 's'}`);
    for (const file of files.slice(0, 25)) out(`    ${safe(file)}`);
    if (files.length > 25) out(`    ... and ${files.length - 25} more`);
  }
  if (typeof state['in_flight'] === 'string' && state['in_flight']) out(`  In flight when the record was last read: ${safe(state['in_flight'])}`);
}

/** What `resume` prints, as text: also what the watcher keeps as the local copy of the pick-up. */
/** The server's `other_work`: one line for each work, its areas once each, and how many more there are. */
export function otherWorkLines(works: readonly WorkOtherWork[], more: number): string[] {
  const lines = works.map((work) => {
    const areas = work.areas.map(({ area, source }) => `${area.kind} ${safe(area.value)} [${source}]`);
    return `  - ${flagged(work.title)} (${safe(work.private_principal)}, ${work.client}): ${areas.join('; ')}${work.areas_more > 0 ? `; and ${work.areas_more} more` : ''}`;
  });
  if (more > 0) lines.push(`  ... and ${more} more work${more === 1 ? '' : 's'} with live claims`);
  return lines;
}

/**
 * One line for each work that has live claims, with its areas listed once each, whatever the server sent: a work that holds a claim on
 * many files comes as many rows, and a reader should see it named once.
 */
export function claimLines(claims: ResumeResult['live_claims']): string[] {
  const groups = new Map<string, { head: string; areas: string[] }>();
  for (const claim of claims) {
    const work = (claim as { work_id?: string }).work_id;
    const head = `${flagged(claim.title)} (${safe(claim.private_principal)}, ${claim.client})`;
    const key = work ? `${work}|${head}` : head;
    const group = groups.get(key) ?? { head, areas: [] };
    const area = `${claim.area.kind} ${safe(claim.area.value)} [${claim.source}]`;
    if (!group.areas.includes(area)) group.areas.push(area);
    groups.set(key, group);
  }
  const SHOWN = 12;
  return [...groups.values()].map(({ head, areas }) => `  - ${head}: ${areas.slice(0, SHOWN).join('; ')}${areas.length > SHOWN ? `; and ${areas.length - SHOWN} more` : ''}`);
}

/** The to-do list of an answer: `todos`, or `owed` from an API before the rename. */
export const todosOf = (result: Pick<ResumeResult, 'todos' | 'owed'>): TodoView[] => result.todos ?? result.owed ?? [];

export function formatResume(result: ResumeResult, override: LocalOverride | null): string {
  const lines: string[] = [];
  const out = (text = ''): void => {
    lines.push(text);
  };
  const todos = todosOf(result);
  const otherWork = result.other_work;
  const hasContent = todos.length > 0 || (otherWork?.length ?? 0) > 0 || (result.other_work_more ?? 0) > 0 || result.work !== null || result.tail !== null || result.live_claims.length > 0 || result.held_units.length > 0;
  // The server's own sentence when it sends one; the CLI cannot know the work left out is the asker's, so it claims no more than that.
  const skippedLine = skippedNote(result) ?? (skippedWorkId(result) !== null ? 'A session that just started here is not shown.' : null);
  if (!hasContent) return `No earlier work was found for this folder.\n${skippedLine ? `${safe(skippedLine)}\n` : ''}`;
  out(FROM_EARLIER_SESSIONS);
  if (skippedLine) out(safe(skippedLine));
  out();

  out(`To-do (open, ${todos.length}):`);
  if (todos.length === 0) out('  The to-do list is empty.');
  for (const item of todos) {
    const owner = item.owner_kind === 'person' ? `for a person${item.owner_member ? ` ${safe(item.owner_member)}` : ''}` : 'for an agent';
    out(`  - [${owner}] since ${day(item.opened_at)}, ${item.id}: ${flagged(item.text)}`);
  }
  out();

  if (result.work) {
    const work = result.work;
    out(`Work ${work.id}: ${flagged(work.title)} (${work.status}, ${safe(work.repository_label)}${work.branch ? `, branch ${safe(work.branch)}` : ''})`);
    out();
    out(work.notes ? `Notes (version ${work.notes_version}, written ${when(work.notes_at)}):\n${indent(flagged(work.notes))}` : 'Notes: none written yet.');
    out();
    if (override) printState(out, override.state, override.at, `from this machine's watcher, newer than the server's`);
    else if (work.state) printState(out, work.state, work.state_at, 'from the server');
    else out('State: none written yet.');
    out();
  }

  const tailText = override?.tail ?? (result.tail ? flagged(result.tail) : null);
  if (tailText) {
    const session = result.tail_session;
    out(`Tail of the last session${session && !override ? ` (${session.client}, last seen ${when(session.last_seen_at)}${session.machine_label ? `, ${safe(session.machine_label)}` : ''})` : ''}, word for word:`);
    out('-----');
    out(override?.tail ? safe(override.tail) : tailText);
    out('-----');
    out();
  }

  if (result.transcripts.length) {
    out('Transcripts (drive files in the brain; search them before asking the person):');
    for (const link of result.transcripts) out(`  - ${safe(link.name)} (${link.file_id}, part ${link.part}, ${link.client}, from ${when(link.started_at)})`);
    out();
  }

  if (result.live_claims.length) {
    out('Live claims in this repository (other work touching the same areas):');
    for (const line of otherWork ? otherWorkLines(otherWork, result.other_work_more ?? 0) : claimLines(result.live_claims)) out(line);
    out();
  }
  if (result.held_units.length) {
    out('Units held now in this repository:');
    for (const unit of result.held_units) out(`  - ${safe(unit.key)} of ${unit.set_id}, held by ${safe(unit.holder_identity)}`);
    out();
  }
  return `${lines.join('\n')}\n`;
}

export function renderResume(result: ResumeResult, override: LocalOverride | null): void {
  out(formatResume(result, override).replace(/\n+$/, ''));
}

/** Why the API gave no answer: no network, the sign-in's lock held or its folder unwritable, no sign-in to read, or a sign-in that failed. */
export type ServerFailureKind = 'network' | 'lock' | 'no_sign_in' | 'sign_in';
export interface ServerFailure {
  kind: ServerFailureKind;
  reason: string;
}

export type ServerAnswer<T> = { ok: true; value: T } | ({ ok: false } & ServerFailure);

const LOCK_CODES = new Set(['SIGN_IN_RENEWAL_BUSY', 'SIGN_IN_LOCK_UNAVAILABLE']);

function classifyTokenFailure(error: unknown): ServerFailure {
  const reason = error instanceof Error ? error.message : 'the sign-in could not be used';
  if (error instanceof Error && LOCK_CODES.has(String((error as { code?: unknown }).code))) return { kind: 'lock', reason };
  // Renewing the sign-in is itself a request to STACK: when it cannot get through, STACK is out of reach.
  if (error instanceof TypeError) return { kind: 'network', reason };
  return { kind: 'sign_in', reason };
}

/** What happened, in plain words, for the first line of a fallback. */
export function failureSentence(failure: ServerFailure): string {
  switch (failure.kind) {
    case 'network':
      return 'STACK could not be reached from here (there is probably no network).';
    case 'lock':
      return 'The sign-in could not be renewed from here, because another STACK command holds the sign-in lock or its folder cannot be written, so STACK was not asked.';
    case 'no_sign_in':
      return 'No sign-in could be read from here, so STACK was not asked.';
    default:
      return `The sign-in could not be used from here (${failure.reason}), so STACK was not asked.`;
  }
}

/**
 * The API's answer, or the reason there is none: no network, or a sign-in that cannot be read or renewed here (a sandbox). An answer
 * the API itself gives, a 401, 403 or 404 included, is not "none": it ends the command as it always has. The fallback path never
 * tries to renew a sign-in; the one attempt before it is the same one every command makes.
 */
export async function askServer<T>(method: 'GET', path: string, query: Record<string, string | undefined>, oldPath?: string, options: { lockTimeoutMs?: number } = {}): Promise<ServerAnswer<T>> {
  let token: string | null;
  try {
    token = await getAccessToken(options);
  } catch (error) {
    return { ok: false, ...classifyTokenFailure(error) };
  }
  if (!token) return { ok: false, kind: 'no_sign_in', reason: 'no sign-in could be read here' };
  try {
    try {
      return { ok: true, value: await requestApi<T>(method, path, { query, bearer: token }) };
    } catch (error) {
      // An API from before a route was renamed has no such route: ask it by the old name.
      if (oldPath !== undefined && error instanceof ApiRequestError && error.status === 404) return { ok: true, value: await requestApi<T>(method, oldPath, { query, bearer: token }) };
      throw error;
    }
  } catch (error) {
    if (error instanceof ApiRequestError) {
      stderr.write(`error: API ${error.status} ${method} ${path}: ${error.message}\n`);
      exit(1);
    }
    return { ok: false, kind: 'network', reason: 'STACK could not be reached' };
  }
}

/** How long a command with a local copy to fall back on waits for the sign-in lock: a sandbox that cannot write it should not hold the command. */
export const FALLBACK_LOCK_WAIT_MS = 1_500;

/** The watcher's copy for this folder, with the line that says what it is. Null, after saying so, when there is none. */
export function localCopy(paths: WorkPaths, cwd: string, failure: ServerFailure): { head: string; text: string; written_at: string } | null {
  const found = findPickup(paths, cwd);
  if (!found) {
    stderr.write(`${failureSentence(failure)} The watcher has no local copy of the pick-up for this folder. Nothing earlier can be read from here; do not assume the work is finished.\n`);
    return null;
  }
  // Which work it showed is kept, so the watcher can tell STACK the next session that starts here is the one that picked it up. A client
  // in a sandbox may not write the folder (Codex's cannot): the copy is printed all the same, and only the join is lost.
  if (found.entry.work_id) {
    try {
      recordPickup(paths, found.folder, found.entry.work_id);
    } catch {
      stderr.write('This client could not note which work it was shown, so STACK will not join this session to it by itself.\n');
    }
  }
  return {
    head: `This is the watcher's local copy of the pick-up, written ${ageOf(found.entry.written_at)} (${found.entry.written_at}). ${failureSentence(failure)}`,
    text: found.text,
    written_at: found.entry.written_at,
  };
}

export interface ResumeOptions {
  paths?: WorkPaths;
  cwd?: string;
  env?: Record<string, string | undefined>;
  context?: RepoContext;
}

export async function cmdResume(argv: string[], options: ResumeOptions = {}): Promise<void> {
  const args = [...argv];
  const json = takeSwitch(args, '--json');
  const workId = flag(args, '--work');
  const sessionFlag = flag(args, '--session');
  const unexpected = args.find((arg) => arg.length > 0);
  if (unexpected !== undefined) throw new Error(`Invalid input: resume takes --work <id>, --session <client>:<id> and --json, not "${unexpected}"`);

  const paths = options.paths ?? workPaths();
  const cwd = options.cwd ?? process.cwd();
  const context = options.context ?? repoIdentity(cwd);
  // With a local copy to fall back on there is no reason to wait out the sign-in lock.
  const hasCopy = findPickup(paths, cwd) !== null;
  const answer = await askServer<ResumeResult>('GET', '/v1/work/resume', { repository_key: context.key.key, branch: workId ? undefined : (context.branch ?? undefined), work_id: workId }, undefined, hasCopy ? { lockTimeoutMs: FALLBACK_LOCK_WAIT_MS } : {});
  if (!answer.ok) {
    const copy = localCopy(paths, cwd, answer);
    if (!copy) return exit(1);
    if (json) printJson({ notice: FROM_EARLIER_SESSIONS, fallback: true, kind: answer.kind, reason: answer.reason, written_at: copy.written_at, text: copy.text });
    else out(`${copy.head}\n\n${copy.text.replace(/\n+$/, '')}`);
    return;
  }
  const result = answer.value;

  const current = currentSession(sessionFlag, options.env);
  const override = newerLocalState(result, readWatcherState(paths), context, current ? sessionKey(current) : null);

  if (json) {
    printJson({ notice: FROM_EARLIER_SESSIONS, repository_key: context.key.key, branch: context.branch, ...result, local_state: override });
    return;
  }
  renderResume(result, override);
}
