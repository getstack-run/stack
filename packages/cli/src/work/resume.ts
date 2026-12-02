import { api } from '../api.js';
import { takeSwitch, flag } from '../account-args.js';
import { printJson } from '../format.js';
import { repoContext, type RepoContext } from './git.js';
import { readWatcherState, workPaths, type SentState, type WatcherState, type WorkPaths } from './local.js';
import { FROM_EARLIER_SESSIONS, day, flagged, indent, out, safe, when, type FlaggedText } from './render.js';
import { currentSession, sessionKey } from './session.js';

/**
 * `resume`: what an AI session reads first when a person says "continue". The server's pick-up, with this machine's own
 * newer state where the watcher has seen the work's last session more recently than the server has.
 */

interface OwedView {
  id: string;
  text: FlaggedText;
  owner_kind: string;
  owner_member: string | null;
  source: string;
  opened_at: string;
  work_id: string | null;
}

interface ResumeResult {
  owed: OwedView[];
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

function printState(state: Record<string, unknown>, at: string | null, origin: string): void {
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

export function renderResume(result: ResumeResult, override: LocalOverride | null): void {
  const hasContent = result.owed.length > 0 || result.work !== null || result.tail !== null || result.live_claims.length > 0 || result.held_units.length > 0;
  if (!hasContent) {
    out('No earlier work was found for this folder.');
    return;
  }
  out(FROM_EARLIER_SESSIONS);
  out();

  out(`Owed (open, ${result.owed.length}):`);
  if (result.owed.length === 0) out('  Nothing is owed.');
  for (const item of result.owed) {
    const owner = item.owner_kind === 'person' ? `person${item.owner_member ? ` ${safe(item.owner_member)}` : ''}` : 'agent';
    out(`  - [${owner}] since ${day(item.opened_at)}, ${item.id}: ${flagged(item.text)}`);
  }
  out();

  if (result.work) {
    const work = result.work;
    out(`Work ${work.id}: ${flagged(work.title)} (${work.status}, ${safe(work.repository_label)}${work.branch ? `, branch ${safe(work.branch)}` : ''})`);
    out();
    out(work.notes ? `Notes (version ${work.notes_version}, written ${when(work.notes_at)}):\n${indent(flagged(work.notes))}` : 'Notes: none written yet.');
    out();
    if (override) printState(override.state, override.at, `from this machine's watcher, newer than the server's`);
    else if (work.state) printState(work.state, work.state_at, 'from the server');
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
    for (const claim of result.live_claims) out(`  - ${flagged(claim.title)} (${safe(claim.private_principal)}, ${claim.client}): ${claim.area.kind} ${safe(claim.area.value)} [${claim.source}]`);
    out();
  }
  if (result.held_units.length) {
    out('Units held now in this repository:');
    for (const unit of result.held_units) out(`  - ${safe(unit.key)} of ${unit.set_id}, held by ${safe(unit.holder_identity)}`);
    out();
  }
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
  const context = options.context ?? repoContext(options.cwd ?? process.cwd());
  const result = await api<ResumeResult>('GET', '/v1/work/resume', {
    query: { repository_key: context.key.key, branch: workId ? undefined : (context.branch ?? undefined), work_id: workId },
  });

  const current = currentSession(sessionFlag, options.env);
  const override = newerLocalState(result, readWatcherState(paths), context, current ? sessionKey(current) : null);

  if (json) {
    printJson({ notice: FROM_EARLIER_SESSIONS, repository_key: context.key.key, branch: context.branch, ...result, local_state: override });
    return;
  }
  renderResume(result, override);
}
