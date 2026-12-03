import { readFileSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { stderr } from 'node:process';
import { api, apiWithOldRoute } from '../api.js';
import { flag, positional, takeSwitch } from '../account-args.js';
import { invokeHint } from '../auth.js';
import { fmt, printJson, printTable } from '../format.js';
import { repoContext, repoIdentity, type RepoContext } from './git.js';
import { workPaths, type WorkPaths } from './local.js';
import { redact } from './redact.js';
import { FROM_EARLIER_SESSIONS, day, firstLine, flagged, out, safe, when, type FlaggedText } from './render.js';
import { confirmYes, type ConfirmOptions } from './prompt.js';
import { askServer, FALLBACK_LOCK_WAIT_MS, localCopy } from './resume.js';
import { findPickup } from './pickup.js';
import { todoSectionOf } from './pickup.js';
import { exit } from '../exit.js';
import { requireSession, serverSessionId } from './session.js';

/** `work`, `todo` (`owed`, its old name, still works) and `claim`. */

const SHARING_OFF = 'Your transcripts are private to you.';
const SHARING_ON = 'Your transcripts can be read and searched by the other members of this account.';

export interface CommandOptions {
  paths?: WorkPaths;
  cwd?: string;
  env?: Record<string, string | undefined>;
  context?: RepoContext;
  readStdin?: () => Promise<string>;
  confirm?: ConfirmOptions;
}

/** Every value of a repeatable `--name value` flag. */
export function takeAll(args: string[], name: string): string[] {
  const values: string[] = [];
  for (;;) {
    const value = flag(args, name);
    if (value === undefined) return values;
    values.push(value);
  }
}

export async function readAllStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString('utf8');
}

/** Text from `--file <path>` or `--stdin`; never from an argument. */
async function textInput(args: string[], options: CommandOptions): Promise<string> {
  const file = flag(args, '--file');
  const stdin = takeSwitch(args, '--stdin');
  if ((file === undefined) === !stdin) throw new Error('Invalid input: give the text with --file <path> or --stdin');
  return file !== undefined ? readFileSync(file, 'utf8') : (options.readStdin ?? readAllStdin)();
}

const noExtra = (args: string[], what: string): void => {
  if (args.length > 0) throw new Error(`Invalid input: ${what} does not take "${args[0]}"`);
};

interface WorkRow {
  id: string;
  title: FlaggedText;
  status: string;
  quiet?: boolean;
  repository_label: string;
  branch: string | null;
  last_seen_at: string;
  notes?: FlaggedText | null;
  notes_version?: number;
  notes_at?: string | null;
  state?: Record<string, unknown> | null;
  state_at?: string | null;
}

export async function cmdWork(argv: string[], options: CommandOptions = {}): Promise<void> {
  const args = [...argv];
  const json = takeSwitch(args, '--json');
  const sub = args.shift() ?? 'list';

  if (sub === 'list') {
    const status = flag(args, '--status');
    const all = takeSwitch(args, '--all');
    noExtra(args, 'work list');
    const context = options.context ?? repoIdentity(options.cwd ?? process.cwd());
    const result = await api<{ work: WorkRow[] }>('GET', '/v1/work', { query: { status, repository_key: all ? undefined : context.key.key } });
    if (json) return printJson(result);
    out(FROM_EARLIER_SESSIONS);
    printTable(
      ['id', 'status', 'title', 'repository', 'branch', 'last seen'],
      result.work.map((work) => [work.id, work.quiet ? 'quiet' : work.status, firstLine(flagged(work.title), 60), safe(work.repository_label), safe(work.branch ?? ''), day(work.last_seen_at)]),
    );
    return;
  }

  if (sub === 'board') {
    noExtra(args, 'work board');
    const board = await api<{
      goals: Array<{ outcome: FlaggedText; units_completed: number; units_total: number; units_blocked: number; units_waiting_for_person: number; sessions_working: number }>;
      repositories: Array<{ repository_label: string; work: Array<{ title: FlaggedText; private_principal: string; client: string | null; branch: string | null; changed_files: string[]; open_todos?: number; open_owed?: number }>; overlaps: Array<{ title: FlaggedText; mine: { value: string }; theirs: { value: string } }> }>;
      todos?: { person: number; agent: number; oldest: Array<{ id: string; text: FlaggedText; opened_at: string; owner_kind: string }> };
      /** @deprecated The old name of `todos`, sent by an API before the rename. */
      owed?: { person: number; agent: number; oldest: Array<{ id: string; text: FlaggedText; opened_at: string; owner_kind: string }> };
    }>('GET', '/v1/work/board');
    // The to-do list of the account: `todos`, or `owed` from an API before the rename.
    const todos = board.todos ?? board.owed ?? { person: 0, agent: 0, oldest: [] };
    if (json) return printJson(board);
    out(FROM_EARLIER_SESSIONS);
    out('\nGoals');
    for (const goal of board.goals) {
      out(`  ${firstLine(flagged(goal.outcome), 100)}: ${goal.units_completed}/${goal.units_total} units done, ${goal.units_blocked} blocked, ${goal.units_waiting_for_person} waiting for a person, ${goal.sessions_working} session${goal.sessions_working === 1 ? '' : 's'} working`);
    }
    if (board.goals.length === 0) out('  none');
    out('\nRepositories');
    for (const repository of board.repositories) {
      out(`  ${safe(repository.repository_label)}`);
      for (const work of repository.work) {
        out(`    ${firstLine(flagged(work.title), 70)} (${safe(work.private_principal)}, ${work.client ?? 'no session'}${work.branch ? `, ${safe(work.branch)}` : ''}): ${work.changed_files.length} changed, ${work.open_todos ?? work.open_owed ?? 0} to-do`);
      }
      for (const overlap of repository.overlaps) out(`    overlap: ${flagged(overlap.title)} touches ${safe(overlap.theirs.value)} against ${safe(overlap.mine.value)}`);
    }
    out(`\nTo-do: ${todos.person} for people, ${todos.agent} for agents`);
    for (const item of todos.oldest) out(`  - ${item.id} since ${day(item.opened_at)} [${item.owner_kind}]: ${firstLine(flagged(item.text), 90)}`);
    return;
  }

  if (sub === 'share') {
    const yes = takeSwitch(args, '--yes');
    const mode = args.shift() ?? 'status';
    noExtra(args, 'work share');
    if (mode !== 'status' && mode !== 'on' && mode !== 'off') throw new Error('Invalid input: work share takes status, on or off');
    let view = await api<{ share_transcripts: boolean }>('GET', '/v1/work/settings');
    if (mode === 'on' && !view.share_transcripts) {
      out('Turning this on lets the other members of this account read and search the transcripts of your sessions, in their own');
      out('sessions and in the brain. It applies to transcripts already uploaded as well as new ones. Turn it off again with `work share off`.');
      const answer = await confirmYes('Type "yes" to turn it on: ', { ...options.confirm, yes: yes || options.confirm?.yes });
      if (answer.needsTerminal) throw new Error('Nothing was changed: turning sharing on needs you to type "yes" at a terminal, or --yes.');
      if (!answer.ok) throw new Error('Nothing was changed: you did not type "yes".');
      view = await api<{ share_transcripts: boolean }>('PUT', '/v1/work/settings', { body: { share_transcripts: true } });
    } else if (mode === 'off' && view.share_transcripts) {
      view = await api<{ share_transcripts: boolean }>('PUT', '/v1/work/settings', { body: { share_transcripts: false } });
    }
    if (json) return printJson(view);
    out(view.share_transcripts ? SHARING_ON : SHARING_OFF);
    return;
  }

  const id = positional(args, 'work id');

  if (sub === 'show') {
    noExtra(args, 'work show');
    const work = await api<WorkRow>('GET', `/v1/work/${encodeURIComponent(id)}`);
    if (json) return printJson(work);
    out(FROM_EARLIER_SESSIONS);
    out(`${work.id}: ${flagged(work.title)} (${work.status}${work.quiet ? ', quiet' : ''}, ${safe(work.repository_label)}${work.branch ? `, branch ${safe(work.branch)}` : ''}), last seen ${when(work.last_seen_at)}`);
    out(work.notes ? `\nNotes (version ${work.notes_version ?? '?'}, ${when(work.notes_at)}):\n${flagged(work.notes)}` : '\nNotes: none.');
    if (work.state) out(`\nState (${when(work.state_at)}):\n${safe(JSON.stringify(work.state, null, 2))}`);
    return;
  }

  if (sub === 'note') {
    const text = await textInput(args, options);
    noExtra(args, 'work note');
    const clean = redact(text);
    if (clean !== text) stderr.write('warning: text shaped like a credential was cut out of the notes before they were sent.\n');
    const result = await api<{ version: number }>('PUT', `/v1/work/${encodeURIComponent(id)}/notes`, { body: { notes: clean } });
    if (json) return printJson(result);
    out(`Notes saved as version ${result.version}.`);
    return;
  }

  if (sub === 'close') {
    const reason = flag(args, '--reason');
    noExtra(args, 'work close');
    await api('POST', `/v1/work/${encodeURIComponent(id)}/close`, { body: reason ? { reason: redact(reason) } : {} });
    out(`Closed ${id}.`);
    return;
  }

  throw new Error(`Invalid input: work takes list, show <id>, note <id>, close <id>, board or share [status|on|off] (try \`${invokeHint('work --help')}\`)`);
}

interface TodoRow {
  id: string;
  text: FlaggedText;
  owner_kind: string;
  owner_member: string | null;
  work_id: string | null;
  opened_at: string;
  closed_at: string | null;
  source: string;
}

/** Whom a to-do item is for, in words. */
const forWhom = (item: Pick<TodoRow, 'owner_kind' | 'owner_member'>): string =>
  item.owner_kind === 'person' ? `a person${item.owner_member ? ` ${item.owner_member}` : ''}` : 'an agent';

/** `todo list|open|close`. `owed`, the command's old name, runs the same code, and `add` is the old word for `open`. */
export async function cmdTodo(argv: string[], options: CommandOptions = {}): Promise<void> {
  const args = [...argv];
  const json = takeSwitch(args, '--json');
  const sub = args[0] && !args[0].startsWith('--') ? (args.shift() as string) : 'list';

  if (sub === 'list') {
    const all = takeSwitch(args, '--all');
    noExtra(args, 'todo list');
    const paths = options.paths ?? workPaths();
    const cwd = options.cwd ?? process.cwd();
    const answer = await askServer<{ todos?: TodoRow[]; owed?: TodoRow[] }>('GET', '/v1/work/todos', { state: all ? 'all' : 'open' }, '/v1/work/owed', findPickup(paths, cwd) ? { lockTimeoutMs: FALLBACK_LOCK_WAIT_MS } : {});
    if (!answer.ok) {
      const copy = localCopy(paths, cwd, answer);
      if (!copy) return exit(1);
      const section = todoSectionOf(copy.text);
      if (json) return printJson({ fallback: true, kind: answer.kind, reason: answer.reason, written_at: copy.written_at, todos: section });
      out(`${copy.head}${all ? ' Only open items are kept locally; closed ones need STACK.' : ''}\n\n${FROM_EARLIER_SESSIONS}\n${section ?? 'The to-do list is empty.'}`);
      return;
    }
    const result = answer.value;
    if (json) return printJson(result);
    out(FROM_EARLIER_SESSIONS);
    printTable(
      ['id', 'for', 'since', 'state', 'text'],
      (result.todos ?? result.owed ?? []).map((item) => [item.id, forWhom(item), day(item.opened_at), item.closed_at ? `closed ${day(item.closed_at)}` : fmt.warn('open'), firstLine(flagged(item.text), 80)]),
    );
    return;
  }

  if (sub === 'open' || sub === 'add') {
    const text = positional(args, 'text');
    const owner = flag(args, '--owner');
    const workId = flag(args, '--work');
    noExtra(args, 'todo open');
    if (owner !== 'person' && owner !== 'agent') throw new Error('Invalid input: --owner person|agent is required (whom the item is for)');
    const context = options.context ?? repoIdentity(options.cwd ?? process.cwd());
    const body = { text: redact(text), owner_kind: owner, ...(workId ? { work_id: workId } : { repository_key: context.key.key, folder_label: redact(context.key.label).slice(0, 200) }), source: 'session' };
    const item = await apiWithOldRoute<TodoRow>('POST', '/v1/work/todos', '/v1/work/owed', { body });
    if (json) return printJson(item);
    out(`Opened to-do item ${item.id}, for ${forWhom({ owner_kind: owner, owner_member: null })}. Only a close with a reason ends it.`);
    return;
  }

  if (sub === 'close') {
    const id = positional(args, 'to-do id');
    const reason = flag(args, '--reason');
    noExtra(args, 'todo close');
    if (!reason?.trim()) throw new Error('Invalid input: --reason <text> is required; only a close with a reason ends a to-do item');
    await apiWithOldRoute('POST', `/v1/work/todos/${encodeURIComponent(id)}/close`, `/v1/work/owed/${encodeURIComponent(id)}/close`, { body: { reason: redact(reason) } });
    out(`Closed to-do item ${id}.`);
    return;
  }

  throw new Error('Invalid input: todo takes list, open <text> --owner person|agent, or close <id> --reason <text>');
}

/** A path or glob as the repository sees it: relative to its top folder, written with "/". */
export function repositoryRelative(value: string, cwd: string, topLevel: string | null): string {
  if (!topLevel) return value.replaceAll('\\', '/');
  const absolute = isAbsolute(value) ? value : resolve(cwd, value);
  const rel = relative(topLevel, absolute).replaceAll('\\', '/');
  if (rel.startsWith('..') || isAbsolute(rel)) throw new Error(`Invalid input: "${value}" is outside the repository`);
  return rel === '' ? '.' : rel;
}

interface Overlap {
  work_id: string;
  title: FlaggedText;
  private_principal: string;
  client: string;
  started_at: string;
  mine: { kind: string; value: string };
  theirs: { kind: string; value: string };
}

export function printOverlaps(overlaps: Overlap[]): void {
  for (const overlap of overlaps) {
    out(`${fmt.warn('warning')}: ${safe(overlap.mine.kind)} ${safe(overlap.mine.value)} meets ${safe(overlap.theirs.kind)} ${safe(overlap.theirs.value)} in ${overlap.work_id} ("${firstLine(flagged(overlap.title), 70)}"), ${safe(overlap.private_principal)} in ${overlap.client}, started ${when(overlap.started_at)}.`);
  }
  if (overlaps.length) out('This is a warning, not a refusal; talk to them before you both edit it.');
}

export async function cmdClaim(argv: string[], options: CommandOptions = {}): Promise<void> {
  const args = [...argv];
  const json = takeSwitch(args, '--json');
  const sessionFlag = flag(args, '--session');
  const context = options.context ?? repoContext(options.cwd ?? process.cwd());
  const paths = options.paths ?? workPaths();
  const cwd = options.cwd ?? process.cwd();

  if (args[0] === 'release') {
    args.shift();
    noExtra(args, 'claim release');
    const session = requireSession(sessionFlag, options.env);
    const sessionId = await serverSessionId(paths, session, context);
    await api('POST', '/v1/work/claims/release', { body: { session_id: sessionId } });
    out('Released every area this session declared.');
    return;
  }

  const packages = takeAll(args, '--package');
  const migrations = takeAll(args, '--migration');
  const areas = [
    ...args.filter((arg) => !arg.startsWith('--')).map((value) => ({ kind: 'path', value: repositoryRelative(value, cwd, context.topLevel) })),
    ...packages.map((value) => ({ kind: 'package', value })),
    ...migrations.map((value) => ({ kind: 'migration', value })),
  ];
  if (areas.length === 0) throw new Error(`Invalid input: name what you are about to touch: paths or globs, --package <name> or --migration <slot> (\`${invokeHint('claim --help')}\`)`);
  const session = requireSession(sessionFlag, options.env);
  const sessionId = await serverSessionId(paths, session, context);
  const result = await api<{ claims: number; overlaps: Overlap[] }>('POST', '/v1/work/claims', { body: { session_id: sessionId, areas } });
  if (json) return printJson(result);
  out(`Declared ${areas.length} area${areas.length === 1 ? '' : 's'}; this session holds ${result.claims}.`);
  printOverlaps(result.overlaps);
}
