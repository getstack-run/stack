import { readFileSync } from 'node:fs';
import { api, ApiRequestError, requestApi } from '../api.js';
import { flag, positional, takeSwitch } from '../account-args.js';
import { invokeHint } from '../auth.js';
import { exit } from '../exit.js';
import { printJson, printTable } from '../format.js';
import { cmdWork, type CommandOptions } from './cli.js';
import { repoContext } from './git.js';
import { handInUnit, JudgeRefusal, type UnitForJudge } from './judge.js';
import { workPaths } from './local.js';
import { parsePlanTemplate } from './plan-template.js';
import { confirmYes, type ConfirmOptions } from './prompt.js';
import { redact } from './redact.js';
import { FROM_EARLIER_SESSIONS, firstLine, flagged, out, safe, when, type FlaggedText } from './render.js';
import { unitSetHash, checkHash } from './repository.js';
import { requireSession, serverSessionId } from './session.js';
import { readBeads } from './imports/beads.js';
import type { DraftUnit } from './types.js';

/** `units`: plans cut into units, handed out one at a time, judged by a check. */

interface UnitView {
  id: string;
  set_id: string;
  key: string;
  task: FlaggedText;
  paths: string[];
  waits_for: string[];
  check: string | null;
  check_sha256: string | null;
  proves_goal: boolean;
  state: string;
  signed: boolean;
  blocked: boolean;
  holder_identity: string | null;
  lease_live: boolean;
}

interface SetView {
  id: string;
  repository_key: string;
  title: FlaggedText;
  outcome: FlaggedText;
  source: string;
  status: string;
  set_hash: string | null;
  signed_by: string | null;
  units?: UnitView[];
}

export interface UnitsOptions extends CommandOptions {
  confirm?: ConfirmOptions;
  judgeTimeoutMs?: number;
}

const draftLine = (unit: DraftUnit): string =>
  `  ${unit.key}${unit.proves_goal ? ' (proves the goal)' : ''}: ${firstLine(unit.task, 90)}\n      check: ${unit.check ?? 'none, a person will accept it'}${unit.paths.length ? `\n      paths: ${unit.paths.join(', ')}` : ''}${unit.waits_for.length ? `\n      waits for: ${unit.waits_for.join(', ')}` : ''}`;

function readPathsFile(path: string): Record<string, string[]> {
  const value: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid input: --paths-file must hold a JSON object of unit key to a list of paths');
  const paths: Record<string, string[]> = {};
  for (const [key, list] of Object.entries(value)) {
    if (!Array.isArray(list) || list.some((item) => typeof item !== 'string')) throw new Error(`Invalid input: --paths-file: "${key}" must be a list of paths`);
    paths[key] = list as string[];
  }
  return paths;
}

const unsignedNote = 'A person has to sign the set before any unit is handed out. An agent cannot sign: run `units sign <set-id>` in a terminal.';

async function fetchSet(id: string): Promise<SetView> {
  return api<SetView>('GET', `/v1/work/unit-sets/${encodeURIComponent(id)}`);
}

/**
 * The unit with this id. `GET /v1/work/units/:id` answers it; only when that route says 404 (an API without it, or a set
 * named with --set) are the account's sets scanned for it.
 */
export async function findUnit(unitId: string, setId?: string): Promise<UnitView> {
  if (!setId) {
    try {
      const answer = await requestApi<UnitView | { unit: UnitView }>('GET', `/v1/work/units/${encodeURIComponent(unitId)}`);
      return 'unit' in answer ? answer.unit : answer;
    } catch (error) {
      if (!(error instanceof ApiRequestError) || error.status !== 404) throw error;
    }
  }
  const ids = setId ? [setId] : (await api<{ sets: Array<{ id: string }> }>('GET', '/v1/work/unit-sets', { query: { limit: 200 } })).sets.map((set) => set.id);
  for (const id of ids) {
    const unit = (await fetchSet(id)).units?.find((candidate) => candidate.id === unitId);
    if (unit) return unit;
  }
  throw new Error(`Invalid input: no unit ${unitId} was found${setId ? ` in ${setId}` : ''}. Name its set with --set <set-id>.`);
}

function showUnitForSigning(unit: UnitView): void {
  out(`\n${safe(unit.key)}${unit.proves_goal ? '  (proves the goal)' : ''}`);
  out(`  task:  ${firstLine(flagged(unit.task), 200)}`);
  if (unit.paths.length) out(`  paths: ${unit.paths.map(safe).join(', ')}`);
  if (unit.waits_for.length) out(`  waits for: ${unit.waits_for.map(safe).join(', ')}`);
  if (unit.check === null) out('  check: none. A person will have to accept this unit by hand.');
  else out(`  CHECK COMMAND (runs on a machine, in a clean checkout):\n    ${safe(unit.check)}\n    sha256 ${checkHash(unit.check)}`);
}

export async function cmdUnits(argv: string[], options: UnitsOptions = {}): Promise<void> {
  const args = [...argv];
  const json = takeSwitch(args, '--json');
  const sub = args.shift();
  const paths = options.paths ?? workPaths();
  const cwd = options.cwd ?? process.cwd();

  if (sub === 'board') return cmdWork(['board', ...(json ? ['--json'] : [])], options);

  if (sub === 'from-plan') {
    const file = positional(args, 'plan file');
    const pathsFile = flag(args, '--paths-file');
    const draft = parsePlanTemplate(readFileSync(file, 'utf8'));
    if (pathsFile) {
      const byKey = readPathsFile(pathsFile);
      for (const key of Object.keys(byKey)) if (!draft.units.some((unit) => unit.key === key)) draft.warnings.push(`--paths-file names "${key}", which is no unit of the plan.`);
      for (const unit of draft.units) unit.paths = byKey[unit.key] ?? unit.paths;
    }
    out(`Draft set: ${draft.title || '(no title)'}\nOutcome: ${draft.outcome || '(none)'}\n\nUnits:`);
    for (const unit of draft.units) out(draftLine(unit));
    if (draft.warnings.length) out(`\nWarnings:\n${draft.warnings.map((warning) => `  - ${warning}`).join('\n')}`);
    if (!draft.title || !draft.outcome || draft.units.length === 0) throw new Error('The plan has no title, no outcome or no units, so no draft was sent. Fix the plan and run this again.');
    const context = options.context ?? repoContext(cwd);
    const created = await api<SetView>('POST', '/v1/work/unit-sets', {
      body: { repository_key: context.key.key, source: 'plan', set: { title: redact(draft.title), outcome: redact(draft.outcome), units: draft.units.map((unit) => ({ ...unit, task: redact(unit.task) })) } },
    });
    if (json) return printJson(created);
    out(`\nSent as a draft: ${created.id}. ${unsignedNote}`);
    return;
  }

  if (sub === 'sign') {
    const id = positional(args, 'set id or unit id');
    const yes = takeSwitch(args, '--yes');
    const confirm: ConfirmOptions = { ...options.confirm, yes: yes || options.confirm?.yes };
    out('Signing is a person\'s act: an agent cannot sign. Read each unit and its check below.');
    if (id.startsWith('wun_')) {
      const unit = await findUnit(id, flag(args, '--set'));
      showUnitForSigning(unit);
      const answer = await confirmYes('\nType "yes" to sign this unit and its check: ', confirm);
      if (answer.needsTerminal) throw new Error('Signing needs a person at a terminal. Run it there, or pass --yes if you are that person.');
      if (!answer.ok) throw new Error('Not signed.');
      await api('POST', `/v1/work/units/${encodeURIComponent(id)}/sign`, { body: unit.check_sha256 ? { check_sha256: unit.check_sha256 } : {} });
      out(`Signed ${id}.`);
      return;
    }
    const set = await fetchSet(id);
    const units = set.units ?? [];
    if (set.title.text === null || set.outcome.text === null || units.some((unit) => unit.task.text === null)) throw new Error('Part of the set was withheld from you, so its hash cannot be checked. It was not signed.');
    out(`\nSet ${set.id}: ${flagged(set.title)}\nOutcome: ${flagged(set.outcome)}\nStatus: ${set.status}`);
    for (const unit of units) showUnitForSigning(unit);
    const withoutCheck = units.filter((unit) => unit.check === null).length;
    if (withoutCheck) out(`\n${withoutCheck} unit${withoutCheck === 1 ? ' has' : 's have'} no check: a person accepts ${withoutCheck === 1 ? 'it' : 'them'} by hand.`);
    const hash = unitSetHash({
      title: set.title.text,
      outcome: set.outcome.text,
      units: units.map((unit) => ({ key: unit.key, task: unit.task.text as string, paths: unit.paths, waits_for: unit.waits_for, check: unit.check, proves_goal: unit.proves_goal })),
    });
    const answer = await confirmYes('\nType "yes" to sign this set, every check in it included: ', confirm);
    if (answer.needsTerminal) throw new Error('Signing needs a person at a terminal. Run it there, or pass --yes if you are that person.');
    if (!answer.ok) throw new Error('Not signed.');
    await api('POST', `/v1/work/unit-sets/${encodeURIComponent(id)}/sign`, { body: { set_hash: hash } });
    out(`Signed ${id}.`);
    return;
  }

  if (sub === 'list') {
    const status = flag(args, '--status');
    const all = takeSwitch(args, '--all');
    const context = options.context ?? repoContext(cwd);
    const result = await api<{ sets: SetView[] }>('GET', '/v1/work/unit-sets', { query: { status, repository_key: all ? undefined : context.key.key } });
    if (json) return printJson(result);
    out(FROM_EARLIER_SESSIONS);
    printTable(['id', 'status', 'source', 'title'], result.sets.map((set) => [set.id, set.status, set.source, firstLine(flagged(set.title), 70)]));
    return;
  }

  if (sub === 'show') {
    const set = await fetchSet(positional(args, 'set id'));
    if (json) return printJson(set);
    out(FROM_EARLIER_SESSIONS);
    out(`${set.id}: ${flagged(set.title)} (${set.status}${set.signed_by ? `, signed by ${safe(set.signed_by)}` : ', not signed'})\nOutcome: ${flagged(set.outcome)}`);
    printTable(
      ['unit id', 'key', 'state', 'signed', 'blocked', 'held by', 'check'],
      (set.units ?? []).map((unit) => [unit.id, unit.key, unit.state, unit.signed ? 'yes' : 'no', unit.blocked ? 'yes' : '', unit.lease_live ? safe(unit.holder_identity ?? '') : '', unit.check ? 'yes' : 'no']),
    );
    return;
  }

  const context = options.context ?? repoContext(cwd);

  if (sub === 'next') {
    const id = positional(args, 'set id');
    const session = requireSession(flag(args, '--session'), options.env);
    const sessionId = await serverSessionId(paths, session, context);
    const result = await api<{
      status: string;
      unit?: UnitView;
      earlier_attempts?: Array<{ outcome: string | null; reason: FlaggedText | null; started_at: string }>;
      blocked?: number;
      held?: number;
      available_after?: string;
      input_required?: number;
    }>('POST', `/v1/work/unit-sets/${encodeURIComponent(id)}/next`, { body: { session_id: sessionId } });
    if (json) return printJson(result);
    if (result.status !== 'unit' || !result.unit) {
      out(
        {
          blocked: `Nothing to take: ${result.blocked} unit(s) wait for units that are not done.`,
          held: result.available_after
            ? `Nothing to take: ${result.held} unit(s) are held by other sessions or wait after a release; the first may be taken again at ${result.available_after}.`
            : `Nothing to take: ${result.held} unit(s) are held by other sessions.`,
          waiting_for_person: `Nothing to take: ${result.input_required} unit(s) wait for a person to accept them.`,
          done: 'Every unit of the set is done.',
          not_signed: `The set is not signed. ${unsignedNote}`,
        }[result.status] ?? `Nothing to take (${result.status}).`,
      );
      return;
    }
    const unit = result.unit;
    out(FROM_EARLIER_SESSIONS);
    out(`Unit ${unit.id} (${safe(unit.key)}), yours for 20 minutes from each state write:\n\n${flagged(unit.task)}\n`);
    if (unit.paths.length) out(`Paths: ${unit.paths.map(safe).join(', ')}`);
    out(unit.check ? `Check (a person hands the unit in with \`${invokeHint('units hand-in')} ${unit.id}\`): ${safe(unit.check)}\nCheck hash: ${unit.check_sha256}` : 'No check: hand it in and a person will accept it.');
    for (const attempt of result.earlier_attempts ?? []) out(`Earlier attempt (${when(attempt.started_at)}): ${attempt.outcome ?? 'open'}${attempt.reason ? `: ${flagged(attempt.reason)}` : ''}`);
    return;
  }

  if (sub === 'release') {
    const id = positional(args, 'unit id');
    const reason = flag(args, '--reason');
    if (!reason?.trim()) throw new Error('Invalid input: --reason <text> is required');
    const session = requireSession(flag(args, '--session'), options.env);
    const sessionId = await serverSessionId(paths, session, context);
    await api('POST', `/v1/work/units/${encodeURIComponent(id)}/release`, { body: { session_id: sessionId, reason: redact(reason) } });
    out(`Released ${id}.`);
    return;
  }

  if (sub === 'split') {
    const id = positional(args, 'unit id');
    const file = flag(args, '--file');
    if (!file) throw new Error('Invalid input: --file <json> is required: a list of two to four units, or {"children": [...]}');
    const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
    const children = Array.isArray(parsed) ? parsed : (parsed as { children?: unknown }).children;
    if (!Array.isArray(children)) throw new Error('Invalid input: --file must hold a list of units, or {"children": [...]}');
    const session = requireSession(flag(args, '--session'), options.env);
    const sessionId = await serverSessionId(paths, session, context);
    const result = await api('POST', `/v1/work/units/${encodeURIComponent(id)}/split`, { body: { session_id: sessionId, children } });
    return printJson(result);
  }

  if (sub === 'accept') {
    const id = positional(args, 'unit id');
    const notes = flag(args, '--notes');
    await api('POST', `/v1/work/units/${encodeURIComponent(id)}/accept`, { body: notes ? { notes: redact(notes) } : {} });
    out(`Accepted ${id}.`);
    return;
  }

  if (sub === 'send-back') {
    const id = positional(args, 'unit id');
    const reason = flag(args, '--reason');
    if (!reason?.trim()) throw new Error('Invalid input: --reason <text> is required');
    await api('POST', `/v1/work/units/${encodeURIComponent(id)}/send-back`, { body: { reason: redact(reason) } });
    out(`Sent ${id} back.`);
    return;
  }

  if (sub === 'take-over') {
    const id = positional(args, 'unit id');
    const reason = flag(args, '--reason');
    if (!reason?.trim()) throw new Error('Invalid input: --reason <text> is required');
    const session = requireSession(flag(args, '--session'), options.env);
    const sessionId = await serverSessionId(paths, session, context);
    await api('POST', `/v1/work/units/${encodeURIComponent(id)}/take-over`, { body: { session_id: sessionId, reason: redact(reason) } });
    out(`${id} now belongs to this session.`);
    return;
  }

  if (sub === 'hand-in') {
    const id = positional(args, 'unit id');
    const commit = flag(args, '--commit');
    const setId = flag(args, '--set');
    const sessionFlag = flag(args, '--session');
    const unit = await findUnit(id, setId);
    // The person's CLI hands in as the holder: the named session, or the one that holds the unit.
    let sessionId: string;
    if (sessionFlag || (!unit.holder_identity?.startsWith('wsn_'))) {
      const session = requireSession(sessionFlag, options.env);
      sessionId = await serverSessionId(paths, session, context);
    } else {
      sessionId = unit.holder_identity;
    }
    try {
      const code = await handInUnit(unit as UnitForJudge, {
        paths,
        cwd,
        sessionId,
        ...(commit ? { commit } : {}),
        ...(options.confirm ? { confirm: options.confirm } : {}),
        ...(options.judgeTimeoutMs ? { timeoutMs: options.judgeTimeoutMs } : {}),
        ...(options.env ? { env: options.env } : {}),
      });
      if (code !== 0) exit(code);
    } catch (error) {
      if (error instanceof JudgeRefusal) {
        process.stderr.write(`${error.message}\n`);
        exit(1);
      }
      throw error;
    }
    return;
  }

  throw new Error('Invalid input: units takes from-plan, sign, list, show, next, release, split, accept, send-back, take-over, hand-in or board');
}

/** `import beads <repo-folder>`: Beads tasks as a draft set, which a person signs. */
export async function importBeads(args: string[], options: UnitsOptions = {}): Promise<void> {
  const folder = positional(args, 'repository folder');
  const provesGoal = flag(args, '--proves-goal');
  const outcome = flag(args, '--outcome');
  const title = flag(args, '--title');
  const draft = readBeads(folder, title ? { title } : {});
  out(`Draft set: ${draft.title}\n\nUnits (${draft.units.length}). Beads tasks carry no checks: a person accepts each by hand, and the set needs exactly one unit marked as proving the goal.`);
  for (const unit of draft.units) out(draftLine(unit));
  const closed = draft.units.filter((unit) => unit.state === 'completed').length;
  if (closed) out(`\n${closed} unit(s) are closed in Beads; they are sent open, and a person accepts them.`);
  if (draft.warnings.length) out(`\nWarnings:\n${draft.warnings.map((warning) => `  - ${warning}`).join('\n')}`);
  const missing: string[] = [];
  if (!provesGoal || !draft.units.some((unit) => unit.key === provesGoal)) missing.push('--proves-goal <unit key>, the one unit that proves the goal');
  if (!outcome) missing.push('--outcome <one sentence>');
  if (missing.length) throw new Error(`Nothing was sent. Add ${missing.join(' and ')}.`);
  const context = options.context ?? repoContext(options.cwd ?? process.cwd());
  const units = draft.units.map((unit) => ({ key: unit.key, task: redact(unit.task), paths: unit.paths, waits_for: unit.waits_for, check: null, proves_goal: unit.key === provesGoal }));
  const created = await api<{ id: string }>('POST', '/v1/work/unit-sets', { body: { repository_key: context.key.key, source: 'beads', set: { title: redact(draft.title), outcome: redact(outcome as string), units } } });
  out(`\nSent as a draft: ${created.id}. ${unsignedNote}`);
}
