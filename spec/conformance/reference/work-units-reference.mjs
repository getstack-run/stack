// A reference implementation of the pure rules of the work-units specification (spec/work-units/SPEC.md), written from
// the specification with nothing but the standard library. The `work-units` suite runs against it in CI. Start an
// implementation of your own from it.

import { createHash } from 'node:crypto';

const sha256Hex = (text) => createHash('sha256').update(text, 'utf8').digest('hex');
const compareCodeUnits = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// ─── Limits (section 10) ─────────────────────────────────────────────

const LIMITS = { title: 200, outcome: 1000, units: 200, key: 40, task: 4000, paths: 50, path: 500, check: 2000 };
const KEY_PATTERN = /^[A-Za-z0-9._-]+$/;

// ─── The check hash (section 5.2) ────────────────────────────────────

export function checkHash(command) {
  return sha256Hex(command.replace(/[ \t\n\r\v\f]+$/, ''));
}

// ─── The validator (section 4) ───────────────────────────────────────

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

function pathProblem(path) {
  if (path.length < 1 || path.length > LIMITS.path) return true;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(path)) return true;
  if (path.includes('\\')) return true;
  if (path.startsWith('/')) return true;
  if (/^[A-Za-z]:/.test(path)) return true;
  return path.split('/').includes('..');
}

function hasCycle(units) {
  const edges = new Map(units.map((unit) => [unit.key, unit.waits_for.filter((key) => key !== unit.key)]));
  const state = new Map();
  const visit = (key) => {
    state.set(key, 1);
    for (const next of edges.get(key) ?? []) {
      if (!edges.has(next)) continue;
      if (state.get(next) === 1) return true;
      if (!state.has(next) && visit(next)) return true;
    }
    state.set(key, 2);
    return false;
  };
  return units.some((unit) => !state.has(unit.key) && visit(unit.key));
}

/**
 * @returns {{ valid: true, document: object } | { valid: false, reasons: string[] }}
 * `document` is the set as it is stored: title and outcome trimmed, the members a unit may leave out filled in.
 */
export function validateUnitSet(input) {
  const reasons = new Set();
  const refuse = (reason) => reasons.add(reason);
  if (!isObject(input)) return { valid: false, reasons: ['shape'] };
  const TOP = new Set(['title', 'outcome', 'units']);
  if (Object.keys(input).some((member) => !TOP.has(member))) refuse('shape');
  if (typeof input.title !== 'string' || typeof input.outcome !== 'string' || !Array.isArray(input.units)) {
    refuse('shape');
    return { valid: false, reasons: [...reasons] };
  }
  const title = input.title.trim();
  const outcome = input.outcome.trim();
  if (title.length < 1 || title.length > LIMITS.title) refuse('title');
  if (outcome.length < 1 || outcome.length > LIMITS.outcome) refuse('outcome');

  const UNIT = new Set(['key', 'task', 'paths', 'waits_for', 'check', 'proves_goal']);
  const units = [];
  for (const raw of input.units) {
    if (!isObject(raw) || Object.keys(raw).some((member) => !UNIT.has(member))) {
      refuse('shape');
      continue;
    }
    const unit = { key: raw.key, task: raw.task, paths: raw.paths ?? [], waits_for: raw.waits_for ?? [], check: raw.check ?? null, proves_goal: raw.proves_goal ?? false };
    const listOfStrings = (value) => Array.isArray(value) && value.every((item) => typeof item === 'string');
    if (typeof unit.key !== 'string' || typeof unit.task !== 'string' || !listOfStrings(unit.paths) || !listOfStrings(unit.waits_for) ||
        (unit.check !== null && typeof unit.check !== 'string') || typeof unit.proves_goal !== 'boolean') {
      refuse('shape');
      continue;
    }
    units.push(unit);
  }
  if (reasons.has('shape')) return { valid: false, reasons: [...reasons] };

  if (units.length > LIMITS.units) refuse('units_count');
  const keys = new Set();
  const seen = new Set();
  for (const unit of units) {
    if (unit.key.length < 1 || unit.key.length > LIMITS.key || !KEY_PATTERN.test(unit.key)) refuse('unit_key');
    if (seen.has(unit.key)) refuse('unit_key_duplicate');
    seen.add(unit.key);
    keys.add(unit.key);
  }
  let goals = 0;
  for (const unit of units) {
    if (unit.task.trim().length < 1 || unit.task.length > LIMITS.task) refuse('unit_task');
    if (unit.paths.length > LIMITS.paths) refuse('unit_paths_count');
    if (unit.paths.some(pathProblem)) refuse('unit_path');
    for (const waited of unit.waits_for) {
      if (waited === unit.key) refuse('unit_waits_for_self');
      else if (!keys.has(waited)) refuse('unit_waits_for_unknown');
    }
    if (new Set(unit.waits_for).size !== unit.waits_for.length) refuse('unit_waits_for_duplicate');
    if (unit.check !== null) {
      if (unit.check.trim().length < 1 || unit.check.length > LIMITS.check) refuse('unit_check');
      else if (/[\r\n]/.test(unit.check.replace(/[\r\n]+$/, ''))) refuse('unit_check_multiline');
    }
    if (unit.proves_goal) goals += 1;
  }
  if (units.length > 0) {
    if (goals === 0) refuse('goal_missing');
    if (goals > 1) refuse('goal_multiple');
  }
  if (hasCycle(units)) refuse('cycle');
  if (reasons.size > 0) return { valid: false, reasons: [...reasons] };
  return { valid: true, document: { title, outcome, units } };
}

// ─── The canonical form and the set hash (section 5.1) ───────────────

export function canonicalUnitSet(set) {
  const units = [...set.units]
    .sort((a, b) => compareCodeUnits(a.key, b.key))
    .map((unit) => ({
      key: unit.key,
      task: unit.task,
      paths: [...(unit.paths ?? [])],
      waits_for: [...(unit.waits_for ?? [])].sort(compareCodeUnits),
      check: unit.check ?? null,
      proves_goal: unit.proves_goal === true,
    }));
  return JSON.stringify({ title: set.title, outcome: set.outcome, units });
}

export function unitSetHash(set) {
  return sha256Hex(canonicalUnitSet(set));
}

// ─── The acceptance record (section 9.4) ─────────────────────────────

export function acceptancePayloadHash(facts) {
  return sha256Hex(
    JSON.stringify({
      check_hash: facts.check_hash ?? null,
      commit: facts.commit ?? null,
      output_hash: facts.output_hash ?? null,
      set_hash: facts.set_hash,
      unit_id: facts.unit_id,
    }),
  );
}

// ─── Repository keys (appendix A) ────────────────────────────────────

const DEFAULT_PORTS = { 'https:': '443', 'http:': '80', 'ssh:': '22', 'git:': '9418' };

export function repositoryKey(locator) {
  const text = locator.trim();
  if (text === '') throw new Error('the locator is empty');
  let host;
  let path;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    const url = new URL(text);
    if (url.hostname === '') throw new Error('the locator names no host');
    const port = url.port !== '' && url.port !== DEFAULT_PORTS[url.protocol] ? `:${url.port}` : '';
    host = `${url.hostname}${port}`;
    path = url.pathname;
  } else {
    const scp = /^(?:[^@/\s]+@)?([^:/\s]+):(.*)$/.exec(text);
    if (scp === null) throw new Error('the locator is neither a URL nor an scp-style address');
    host = scp[1];
    path = scp[2];
  }
  let clean = path.replace(/\/+/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  clean = clean.replace(/\.git$/i, '').replace(/\/+$/, '');
  host = host.toLowerCase();
  clean = clean.toLowerCase();
  if (host === '') throw new Error('the locator names no host');
  if (clean === '') throw new Error('the locator names no repository path');
  return { key: `sha256:${sha256Hex(`${host}/${clean}`)}`, label: clean };
}

export function folderKey(name) {
  const trimmed = name.trim();
  if (trimmed === '') throw new Error('the folder has no name');
  return { key: `folder:${trimmed.toLowerCase()}`, label: trimmed };
}

// ─── Areas (appendix B) ──────────────────────────────────────────────

function prefixSegments(value) {
  let normal = value.replace(/\\/g, '/');
  while (normal.startsWith('./')) normal = normal.slice(2);
  normal = normal.replace(/\/+/g, '/');
  const wildcard = normal.search(/[*?[{]/);
  const literal = wildcard === -1 ? normal : normal.slice(0, wildcard);
  const segments = literal.split('/');
  if (wildcard !== -1) segments.pop();
  return segments.filter((segment) => segment !== '');
}

export function areasOverlap(a, b) {
  if (a.kind !== b.kind) return false;
  if (a.kind !== 'path') return a.value === b.value;
  const left = prefixSegments(a.value);
  const right = prefixSegments(b.value);
  for (let i = 0; i < Math.min(left.length, right.length); i += 1) if (left[i] !== right[i]) return false;
  return true;
}

// ─── Leases, blocking and handing out (sections 2, 6 and 7) ──────────

const millis = (value) => new Date(value).getTime();

export function leaseIsLive(renewTime, durationSeconds, now) {
  if (renewTime === null || renewTime === undefined) return false;
  const renewed = millis(renewTime);
  if (Number.isNaN(renewed)) return false;
  return renewed + durationSeconds * 1000 > millis(now);
}

export function unitIsBlocked(unit, unitsByKey) {
  return unit.waits_for.some((key) => unitsByKey.get(key)?.state !== 'completed');
}

/**
 * @param {{ set_status: string, units: Array<{ key: string, state: string, signed: boolean, waits_for: string[], holder: string | null, renew_time: string | null, lease_duration_seconds: number, parent: string | null, check: string | null }>, session: string, now: string }} input
 */
export function nextUnit({ set_status: setStatus, units, session, now }) {
  if (setStatus === 'draft') return { status: 'not_signed' };
  if (setStatus === 'completed') return { status: 'done' };
  // A lease that lapsed is settled when the set is asked about: the unit is open again.
  const settled = units.map((unit) =>
    unit.state === 'working' && unit.holder !== null && !leaseIsLive(unit.renew_time, unit.lease_duration_seconds, now)
      ? { ...unit, state: 'open', holder: null, renew_time: null }
      : unit,
  );
  const live = (unit) => unit.state === 'working' && unit.holder !== null;
  const own = settled.find((unit) => live(unit) && unit.holder === session);
  if (own) return { status: 'unit', key: own.key };
  const byKey = new Map(settled.map((unit) => [unit.key, unit]));
  const next = settled.find((unit) => unit.state === 'open' && unit.signed && !unitIsBlocked(unit, byKey));
  if (next) return { status: 'unit', key: next.key };

  const parents = new Set(settled.map((unit) => unit.parent).filter((key) => key !== null));
  const remaining = settled.filter((unit) => (!parents.has(unit.key) || unit.check !== null) && unit.state !== 'completed' && unit.state !== 'cancelled');
  if (remaining.length === 0) return { status: 'done' };
  const waiting = remaining.filter((unit) => unit.state === 'input_required' || (unit.state === 'open' && !unit.signed)).length;
  const blocked = remaining.filter((unit) => unit.state === 'open' && unit.signed && unitIsBlocked(unit, byKey)).length;
  const held = remaining.filter((unit) => unit.state === 'working').length;
  if (held > 0) return { status: 'held', count: held };
  if (waiting > 0) return { status: 'waiting_for_person', count: waiting };
  if (blocked > 0) return { status: 'blocked', count: blocked };
  return { status: 'held', count: remaining.length };
}
