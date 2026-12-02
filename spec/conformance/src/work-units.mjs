// Conformance suite for the pure rules of the work-units specification (spec/work-units/SPEC.md): the validator of a set
// of units, its canonical form and hash, the check hash, the acceptance record's hash, the repository key, claim area
// overlap, lease liveness, the derivation of "blocked" and the choice of the next unit. You give the suite your
// implementation of the rules as functions; it judges them against the published vectors (fixtures/work-units, a copy of
// spec/work-units/vectors that `scripts/build-work-units-vectors.mjs --check` keeps identical). A function you do not
// give is reported as skipped.
//
//   validateUnitSet(document)               -> { valid: true } | { valid: false, reasons: string[] }
//   canonicalUnitSet(document)              -> string
//   unitSetHash(document)                   -> hex SHA-256
//   checkHash(command)                      -> hex SHA-256
//   acceptancePayloadHash(facts)            -> hex SHA-256    facts: { unit_id, set_hash, commit, check_hash, output_hash }
//   repositoryKey(locator)                  -> { key, label }  or throws
//   folderKey(name)                         -> { key, label }  or throws
//   areasOverlap(a, b)                      -> boolean
//   leaseIsLive(renewTime, durationSeconds, now) -> boolean
//   unitIsBlocked(unit, unitsByKey)         -> boolean        unitsByKey: Map of key -> { state }
//   nextUnit({ set_status, units, session, now }) -> { status, key?, count? }

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assert, assertEqual, runChecks, skip } from './harness.mjs';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'work-units');

/** The vectors of the specification, from `dir` (default: the kit's own copy). */
export function loadWorkUnitVectors(dir = FIXTURES) {
  const read = (name) => JSON.parse(readFileSync(join(dir, `${name}.json`), 'utf8'));
  return {
    hashes: read('hashes'),
    validator: read('validator'),
    overlap: read('overlap'),
    lease: read('lease'),
    blocked: read('blocked'),
    nextUnit: read('next-unit'),
    acceptance: read('acceptance'),
    refusals: read('refusals'),
  };
}

const refuses = async (fn, input, why) => {
  let result;
  try {
    result = await fn(input);
  } catch {
    return;
  }
  assert(false, `${why} was accepted (${JSON.stringify(result)})`);
};

/**
 * @param {{
 *   validateUnitSet?: Function, canonicalUnitSet?: Function, unitSetHash?: Function, checkHash?: Function,
 *   acceptancePayloadHash?: Function, repositoryKey?: Function, folderKey?: Function, areasOverlap?: Function,
 *   leaseIsLive?: Function, unitIsBlocked?: Function, nextUnit?: Function, vectors?: ReturnType<typeof loadWorkUnitVectors>,
 * }} options
 */
export async function runWorkUnitsSuite(options) {
  const v = options.vectors ?? loadWorkUnitVectors();
  const needs = (name) => (typeof options[name] === 'function' ? null : skip(`needs ${name}`));

  return runChecks('work units', [
    {
      id: 'WU01', level: 'MUST', title: 'accepts every set of the validator vectors that fits the format and refuses every one that does not',
      async run() {
        const blocked = needs('validateUnitSet');
        if (blocked) return blocked;
        for (const c of v.validator.cases) {
          const answer = await options.validateUnitSet(structuredClone(c.set));
          assert(answer && typeof answer.valid === 'boolean', `${c.name}: the answer has no boolean "valid"`);
          assertEqual(answer.valid, c.valid, `${c.name}: valid`);
        }
      },
    },
    {
      id: 'WU02', level: 'MUST', title: 'names each reason class a refused set breaks, from the closed list, and none for a set that fits',
      async run() {
        const blocked = needs('validateUnitSet');
        if (blocked) return blocked;
        const closed = new Set(v.validator.reason_classes);
        for (const c of v.validator.cases) {
          const answer = await options.validateUnitSet(structuredClone(c.set));
          const reasons = answer.reasons ?? [];
          assert(Array.isArray(reasons), `${c.name}: "reasons" is not a list`);
          for (const reason of reasons) assert(closed.has(reason), `${c.name}: "${reason}" is not a reason class of the specification`);
          if (c.valid) assertEqual(reasons.length, 0, `${c.name}: the reasons of a set that fits`);
          for (const expected of c.reasons) assert(reasons.includes(expected), `${c.name}: the reason ${expected} is not reported (got ${JSON.stringify(reasons)})`);
        }
      },
    },
    {
      id: 'WU03', level: 'MUST', title: 'writes the canonical form of every vector set byte for byte',
      async run() {
        const blocked = needs('canonicalUnitSet');
        if (blocked) return blocked;
        for (const c of v.hashes.unit_set_hash) assertEqual(await options.canonicalUnitSet(structuredClone(c.set)), c.canonical, `${c.name}: the canonical form`);
      },
    },
    {
      id: 'WU04', level: 'MUST', title: 'hashes every vector set to the published value, whatever order its units and waits_for are written in',
      async run() {
        const blocked = needs('unitSetHash');
        if (blocked) return blocked;
        for (const c of v.hashes.unit_set_hash) assertEqual(await options.unitSetHash(structuredClone(c.set)), c.sha256, `${c.name}: the set hash`);
      },
    },
    {
      id: 'WU05', level: 'MUST', title: 'hashes a check command with its trailing white space removed and nothing else changed',
      async run() {
        const blocked = needs('checkHash');
        if (blocked) return blocked;
        for (const c of v.hashes.check_hash) assertEqual(await options.checkHash(c.command), c.sha256, `the check hash of ${JSON.stringify(c.command)}`);
      },
    },
    {
      id: 'WU06', level: 'MUST', title: 'writes the payload hash of an acceptance as the specification defines it',
      async run() {
        const blocked = needs('acceptancePayloadHash');
        if (blocked) return blocked;
        for (const c of v.acceptance.cases) assertEqual(await options.acceptancePayloadHash({ ...c.facts }), c.sha256, `${c.name}: the payload hash`);
      },
    },
    {
      id: 'WU07', level: 'MUST', title: 'derives the repository key and label of every remote form in the vectors, and the key of a folder',
      async run() {
        const blocked = needs('repositoryKey');
        if (blocked) return blocked;
        for (const c of v.hashes.repository_key) {
          const got = await options.repositoryKey(c.locator);
          assertEqual(got.key, c.key, `the key of ${c.locator}`);
          assertEqual(got.label, c.label, `the label of ${c.locator}`);
        }
        if (typeof options.folderKey === 'function') {
          for (const c of v.hashes.folder_key) {
            const got = await options.folderKey(c.name);
            assertEqual(got.key, c.key, `the key of the folder ${JSON.stringify(c.name)}`);
            assertEqual(got.label, c.label, `the label of the folder ${JSON.stringify(c.name)}`);
          }
        }
      },
    },
    {
      id: 'WU08', level: 'MUST', title: 'refuses a locator that names no host or no repository, and a folder with no name',
      async run() {
        const blocked = needs('repositoryKey');
        if (blocked) return blocked;
        for (const locator of v.refusals.repository_key) await refuses(options.repositoryKey, locator, `the locator ${JSON.stringify(locator)}`);
        if (typeof options.folderKey === 'function') for (const name of v.refusals.folder_key) await refuses(options.folderKey, name, `the folder name ${JSON.stringify(name)}`);
      },
    },
    {
      id: 'WU09', level: 'MUST', title: 'answers area overlap as the vectors do, for each pair and the pair swapped',
      async run() {
        const blocked = needs('areasOverlap');
        if (blocked) return blocked;
        for (const c of v.overlap.cases) {
          assertEqual(await options.areasOverlap({ ...c.a }, { ...c.b }), c.overlap, `${c.name}: overlap`);
          assertEqual(await options.areasOverlap({ ...c.b }, { ...c.a }), c.overlap, `${c.name}: overlap of the swapped pair`);
        }
      },
    },
    {
      id: 'WU10', level: 'MUST', title: 'treats a lease as live while its renewal plus its duration is strictly after now, and a lease never renewed as not live',
      async run() {
        const blocked = needs('leaseIsLive');
        if (blocked) return blocked;
        for (const c of v.lease.cases) assertEqual(await options.leaseIsLive(c.renew_time, c.lease_duration_seconds, c.now), c.live, `${c.name}: live`);
      },
    },
    {
      id: 'WU11', level: 'MUST', title: 'derives "blocked" from the units a unit waits for, and blocks on a key that names no unit',
      async run() {
        const blocked = needs('unitIsBlocked');
        if (blocked) return blocked;
        for (const c of v.blocked.cases) {
          const byKey = new Map(Object.entries(c.states).map(([key, state]) => [key, { state }]));
          assertEqual(await options.unitIsBlocked({ waits_for: [...c.waits_for] }, byKey), c.blocked, `${c.name}: blocked`);
        }
      },
    },
    {
      id: 'WU12', level: 'MUST', title: 'hands out the first unit in written order that is open, signed, not blocked and under no live lease, and gives a holder its own unit again',
      async run() {
        const blocked = needs('nextUnit');
        if (blocked) return blocked;
        for (const s of v.nextUnit.scenarios.filter((scenario) => scenario.expected.status === 'unit')) {
          const answer = await options.nextUnit(structuredClone({ set_status: s.set_status, units: s.units, session: s.session, now: s.now }));
          assertEqual(answer?.status, 'unit', `${s.name}: status`);
          assertEqual(answer.key, s.expected.key, `${s.name}: the unit handed out`);
        }
      },
    },
    {
      id: 'WU13', level: 'MUST', title: 'says why there is no unit to hand out: held, then waiting for a person, then blocked, or done, or the set is not signed',
      async run() {
        const blocked = needs('nextUnit');
        if (blocked) return blocked;
        for (const s of v.nextUnit.scenarios.filter((scenario) => scenario.expected.status !== 'unit')) {
          const answer = await options.nextUnit(structuredClone({ set_status: s.set_status, units: s.units, session: s.session, now: s.now }));
          assertEqual(answer?.status, s.expected.status, `${s.name}: status`);
          if (s.expected.count !== undefined) assertEqual(answer.count, s.expected.count, `${s.name}: count`);
        }
      },
    },
  ]);
}
