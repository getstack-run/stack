// The reference implementation of the pure rules of the work-units specification passes the work-units suite, and the
// suite fails an implementation that breaks one rule on purpose.

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadWorkUnitVectors, runWorkUnitsSuite } from '../src/index.mjs';
import * as reference from './work-units-reference.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const rules = {
  validateUnitSet: reference.validateUnitSet,
  canonicalUnitSet: reference.canonicalUnitSet,
  unitSetHash: reference.unitSetHash,
  checkHash: reference.checkHash,
  acceptancePayloadHash: reference.acceptancePayloadHash,
  repositoryKey: reference.repositoryKey,
  folderKey: reference.folderKey,
  areasOverlap: reference.areasOverlap,
  leaseIsLive: reference.leaseIsLive,
  unitIsBlocked: reference.unitIsBlocked,
  nextUnit: reference.nextUnit,
};
const failedIds = (report) => report.results.filter((r) => r.status === 'fail' && r.level === 'MUST').map((r) => r.id);
const sha = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

it('the reference implementation passes every check', async () => {
  const report = await runWorkUnitsSuite(rules);
  expect(report.conforms, JSON.stringify(report.results.filter((r) => r.status !== 'pass'))).toBe(true);
  expect(report.passed).toBe(13);
  expect(report.skipped).toBe(0);
});

it('a function that is left out is skipped, not failed', async () => {
  const report = await runWorkUnitsSuite({ checkHash: reference.checkHash });
  expect(report.conforms).toBe(true);
  expect(report.results.filter((r) => r.status === 'pass').map((r) => r.id)).toEqual(['WU05']);
});

it('the kit carries the same vectors as the specification', () => {
  const source = join(HERE, '..', '..', 'work-units', 'vectors');
  const copy = join(HERE, '..', 'fixtures', 'work-units');
  const names = readdirSync(source).filter((name) => name.endsWith('.json')).sort();
  expect(readdirSync(copy).sort()).toEqual(names);
  for (const name of names) {
    expect(readFileSync(join(copy, name), 'utf8').replaceAll('\r\n', '\n'), name).toBe(readFileSync(join(source, name), 'utf8').replaceAll('\r\n', '\n'));
  }
});

it('the vectors that carry a hash agree with an independent computation', () => {
  const v = loadWorkUnitVectors();
  for (const c of v.acceptance.cases) expect(sha(c.payload), c.name).toBe(c.sha256);
  for (const c of v.hashes.unit_set_hash) expect(sha(c.canonical), c.name).toBe(c.sha256);
  for (const c of v.hashes.check_hash) expect(sha(c.command.replace(/[ \t\n\r\v\f]+$/, '')), c.name).toBe(c.sha256);
});

describe('an implementation with a defect fails the suite', () => {
  const with_ = (over) => runWorkUnitsSuite({ ...rules, ...over });

  it('a validator that accepts everything fails WU01 and WU02', async () => {
    expect(failedIds(await with_({ validateUnitSet: () => ({ valid: true }) }))).toEqual(['WU01', 'WU02']);
  });

  it('a validator that gives no reason fails WU02 only', async () => {
    const ids = failedIds(await with_({ validateUnitSet: (set) => ({ valid: reference.validateUnitSet(set).valid, reasons: [] }) }));
    expect(ids).toEqual(['WU02']);
  });

  it('a canonical form that sorts units by locale fails WU03 and WU04', async () => {
    const canonical = (set) =>
      JSON.stringify({ title: set.title, outcome: set.outcome, units: [...set.units].sort((a, b) => a.key.localeCompare(b.key)).map((u) => ({ key: u.key, task: u.task, paths: u.paths, waits_for: [...u.waits_for].sort(), check: u.check ?? null, proves_goal: u.proves_goal === true })) });
    const ids = failedIds(await with_({ canonicalUnitSet: canonical, unitSetHash: (set) => sha(canonical(set)) }));
    expect(ids).toEqual(['WU03', 'WU04']);
  });

  it('a canonical form that leaves waits_for unsorted fails WU03', async () => {
    const canonical = (set) => reference.canonicalUnitSet({ ...set, units: set.units.map((u) => ({ ...u, waits_for: u.waits_for })) }).replace(/"waits_for":\["api","schema"\]/, '"waits_for":["schema","api"]');
    expect(failedIds(await with_({ canonicalUnitSet: canonical }))).toEqual(['WU03']);
  });

  it('a check hash that also strips leading white space fails WU05', async () => {
    expect(failedIds(await with_({ checkHash: (command) => sha(command.trim()) }))).toEqual(['WU05']);
  });

  it('a check hash that strips nothing fails WU05', async () => {
    expect(failedIds(await with_({ checkHash: (command) => sha(command) }))).toEqual(['WU05']);
  });

  it('an acceptance hash that leaves the keys in a different order fails WU06', async () => {
    const wrong = (f) => sha(JSON.stringify({ unit_id: f.unit_id, set_hash: f.set_hash, commit: f.commit ?? null, check_hash: f.check_hash ?? null, output_hash: f.output_hash ?? null }));
    expect(failedIds(await with_({ acceptancePayloadHash: wrong }))).toEqual(['WU06']);
  });

  it('a repository key that hashes the locator as written fails WU07 and WU08', async () => {
    expect(failedIds(await with_({ repositoryKey: (locator) => ({ key: sha(locator), label: locator }) }))).toEqual(['WU07', 'WU08']);
  });

  it('a repository key that accepts an empty path fails WU08', async () => {
    const lax = (locator) => {
      try {
        return reference.repositoryKey(locator);
      } catch {
        return { key: 'x', label: 'x' };
      }
    };
    expect(failedIds(await with_({ repositoryKey: lax }))).toEqual(['WU08']);
  });

  it('overlap by string prefix fails WU09', async () => {
    const byPrefix = (a, b) => (a.kind !== b.kind ? false : a.kind !== 'path' ? a.value === b.value : a.value.startsWith(b.value) || b.value.startsWith(a.value));
    expect(failedIds(await with_({ areasOverlap: byPrefix }))).toEqual(['WU09']);
  });

  it('a lease that is live at the instant it ends fails WU10', async () => {
    const lenient = (renew, seconds, now) => renew !== null && new Date(renew).getTime() + seconds * 1000 >= new Date(now).getTime();
    expect(failedIds(await with_({ leaseIsLive: lenient }))).toEqual(['WU10']);
  });

  it('a blocked rule that lets a missing key through fails WU11', async () => {
    const lax = (unit, byKey) => unit.waits_for.some((key) => byKey.has(key) && byKey.get(key).state !== 'completed');
    expect(failedIds(await with_({ unitIsBlocked: lax }))).toEqual(['WU11']);
  });

  it('a selection that ignores the signature fails WU12', async () => {
    const ignoresSigned = (input) => reference.nextUnit({ ...input, units: input.units.map((u) => ({ ...u, signed: true })) });
    expect(failedIds(await with_({ nextUnit: ignoresSigned }))).toContain('WU12');
  });

  it('a selection that takes units in key order fails WU12', async () => {
    const byKey = (input) => reference.nextUnit({ ...input, units: [...input.units].sort((a, b) => (a.key < b.key ? -1 : 1)) });
    expect(failedIds(await with_({ nextUnit: byKey }))).toContain('WU12');
  });

  it('a selection that does not give a holder its own unit fails WU12', async () => {
    const noOwn = (input) => reference.nextUnit({ ...input, session: 'nobody' });
    expect(failedIds(await with_({ nextUnit: noOwn }))).toContain('WU12');
  });

  it('a selection that treats a lapsed lease as live fails WU12', async () => {
    const stale = (input) => reference.nextUnit({ ...input, now: '2026-03-01T10:00:00.000Z' });
    expect(failedIds(await with_({ nextUnit: stale }))).toContain('WU12');
  });

  it('a selection that never says why fails WU13', async () => {
    const mute = (input) => {
      const answer = reference.nextUnit(input);
      return answer.status === 'unit' ? answer : { status: 'held', count: 1 };
    };
    expect(failedIds(await with_({ nextUnit: mute }))).toContain('WU13');
  });
});
