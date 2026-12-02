import { describe, expect, it } from 'vitest';
import { parsePlanTemplate } from './plan-template.js';

const PLAN = [
  '# Plan: Move the widget shelf',
  '',
  'Outcome: The shelf moves to the new bench without losing a widget.',
  '',
  '## Changes',
  '- something that is not a criterion',
  '',
  '## Acceptance criteria',
  '',
  '- [ ] **I1 — Shelf list prints**',
  '      VERIFY (run): `node shelf.mjs --list`',
  '      EXPECT: exit 0 and five rows',
  '- [x] **I2 - Bench looks right**',
  '      VERIFY (observe): open the bench page',
  '      EXPECT: the shelf shows at the left',
  '- [ ] **I3 — Count matches**',
  '      VERIFY (run): compare the counts by hand',
  '      EXPECT: they match',
  '- [ ] **I4 — Final audit**',
  '      VERIFY (run): node audit.mjs',
  '      EXPECT: clean',
  '- [ ] **I5 — Nothing silently dropped**',
  '      VERIFY (assert): the old shelf is empty',
  '',
  '## Notes',
  '- [ ] **X9 — not in the section**',
].join('\n');

describe('parsePlanTemplate', () => {
  const result = parsePlanTemplate(PLAN);

  it('reads title and outcome', () => {
    expect(result.title).toBe('Move the widget shelf');
    expect(result.outcome).toBe('The shelf moves to the new bench without losing a widget.');
  });

  it('makes one unit per acceptance item, in order, and only from that section', () => {
    expect(result.units.map((unit) => unit.key)).toEqual(['I1', 'I2', 'I3', 'I4', 'I5']);
  });

  it('keeps a single backticked run command as the check', () => {
    expect(result.units[0]).toEqual({
      key: 'I1',
      task: 'Shelf list prints\nExpect: exit 0 and five rows',
      paths: [],
      waits_for: [],
      check: 'node shelf.mjs --list',
      proves_goal: false,
    });
  });

  it('puts every other verify text into the task and warns when a run item is prose', () => {
    expect(result.units[1]?.check).toBeNull();
    expect(result.units[1]?.task).toBe('Bench looks right\nExpect: the shelf shows at the left\nVerify: open the bench page');
    expect(result.units[2]?.check).toBeNull();
    expect(result.units[3]?.check).toBeNull();
    expect(result.warnings).toContain('I3: run-tier check is prose, a person will accept it.');
    expect(result.warnings).toContain('I4: run-tier check is prose, a person will accept it.');
    expect(result.warnings.some((warning) => warning.startsWith('I2:'))).toBe(true);
  });

  it('marks only the last item as proving the goal', () => {
    expect(result.units.map((unit) => unit.proves_goal)).toEqual([false, false, false, false, true]);
  });

  it('warns about a missing section, title or outcome and about repeated keys', () => {
    const none = parsePlanTemplate('just text');
    expect(none.units).toEqual([]);
    expect(none.warnings.length).toBe(3);
    const twice = parsePlanTemplate('# Plan: T\nOutcome: O\n## Acceptance criteria\n- [ ] **A — one**\n  VERIFY (assert): x\n- [ ] **A — two**\n  VERIFY (assert): y\n');
    expect(twice.warnings.some((warning) => warning.includes('used twice'))).toBe(true);
  });

  it('accepts Windows line endings and a wrapped expect line', () => {
    const text = '# Plan: T\r\nOutcome: O\r\n## Acceptance criteria\r\n- [ ] **A1 — one**\r\n      VERIFY (run): `echo hi`\r\n      EXPECT: prints\r\n        hi\r\n';
    const parsed = parsePlanTemplate(text);
    expect(parsed.units[0]).toMatchObject({ check: 'echo hi', task: 'one\nExpect: prints hi' });
  });
});
