import { describe, expect, it } from 'vitest';
import { AuthorityScope } from './authority.js';
import { issueProblems } from '../utils/validation-words.js';

/**
 * GHSA-mrhx-c7xc-m3w5: Zod up to 4.6.5 kept one issue object for every failing element of an array, so a request body
 * of a megabyte (hundreds of thousands of elements) could be made to allocate an issue each. From 4.6.6 an array that is
 * over its own `.max()` fails that check before any element is read. This test runs the real scope schema of an
 * authority binding, with a list of actions far over its limit where every element is also wrong, and holds the
 * refusal to a single issue. On Zod 3.25.76 the same list gives one issue per element.
 */
describe('a list over its limit is refused without an issue per element', () => {
  const elements = 400_000;
  // Every element has an action_uri that is not text, so each would fail on its own.
  const body = { actions: Array.from({ length: elements }, () => ({ action_uri: 5 })) };

  it('answers with one issue, quickly', () => {
    const started = performance.now();
    const result = AuthorityScope.safeParse(body);
    const elapsed = performance.now() - started;
    expect(result.success).toBe(false);
    if (result.success) return;
    expect(result.error.issues).toHaveLength(1);
    expect(result.error.issues[0]?.code).toBe('too_big');
    expect(issueProblems(result.error.issues)).toEqual([{ field: 'actions', problem: 'must hold at most 128 items' }]);
    expect(elapsed).toBeLessThan(1_000);
  });

  it('still names every wrong element when the list is within its limit', () => {
    const result = AuthorityScope.safeParse({ actions: Array.from({ length: 3 }, () => ({ action_uri: 5 })) });
    expect(result.success).toBe(false);
    if (result.success) return;
    expect(result.error.issues.length).toBeGreaterThanOrEqual(3);
  });
});
