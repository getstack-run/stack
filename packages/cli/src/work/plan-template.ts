import type { DraftUnit, DraftUnitSet } from './types.js';

/**
 * Reads the owner's plan format into a draft unit set:
 *
 *   # Plan: <title>
 *   Outcome: <sentence>
 *   ## Acceptance criteria
 *   - [ ] **I3 - <plain outcome>**
 *         VERIFY (run): `<command>`
 *         EXPECT: <expected result>
 *
 * Each acceptance item is one unit. The last one proves the goal.
 */

const TASK_LIMIT = 4000;
const CHECK_LIMIT = 2000;
const KEY_PATTERN = /^[A-Za-z0-9._-]{1,40}$/;

const ITEM = /^\s*-\s*\[[ xX]\]\s*\*\*([A-Za-z0-9._-]+?)\s*(?:—|–|\s-)\s*(.+?)\*\*\s*$/;
const VERIFY = /^\s*VERIFY\s*\(\s*(run|observe|assert)\s*\)\s*:\s*(.*)$/i;
const EXPECT = /^\s*EXPECT\s*:\s*(.*)$/i;
const SINGLE_COMMAND = /^`([^`]+)`$/;

interface Item {
  key: string;
  outcome: string;
  tier: string | null;
  verify: string;
  expect: string;
}

export function parsePlanTemplate(markdown: string): DraftUnitSet {
  const warnings: string[] = [];
  const lines = markdown.replace(/\r\n?/g, '\n').split('\n');
  let title = '';
  let outcome = '';
  let inCriteria = false;
  let sawCriteria = false;
  let current: Item | null = null;
  let field: 'verify' | 'expect' | null = null;
  const items: Item[] = [];

  for (const line of lines) {
    const heading = /^##\s+(.+?)\s*$/.exec(line);
    if (heading) {
      inCriteria = /^acceptance criteria$/i.test(heading[1] ?? '');
      sawCriteria ||= inCriteria;
      current = null;
      field = null;
      continue;
    }
    if (!inCriteria) {
      const plan = /^#\s+Plan:\s*(.+?)\s*$/i.exec(line);
      if (plan && !title) title = plan[1] ?? '';
      const goal = /^Outcome:\s*(.+?)\s*$/i.exec(line);
      if (goal && !outcome) outcome = goal[1] ?? '';
      continue;
    }
    const item = ITEM.exec(line);
    if (item) {
      current = { key: item[1] ?? '', outcome: (item[2] ?? '').trim(), tier: null, verify: '', expect: '' };
      items.push(current);
      field = null;
      continue;
    }
    if (!current) continue;
    const verify = VERIFY.exec(line);
    if (verify) {
      current.tier = (verify[1] ?? '').toLowerCase();
      current.verify = (verify[2] ?? '').trim();
      field = 'verify';
      continue;
    }
    const expect = EXPECT.exec(line);
    if (expect) {
      current.expect = (expect[1] ?? '').trim();
      field = 'expect';
      continue;
    }
    const more = line.trim();
    if (more && field && /^\s+/.test(line)) current[field] = `${current[field]} ${more}`.trim();
  }

  if (!title) warnings.push('No "# Plan: <title>" line was found.');
  if (!outcome) warnings.push('No "Outcome: <sentence>" line was found.');
  if (!sawCriteria) warnings.push('No "## Acceptance criteria" section was found.');
  else if (items.length === 0) warnings.push('The acceptance criteria section has no items.');

  const seen = new Set<string>();
  const units: DraftUnit[] = items.map((item, index) => {
    if (!KEY_PATTERN.test(item.key)) warnings.push(`${item.key}: a key is 1 to 40 letters, digits, "-", "_" or "."; the set will be refused until it is renamed.`);
    if (seen.has(item.key)) warnings.push(`${item.key}: the key is used twice; the set will be refused until one is renamed.`);
    seen.add(item.key);

    let task = item.outcome;
    if (item.expect) task += `\nExpect: ${item.expect}`;
    let check: string | null = null;
    const command = SINGLE_COMMAND.exec(item.verify)?.[1]?.trim() ?? null;
    if (item.tier === 'run' && command) {
      if (command.length > CHECK_LIMIT) warnings.push(`${item.key}: the check is over ${CHECK_LIMIT} characters, so it is not a check; a person will accept it.`);
      else check = command;
    } else {
      if (item.tier === null) warnings.push(`${item.key}: no VERIFY line, a person will accept it.`);
      else if (item.tier === 'run') warnings.push(`${item.key}: run-tier check is prose, a person will accept it.`);
      else warnings.push(`${item.key}: ${item.tier}-tier item has no automatic check, a person will accept it.`);
      if (item.verify) task += `\nVerify: ${item.verify}`;
    }
    if (task.length > TASK_LIMIT) warnings.push(`${item.key}: the task is ${task.length} characters; the limit is ${TASK_LIMIT}.`);
    return { key: item.key, task, paths: [], waits_for: [], check, proves_goal: index === items.length - 1 };
  });

  return { title, outcome, units, warnings };
}
