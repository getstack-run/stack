import { describe, expect, it } from 'vitest';
import { REDACTED } from './redact.js';
import { STATE_LIMIT_BYTES, buildState, stateBytes, type GitSummary } from './state.js';
import type { SessionFacts } from './types.js';
// Secret-shaped test values are assembled from parts so no literal exists in the source.
const j = (...parts: string[]): string => parts.join('');

const facts = (extra: Partial<SessionFacts> = {}): SessionFacts => ({
  client: 'claude_code',
  sessionId: 's1',
  cwd: '/work/demo',
  title: 'Shelf work',
  turnFinished: true,
  tasks: [{ content: 'build the shelf', status: 'in_progress' }],
  lastAsked: ['first', 'second'],
  lastReported: ['all done'],
  inFlight: null,
  lastAt: '2026-01-02T03:04:05.000Z',
  interrupted: false,
  imported: false,
  skipped: null,
  model: null,
  ...extra,
});
const git: GitSummary = { branch: 'feat/shelf', head: 'abc1234 add shelf', ahead: 2, behind: 0, changed: ['a.ts', 'b.ts'] };

describe('buildState', () => {
  it('carries the facts and the git summary', () => {
    expect(buildState(facts(), git)).toEqual({
      client: 'claude_code',
      title: 'Shelf work',
      at: '2026-01-02T03:04:05.000Z',
      asked: ['first', 'second'],
      reported: ['all done'],
      tasks: [{ content: 'build the shelf', status: 'in_progress' }],
      git,
      in_flight: null,
      turn_finished: true,
    });
  });

  it('keeps at most 5 asked and 3 reported, newest', () => {
    const state = buildState(
      facts({ lastAsked: ['1', '2', '3', '4', '5', '6', '7'], lastReported: ['a', 'b', 'c', 'd'] }),
      null,
    );
    expect(state.asked).toEqual(['3', '4', '5', '6', '7']);
    expect(state.reported).toEqual(['b', 'c', 'd']);
    expect(state.git).toBeNull();
  });

  it('clips long text and the changed paths', () => {
    const state = buildState(
      facts({ lastAsked: ['x'.repeat(5000)], lastReported: ['y'.repeat(20000)] }),
      { ...git, changed: Array.from({ length: 500 }, (_, i) => `dir/file-${i}.ts`) },
    );
    expect(state.asked[0]?.length).toBeLessThanOrEqual(900);
    expect(state.reported[0]?.length).toBeLessThanOrEqual(7000);
    expect(state.git?.changed.length).toBe(200);
  });

  it('redacts every string', () => {
    const state = buildState(
      facts({ title: j('to', 'ken: abcd1234efgh'), lastAsked: ['use password=hunter2hunter2'], inFlight: j('Bash curl -H "Authorization: Bear', 'er abcDEF123456789xyzXYZ00"') }),
      git,
    );
    const text = JSON.stringify(state);
    expect(text).not.toContain('hunter2hunter2');
    expect(text).not.toContain('abcd1234efgh');
    expect(text).not.toContain('abcDEF123456789xyzXYZ00');
    expect(text).toContain(REDACTED);
  });

  it('stays under 64 KiB however much it is given, dropping the oldest asked and reported first', () => {
    const big = (tag: string) => `${tag} ${'word '.repeat(2000)}`;
    const state = buildState(
      facts({
        lastAsked: [big('A1'), big('A2'), big('A3'), big('A4'), big('A5')],
        lastReported: [big('R1'), big('R2'), big('R3')],
        tasks: Array.from({ length: 100 }, (_, i) => ({ content: `${i} ${'t'.repeat(400)}`, status: 'pending' as const })),
      }),
      { ...git, changed: Array.from({ length: 200 }, (_, i) => `${'long/'.repeat(60)}${i}.ts`) },
    );
    expect(stateBytes(state)).toBeLessThanOrEqual(STATE_LIMIT_BYTES);
    // The newest are what survive.
    expect(state.asked.at(-1)?.startsWith('A5')).toBe(true);
    expect(state.reported.at(-1)?.startsWith('R3')).toBe(true);
  });

  it('never exceeds the limit even for absurd input', () => {
    const wide = Array.from({ length: 100 }, () => '日'.repeat(300));
    const state = buildState(
      facts({ lastAsked: wide.slice(0, 5).map((t) => t.repeat(10)), lastReported: wide.slice(0, 3).map((t) => t.repeat(30)), tasks: wide.map((content) => ({ content, status: 'pending' as const })), inFlight: '日'.repeat(5000), title: '日'.repeat(5000) }),
      { ...git, changed: wide.map((p) => p.repeat(3)) },
    );
    expect(stateBytes(state)).toBeLessThanOrEqual(STATE_LIMIT_BYTES);
  });
});
