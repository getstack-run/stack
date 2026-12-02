import { describe, expect, it } from 'vitest';
import { ClaudeCodeReader } from './claude-code.js';
import { TaskList, pushBytes, summarizeInput } from './shared.js';

const line = (text: string, i: number) =>
  `${JSON.stringify({ type: 'user', timestamp: `2026-01-01T00:00:${String(i % 60).padStart(2, '0')}Z`, message: { content: text } })}\n`;

describe('pushBytes', () => {
  it('gives the same events however the bytes are windowed, including windows that fall inside multi-byte text', () => {
    const text = Array.from({ length: 30 }, (_, i) => line(`message ${i} åäö 日本語 ✓`, i)).join('');
    const bytes = new Uint8Array(Buffer.from(text, 'utf8'));
    const whole = new ClaudeCodeReader();
    const expected = whole.push(text);
    for (const chunk of [1, 17, 100, 333, 100_000]) {
      const reader = new ClaudeCodeReader();
      expect(pushBytes(reader, bytes, chunk)).toEqual(expected);
      expect(reader.cursor).toBe(whole.cursor);
    }
    expect(expected.length).toBe(30);
  });
});

describe('summarizeInput', () => {
  it('never quotes a body, only a name, a first line or a pattern', () => {
    expect(summarizeInput({ file_path: 'C:\\a\\b\\c.ts', content: 'SECRET BODY' })).toBe('c.ts');
    expect(summarizeInput({ command: 'git log\nrm -rf x' })).toBe('git log');
    expect(summarizeInput({ command: ['bash', '-lc', 'ls'] })).toBe('bash -lc ls');
    expect(summarizeInput({ pattern: 'foo.*bar', path: '/x' })).toBe('"foo.*bar"');
    expect(summarizeInput({ unknown: 'SECRET' })).toBe('');
    expect(summarizeInput(null)).toBe('');
  });
});

describe('TaskList', () => {
  it('ignores a task update for an unknown id and keeps start and advance semantics', () => {
    const tasks = new TaskList();
    tasks.apply('TaskUpdate', { taskId: '9', status: 'completed' });
    tasks.apply('mcp__x__update_plan', { items: [{ content: 'a', status: 'pending' }, { content: 'b', status: 'pending' }] });
    tasks.apply('mcp__x__update_plan', { start: 2 });
    expect(tasks.list()).toEqual([{ content: 'a', status: 'pending' }, { content: 'b', status: 'in_progress' }]);
  });
});
