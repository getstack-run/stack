import { describe, expect, it } from 'vitest';
import { ClaudeCodeReader, readClaudeCodeRecord } from './claude-code.js';

// A synthetic record builder. All text is invented.
const S = 'aaaaaaaa-1111-2222-3333-444444444444';
let tick = 0;
const stamp = () => `2026-01-02T03:04:${String(10 + tick++).padStart(2, '0')}.000Z`;
const line = (value: object) => `${JSON.stringify(value)}\n`;
const user = (text: unknown, extra: object = {}) =>
  line({ type: 'user', sessionId: S, cwd: '/work/demo', timestamp: stamp(), message: { role: 'user', content: text }, ...extra });
const assistant = (content: unknown[], stop: string | null = null, extra: object = {}) =>
  line({ type: 'assistant', sessionId: S, cwd: '/work/demo', timestamp: stamp(), message: { role: 'assistant', stop_reason: stop, content }, ...extra });
const say = (text: string) => ({ type: 'text', text });
const use = (name: string, input: object, id = `toolu_${name}`) => ({ type: 'tool_use', id, name, input });
const result = (id: string) => user([{ type: 'tool_result', tool_use_id: id, content: 'SECRET TOOL OUTPUT should never appear' }]);

describe('readClaudeCodeRecord', () => {
  it('turns a conversation into events, one line per step and never any tool output', () => {
    const text = [
      user('Please add a shelf\n<system-reminder>hidden harness text</system-reminder>'),
      assistant([say('On it.'), use('Bash', { command: 'pnpm test\nsecond line', description: 'Run the tests' }, 't1')], 'tool_use'),
      result('t1'),
      assistant([use('Edit', { file_path: '/work/demo/src/shelf.ts', old_string: 'x', new_string: 'y' }, 't2')], 'tool_use'),
      result('t2'),
      assistant([say('Done, the shelf exists.')], 'end_turn'),
    ].join('');
    const { events, facts } = readClaudeCodeRecord(text, { sessionId: S });
    expect(events.map((e) => e.kind)).toEqual(['user', 'assistant', 'step', 'step', 'assistant']);
    expect(events[0]?.text).toBe('Please add a shelf');
    expect(events[2]).toMatchObject({ tool: 'Bash', summary: 'Run the tests' });
    expect(events[3]).toMatchObject({ tool: 'Edit', summary: 'shelf.ts' });
    expect(JSON.stringify(events)).not.toContain('SECRET TOOL OUTPUT');
    expect(JSON.stringify(events)).not.toContain('old_string');
    expect(facts).toMatchObject({
      client: 'claude_code',
      sessionId: S,
      cwd: '/work/demo',
      turnFinished: true,
      inFlight: null,
      lastAsked: ['Please add a shelf'],
      lastReported: ['Done, the shelf exists.'],
    });
  });

  it('falls back to the command when a tool has no description', () => {
    const { events } = readClaudeCodeRecord(user('go') + assistant([use('Bash', { command: 'git status\nmore' })]));
    expect(events[1]).toMatchObject({ tool: 'Bash', summary: 'git status' });
  });

  it('skips sidechain and meta lines, command wrappers and unknown line types', () => {
    const text = [
      user('real question'),
      user('side question', { isSidechain: true }),
      user('meta text', { isMeta: true }),
      user('<command-name>/clear</command-name>'),
      user('from a task', { origin: { kind: 'task-notification' } }),
      line({ type: 'file-history-snapshot', snapshot: {} }),
      line({ type: 'brand-new-line-type', whatever: 1 }),
      '\n',
      'not json at all\n',
      assistant([say('answer')], 'end_turn', { isSidechain: true }),
      assistant([say('real answer')], 'end_turn'),
    ].join('');
    const { events } = readClaudeCodeRecord(text);
    expect(events.map((e) => e.text)).toEqual(['real question', 'real answer']);
  });

  it('reads the title: a custom title wins over a generated one', () => {
    const text = line({ type: 'ai-title', aiTitle: 'Generated', sessionId: S }) + user('hi') + line({ type: 'custom-title', customTitle: 'Chosen', sessionId: S }) + line({ type: 'ai-title', aiTitle: 'Later generated', sessionId: S });
    const { events, facts } = readClaudeCodeRecord(text);
    expect(facts.title).toBe('Chosen');
    expect(events.filter((e) => e.kind === 'title').map((e) => e.text)).toEqual(['Generated', 'Chosen']);
  });

  it('keeps the task list from the plan tool, TodoWrite and the task tools', () => {
    const plan = readClaudeCodeRecord(
      user('x') +
        assistant([use('mcp__ccd_turn__update_plan', { items: [{ content: 'one', status: 'in_progress' }, { content: 'two', status: 'pending' }, { content: 'three', status: 'pending' }] })]) +
        assistant([use('mcp__ccd_turn__update_plan', { advance: true })]) +
        assistant([use('mcp__ccd_turn__update_plan', { done: [3] })]),
    );
    expect(plan.facts.tasks).toEqual([
      { content: 'one', status: 'completed' },
      { content: 'two', status: 'in_progress' },
      { content: 'three', status: 'completed' },
    ]);
    expect(plan.events.map((e) => e.kind)).toEqual(['user']);

    const todo = readClaudeCodeRecord(user('x') + assistant([use('TodoWrite', { todos: [{ content: 'a', status: 'pending', activeForm: 'doing a' }] })]));
    expect(todo.facts.tasks).toEqual([{ content: 'a', status: 'pending' }]);

    const tasks = readClaudeCodeRecord(
      user('x') +
        assistant([use('TaskCreate', { subject: 'first' }, 'c1'), use('TaskCreate', { subject: 'second' }, 'c2')]) +
        assistant([use('TaskUpdate', { taskId: '1', status: 'completed' }), use('TaskUpdate', { taskId: '2', status: 'deleted' })]),
    );
    expect(tasks.facts.tasks).toEqual([{ content: 'first', status: 'completed' }]);
  });

  it('says the turn did not finish and names the step that was running', () => {
    const text = user('do it') + assistant([say('starting'), use('Bash', { command: 'long job', description: 'Run the long job' }, 'run1')], 'tool_use');
    const { facts } = readClaudeCodeRecord(text);
    expect(facts.turnFinished).toBe(false);
    expect(facts.inFlight).toBe('Bash Run the long job');
    expect(facts.lastReported).toEqual([]);
  });

  it('marks an interrupted request', () => {
    const text = user('do it') + assistant([use('Bash', { command: 'x' }, 'b1')], 'tool_use') + user('[Request interrupted by user for tool use]');
    const { facts, events } = readClaudeCodeRecord(text);
    expect(facts.interrupted).toBe(true);
    expect(facts.turnFinished).toBe(false);
    expect(events.at(-1)).toMatchObject({ kind: 'step', summary: 'interrupted by the person' });
  });

  it('closes a turn from the recap when the reply has no closing text', () => {
    const text = user('go') + assistant([use('mcp__ccd_turn__wrap_up', { recap: 'The recap says it is done.' })], 'end_turn');
    const { facts } = readClaudeCodeRecord(text);
    expect(facts.lastReported).toEqual(['The recap says it is done.']);
  });

  it('reads a record in slices and holds back a truncated last line', () => {
    const first = user('one');
    const second = assistant([say('two')], 'end_turn');
    const whole = first + second;
    const cut = whole.length - 15;
    const reader = new ClaudeCodeReader({ sessionId: S });
    const a = reader.push(whole.slice(0, cut));
    expect(a.map((e) => e.text)).toEqual(['one']);
    expect(reader.cursor).toBe(Buffer.byteLength(first, 'utf8'));
    const b = reader.push(whole.slice(cut).length ? Buffer.from(whole, 'utf8').subarray(reader.cursor).toString('utf8') : '');
    expect(b.map((e) => e.text)).toEqual(['two']);
    expect(reader.cursor).toBe(Buffer.byteLength(whole, 'utf8'));
  });

  it('counts bytes, not characters, for the cursor', () => {
    const text = user('åäö ✓ 日本');
    const { cursor, events } = readClaudeCodeRecord(text);
    expect(cursor).toBe(Buffer.byteLength(text, 'utf8'));
    expect(events[0]?.text).toBe('åäö ✓ 日本');
  });

  it('starts its cursor at the given byte', () => {
    expect(readClaudeCodeRecord(user('x'), { fromByte: 1000 }).cursor).toBe(1000 + Buffer.byteLength(user('x'), 'utf8'));
  });

  it('keeps a resumed session’s copied history out of the events but in the facts', () => {
    const OLD = 'bbbbbbbb-1111-2222-3333-444444444444';
    const copied = user('old question', { sessionId: OLD }) + assistant([say('old answer')], 'end_turn', { sessionId: OLD });
    const own = user('new question') + assistant([say('new answer')], 'end_turn');
    const { events, facts } = readClaudeCodeRecord(copied + own, { sessionId: S });
    expect(events.map((e) => e.text)).toEqual(['new question', 'new answer']);
    expect(facts.lastAsked).toEqual(['old question', 'new question']);
  });

  it('leaves out a turn another session already holds, and the replies after it', () => {
    const held = new Set<string>();
    const claim = (key: string) => (held.has(key) ? false : (held.add(key), true));
    const record = user('shared turn', { timestamp: '2026-01-01T00:00:00.000Z' }) + assistant([say('shared reply')], 'end_turn');
    const first = readClaudeCodeRecord(record, { claimTurn: claim });
    const second = readClaudeCodeRecord(record + user('own turn') + assistant([say('own reply')], 'end_turn'), { claimTurn: claim });
    expect(first.events.map((e) => e.text)).toEqual(['shared turn', 'shared reply']);
    expect(second.events.map((e) => e.text)).toEqual(['own turn', 'own reply']);
  });

  it('notes attached images without their data', () => {
    const { events } = readClaudeCodeRecord(user([{ type: 'text', text: 'see this' }, { type: 'image', source: { data: 'AAAA' } }]));
    expect(events[0]?.text).toBe('see this\n[1 image attached]');
  });
});
