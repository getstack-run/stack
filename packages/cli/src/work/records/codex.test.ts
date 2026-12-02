import { zstdCompressSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { CodexReader, decodeRollout, readCodexRollout } from './codex.js';

// Synthetic rollout lines. All text is invented.
const ID = '11111111-2222-3333-4444-555555555555';
let sec = 0;
const at = () => `2026-02-03T04:05:${String(10 + (sec++ % 25) * 2).padStart(2, '0')}.000Z`;
const line = (type: string, payload: object, stamp = at()) => `${JSON.stringify({ timestamp: stamp, ordinal: sec, type, payload })}\n`;
const meta = (extra: object = {}) => line('session_meta', { session_id: ID, id: ID, cwd: '/work/demo', source: 'cli', thread_source: 'user', cli_version: '0.1.0', git: {}, ...extra });
const message = (role: string, kind: string, text: string) => line('response_item', { type: 'message', role, content: [{ type: kind, text }] });
const person = (text: string) => message('user', 'input_text', text);
const reply = (text: string) => message('assistant', 'output_text', text);
const started = () => line('event_msg', { type: 'task_started', turn_id: 't' });
const complete = () => line('event_msg', { type: 'task_complete', turn_id: 't', last_agent_message: 'x' });
const call = (name: string, args: object, id: string) => line('response_item', { type: 'function_call', name, arguments: JSON.stringify(args), call_id: id });
const output = (id: string) => line('response_item', { type: 'function_call_output', call_id: id, output: 'SECRET TOOL OUTPUT' });

describe('readCodexRollout', () => {
  it('produces the same events and facts as the Claude reader', () => {
    const text = [
      meta(),
      line('turn_context', { cwd: '/work/demo/sub', model: 'model-x' }),
      started(),
      message('developer', 'input_text', 'harness rules that are not the person'),
      person('# AGENTS.md instructions for /work/demo\n\nbe nice'),
      person('<environment_context>\n<cwd>/work/demo</cwd>\n</environment_context>'),
      person('Add a shelf to the bench'),
      line('response_item', { type: 'reasoning', summary: [], encrypted_content: 'abc' }),
      reply('Looking.'),
      call('shell', { command: ['bash', '-lc', 'ls -la\nsecond'], workdir: '/work/demo' }, 'c1'),
      output('c1'),
      line('response_item', { type: 'custom_tool_call', name: 'apply_patch', input: '*** Begin Patch\n*** Update File: src/shelf.ts\n@@\n+SECRET BODY\n*** End Patch', call_id: 'c2', status: 'completed' }),
      line('response_item', { type: 'custom_tool_call_output', call_id: 'c2', output: 'ok' }),
      reply('The shelf is added.'),
      complete(),
    ].join('');
    const { events, facts } = readCodexRollout(text);
    expect(events.map((e) => e.kind)).toEqual(['user', 'assistant', 'step', 'step', 'assistant']);
    expect(events[0]?.text).toBe('Add a shelf to the bench');
    expect(events[2]).toMatchObject({ tool: 'shell', summary: 'bash -lc ls -la' });
    expect(events[3]).toMatchObject({ tool: 'apply_patch', summary: 'shelf.ts' });
    expect(JSON.stringify(events)).not.toMatch(/SECRET|harness rules|AGENTS/);
    expect(facts).toMatchObject({
      client: 'codex',
      sessionId: ID,
      cwd: '/work/demo/sub',
      model: 'model-x',
      turnFinished: true,
      inFlight: null,
      lastAsked: ['Add a shelf to the bench'],
      lastReported: ['The shelf is added.'],
      title: 'Add a shelf to the bench',
      imported: false,
      skipped: null,
    });
  });

  it('skips a sub-agent, a review thread and a source that names a sub-agent', () => {
    const body = started() + person('do a thing') + reply('done') + complete();
    for (const extra of [
      { thread_source: 'subagent', source: { subagent: { other: {} } } },
      { thread_source: 'guardian_review', source: { subagent: 'guardian' } },
      { source: { subagent: 'x' } },
    ]) {
      const { events, facts } = readCodexRollout(meta(extra) + body);
      expect(events).toEqual([]);
      expect(facts.skipped).not.toBeNull();
    }
    expect(readCodexRollout(meta({ source: 'vscode', thread_source: 'user' }) + body).facts.skipped).toBeNull();
  });

  it('takes the request out of an editor-wrapped message', () => {
    const { events } = readCodexRollout(meta() + person('# Context from my IDE setup:\n\n## Open tabs\n- a.ts\n\n## My request for Codex:\nRename the shelf'));
    expect(events[0]?.text).toBe('Rename the shelf');
  });

  it('reads the task list from the plan tool', () => {
    const { facts, events } = readCodexRollout(
      meta() + started() + person('plan it') + call('update_plan', { plan: [{ step: 'one', status: 'completed' }, { step: 'two', status: 'in_progress' }] }, 'p1'),
    );
    expect(facts.tasks).toEqual([{ content: 'one', status: 'completed' }, { content: 'two', status: 'in_progress' }]);
    expect(events.map((e) => e.kind)).toEqual(['user']);
  });

  it('says a turn without task_complete did not finish, and names the running step', () => {
    const { facts } = readCodexRollout(meta() + started() + person('work') + call('shell', { command: 'sleep 99' }, 'c9'));
    expect(facts.turnFinished).toBe(false);
    expect(facts.inFlight).toBe('shell sleep 99');
  });

  it('marks an aborted turn as interrupted', () => {
    const text = meta() + started() + person('work') + line('event_msg', { type: 'turn_aborted', turn_id: 't' });
    const { facts, events } = readCodexRollout(text);
    expect(facts.interrupted).toBe(true);
    expect(facts.turnFinished).toBe(false);
    expect(events.at(-1)).toMatchObject({ kind: 'step', summary: 'interrupted by the person' });
  });

  it('tracks several turns and keeps the closing messages of finished ones', () => {
    const text = meta() + started() + person('first') + reply('one done') + complete() + started() + person('second') + reply('two done') + complete() + started() + person('third');
    const { facts } = readCodexRollout(text);
    expect(facts.lastAsked).toEqual(['first', 'second', 'third']);
    expect(facts.lastReported).toEqual(['one done', 'two done']);
    expect(facts.turnFinished).toBe(false);
  });

  it('detects an imported session: every line within one second', () => {
    const stamp = '2026-03-04T05:06:07.100Z';
    const text = line('session_meta', { id: ID, cwd: '/w', source: 'cli' }, stamp) + [person('hello'), reply('hi there')].map((l) => l.replace(/"timestamp":"[^"]+"/, `"timestamp":"${stamp}"`)).join('');
    expect(readCodexRollout(text).facts.imported).toBe(true);
    expect(readCodexRollout(meta() + person('hello') + reply('hi there')).facts.imported).toBe(false);
  });

  it('holds back a truncated last line and counts bytes', () => {
    const whole = meta() + person('one') + reply('two');
    const reader = new CodexReader();
    const first = reader.push(whole.slice(0, whole.length - 10));
    expect(first.map((e) => e.text)).toEqual(['one']);
    const rest = reader.push(Buffer.from(whole, 'utf8').subarray(reader.cursor).toString('utf8'));
    expect(rest.map((e) => e.text)).toEqual(['two']);
    expect(reader.cursor).toBe(Buffer.byteLength(whole, 'utf8'));
  });

  it('ignores unknown line types and payload types', () => {
    const text = meta() + line('world_state', { a: 1 }) + line('response_item', { type: 'brand_new' }) + line('compacted', {}) + 'garbage\n' + person('hi');
    expect(readCodexRollout(text).events.map((e) => e.text)).toEqual(['hi']);
  });

  it('reads a Zstandard file the same as plain text', () => {
    const text = meta() + started() + person('compressed') + complete();
    const packed = zstdCompressSync(Buffer.from(text, 'utf8'));
    expect(decodeRollout(packed)).toBe(text);
    expect(readCodexRollout(packed).events.map((e) => e.text)).toEqual(['compressed']);
    expect(readCodexRollout(new Uint8Array(Buffer.from(text, 'utf8'))).events.length).toBe(1);
  });
});
