import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { parseBeadsIssues, readBeads } from './beads.js';
import { chatgptConversationEvents, chatgptExportTranscripts } from './chatgpt-export.js';
import { claudeConversationEvents, claudeExportTranscripts } from './claude-export.js';
import { ExportReadError, iterateJsonArray, resolveExportFiles } from './json-array.js';

const root = mkdtempSync(join(tmpdir(), 'work-imports-'));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const folder = (name: string) => {
  const path = join(root, name);
  mkdirSync(path, { recursive: true });
  return path;
};

describe('iterateJsonArray', () => {
  it('yields elements across chunk boundaries, with braces, quotes and multi-byte text inside strings', () => {
    const items = Array.from({ length: 50 }, (_, i) => ({ i, text: `a "quoted" } ] { [ \\ ${'日本語 ✓ '.repeat(20)}${i}`, nested: { list: [1, [2, 3], { x: '}' }] } }));
    const dir = folder('arr');
    writeFileSync(join(dir, 'a.json'), ` \n[\n${items.map((item) => JSON.stringify(item)).join(',\n')}\n]\n`);
    for (const chunk of [7, 64, 1 << 20]) expect([...iterateJsonArray(join(dir, 'a.json'), chunk)]).toEqual(items);
  });

  it('refuses a file that is not an array or is cut short', () => {
    const dir = folder('bad');
    writeFileSync(join(dir, 'obj.json'), '{"a":1}');
    writeFileSync(join(dir, 'cut.json'), '[{"a":1},{"b":');
    expect(() => [...iterateJsonArray(join(dir, 'obj.json'))]).toThrow(ExportReadError);
    expect(() => [...iterateJsonArray(join(dir, 'cut.json'))]).toThrow(ExportReadError);
  });

  it('streams a large file without holding it whole', () => {
    const dir = folder('big');
    const row = JSON.stringify({ text: 'x '.repeat(5000) });
    writeFileSync(join(dir, 'big.json'), `[${Array.from({ length: 400 }, () => row).join(',')}]`);
    let count = 0;
    for (const _ of iterateJsonArray(join(dir, 'big.json'))) count += 1;
    expect(count).toBe(400);
  });
});

describe('resolveExportFiles', () => {
  it('takes a folder, a split export or a json file, and refuses a zip with a clear message', () => {
    const dir = folder('exp');
    writeFileSync(join(dir, 'conversations-001.json'), '[]');
    writeFileSync(join(dir, 'conversations-000.json'), '[]');
    writeFileSync(join(dir, 'other.json'), '[]');
    expect(resolveExportFiles(dir).map((p) => p.replace(/^.*[\\/]/, ''))).toEqual(['conversations-000.json', 'conversations-001.json']);
    expect(resolveExportFiles(join(dir, 'other.json'))).toEqual([join(dir, 'other.json')]);
    writeFileSync(join(root, 'export.zip'), 'PK');
    expect(() => resolveExportFiles(join(root, 'export.zip'))).toThrow(/Extract it/);
    expect(() => resolveExportFiles(folder('empty'))).toThrow(/no conversations.json/);
  });
});

describe('Claude export', () => {
  const conversation = {
    uuid: 'c0ffee00-1111-2222-3333-444444444444',
    name: 'Planning a shelf',
    summary: '',
    created_at: '2026-01-05T10:00:00.000000Z',
    updated_at: '2026-01-05T10:10:00.000000Z',
    account: { uuid: 'acct-1234' },
    chat_messages: [
      {
        uuid: 'm1',
        sender: 'human',
        text: 'Here is my plan',
        created_at: '2026-01-05T10:00:00Z',
        content: [{ type: 'text', text: 'Here is my plan' }],
        attachments: [{ file_name: 'plan.pdf', extracted_content: 'SECRET ATTACHMENT BODY' }],
        files: [{ file_name: 'photo.png' }],
      },
      {
        uuid: 'm2',
        sender: 'assistant',
        text: 'Looks good.',
        created_at: '2026-01-05T10:01:00Z',
        content: [
          { type: 'thinking', thinking: 'SECRET THOUGHTS' },
          { type: 'text', text: 'Looks good.' },
          { type: 'tool_use', name: 'web_search', input: { query: 'shelf brackets' } },
          { type: 'tool_result', content: [{ type: 'text', text: 'SECRET TOOL RESULT' }] },
        ],
      },
      { uuid: 'm3', sender: 'human', text: 'Fallback text only', created_at: '2026-01-05T10:02:00Z', content: [] },
    ],
  };

  it('keeps text, one line per tool call and the names of attachments, and drops thinking, results and attachment content', () => {
    const events = claudeConversationEvents(conversation);
    expect(events.map((e) => [e.kind, e.text ?? `${e.tool}: ${e.summary}`])).toEqual([
      ['user', 'Here is my plan\n[attachments: plan.pdf, photo.png]'],
      ['assistant', 'Looks good.'],
      ['step', 'web_search: "shelf brackets"'],
      ['user', 'Fallback text only'],
    ]);
    expect(JSON.stringify(events)).not.toMatch(/SECRET/);
  });

  it('makes transcript parts that name the client and the source account', () => {
    const dir = folder('claude');
    writeFileSync(join(dir, 'conversations.json'), JSON.stringify([conversation, { uuid: 'empty', chat_messages: [] }]));
    const all = [...claudeExportTranscripts(dir)];
    expect(all.length).toBe(1);
    const part = all[0]?.parts[0];
    expect(part?.closed).toBe(true);
    expect(part?.name).toBe('transcript-claude-ai-20260105-c0ffee00-0001.md');
    expect(part?.text).toContain('# claude.ai session transcript');
    expect(part?.text).toContain('Source account: acct-1234.');
    expect(part?.text).toContain('**Claude:** Looks good.');
    expect(part?.text).not.toMatch(/SECRET/);
  });
});

describe('ChatGPT export', () => {
  const node = (id: string, parent: string | null, children: string[], message: object | null) => ({ id, parent, children, message });
  const msg = (role: string, parts: unknown[], time: number, extra: object = {}, content: object = {}) => ({
    author: { role, name: role === 'tool' ? 'browser' : undefined },
    create_time: time,
    content: { content_type: 'text', parts, ...content },
    metadata: {},
    ...extra,
  });
  const conversation = {
    title: 'Garden ideas',
    create_time: 1767600000,
    update_time: 1767600100,
    conversation_id: 'abc12345-aaaa-bbbb-cccc-dddddddddddd',
    current_node: 'n6',
    mapping: {
      root: node('root', null, ['n1'], null),
      n1: node('n1', 'root', ['n2'], msg('system', ['SECRET SYSTEM'], 1767600001)),
      n2: node('n2', 'n1', ['n3', 'n3b'], msg('user', ['What should I plant?', { content_type: 'image_asset_pointer', asset_pointer: 'x' }], 1767600002)),
      n3b: node('n3b', 'n2', [], msg('assistant', ['OTHER BRANCH'], 1767600003)),
      n3: node('n3', 'n2', ['n4'], msg('assistant', ['Tomatoes.'], 1767600004)),
      n4: node('n4', 'n3', ['n5'], msg('tool', ['SECRET TOOL OUTPUT'], 1767600005, {}, { content_type: 'tether_browsing_display' })),
      n5: node('n5', 'n4', ['n6'], msg('assistant', ['hidden'], 1767600006, { metadata: { is_visually_hidden_from_conversation: true } })),
      n6: node('n6', 'n5', [], msg('assistant', ['Also basil.'], 1767600007)),
    },
  };

  it('follows the current branch, drops system, hidden and null messages, and turns tool output into a step', () => {
    const events = chatgptConversationEvents(conversation);
    expect(events.map((e) => [e.kind, e.text ?? `${e.tool}: ${e.summary}`])).toEqual([
      ['user', 'What should I plant?\n[image_asset_pointer]'],
      ['assistant', 'Tomatoes.'],
      ['step', 'browser: tether_browsing_display'],
      ['assistant', 'Also basil.'],
    ]);
    expect(events[0]?.at).toBe('2026-01-05T08:00:02.000Z');
    expect(JSON.stringify(events)).not.toMatch(/SECRET|OTHER BRANCH|hidden/);
  });

  it('falls back to the newest leaf and survives a parent loop', () => {
    const looped = { ...conversation, current_node: 'missing', mapping: { ...conversation.mapping, n1: { ...conversation.mapping.n1, parent: 'n6' } } };
    expect(() => chatgptConversationEvents(looped)).not.toThrow();
    expect(chatgptConversationEvents({ ...conversation, current_node: undefined }).at(-1)?.text).toBe('Also basil.');
  });

  it('names calls to tools and drops reasoning', () => {
    const events = chatgptConversationEvents({
      current_node: 'b',
      mapping: {
        a: node('a', null, ['b'], msg('assistant', [], 1, {}, { content_type: 'thoughts' })),
        b: node('b', 'a', [], msg('assistant', [], 2, { recipient: 'python' }, { content_type: 'code', language: 'python', text: 'SECRET CODE' })),
      },
    });
    expect(events).toEqual([{ at: '1970-01-01T00:00:02.000Z', kind: 'step', tool: 'python', summary: 'python' }]);
  });

  it('makes transcript parts for the client chatgpt', () => {
    const dir = folder('gpt');
    writeFileSync(join(dir, 'conversations.json'), JSON.stringify([conversation]));
    const [one] = [...chatgptExportTranscripts(dir)];
    expect(one?.parts[0]?.name).toBe('transcript-chatgpt-20260105-abc12345-0001.md');
    expect(one?.parts[0]?.text).toContain('# chatgpt session transcript');
    expect(one?.parts[0]?.text).toContain('**ChatGPT:** Tomatoes.');
  });
});

describe('Beads', () => {
  const lines = [
    { id: 'bd-a1', title: 'Build the base', description: 'Frame and legs', status: 'closed', acceptance_criteria: 'it stands', dependencies: [] },
    { id: 'bd-a2', title: 'Add shelves', description: '', status: 'in_progress', dependencies: [{ issue_id: 'bd-a2', depends_on_id: 'bd-a1', type: 'blocks' }, { issue_id: 'bd-a2', depends_on_id: 'bd-epic', type: 'parent-child' }, { issue_id: 'bd-a2', depends_on_id: 'bd-a1', type: 'related' }] },
    { id: 'bd-epic', title: 'The whole bench', status: 'open', issue_type: 'epic' },
    { id: 'bd-a3', title: 'Paint', status: 'blocked', dependencies: [{ issue_id: 'bd-a3', depends_on_id: 'bd-gone', type: 'blocks' }] },
    { id: 'bd-old', title: 'Removed', status: 'tombstone' },
  ].map((issue) => JSON.stringify(issue));

  it('maps tasks, waits, parent and state, and says what a person has to add', () => {
    const draft = parseBeadsIssues(`${lines.join('\n')}\nnot json\n`);
    expect(draft.units.map((u) => u.key)).toEqual(['bd-a1', 'bd-a2', 'bd-epic', 'bd-a3']);
    expect(draft.units[0]).toEqual({ key: 'bd-a1', task: 'Build the base\n\nFrame and legs\nAcceptance: it stands', paths: [], waits_for: [], check: null, proves_goal: false, parent: null, state: 'completed', note: null });
    expect(draft.units[1]).toMatchObject({ waits_for: ['bd-a1'], parent: 'bd-epic', state: 'open', note: 'In progress in Beads.', task: 'Add shelves' });
    expect(draft.units[3]).toMatchObject({ waits_for: [], note: 'Marked blocked in Beads.' });
    expect(draft.units.some((u) => u.proves_goal)).toBe(false);
    const text = draft.warnings.join('\n');
    expect(text).toContain('No unit proves the goal');
    expect(text).toContain('bd-a3: waits for bd-gone');
    expect(text).toContain('bd-old: deleted in Beads');
    expect(text).toContain('Line 6 is not valid JSON');
  });

  it('warns about a circle', () => {
    const draft = parseBeadsIssues([
      { id: 'x', title: 'X', dependencies: [{ issue_id: 'x', depends_on_id: 'y', type: 'blocks' }] },
      { id: 'y', title: 'Y', dependencies: [{ issue_id: 'y', depends_on_id: 'x', type: 'blocks' }] },
    ].map((i) => JSON.stringify(i)).join('\n'));
    expect(draft.warnings.join('\n')).toContain('in a circle');
  });

  it('finds issues.jsonl from a repository root or its .beads folder', () => {
    const repo = folder('repo');
    mkdirSync(join(repo, '.beads'));
    writeFileSync(join(repo, '.beads', 'issues.jsonl'), lines.join('\n'));
    expect(readBeads(repo).units.length).toBe(4);
    expect(readBeads(join(repo, '.beads')).units.length).toBe(4);
    expect(() => readBeads(folder('norepo'))).toThrow(/no .beads folder/);
    const bare = folder('bare');
    mkdirSync(join(bare, '.beads'));
    expect(() => readBeads(bare)).toThrow(/Export the issues/);
  });
});
