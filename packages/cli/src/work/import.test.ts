import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api.js';
import type { Uploader } from './http.js';
import { importConversations, openExport } from './import.js';
import { importBeads } from './units.js';
import { workPaths } from './local.js';
import { extractZipEntry, listZip, ZipError } from './zip.js';

vi.mock('../api.js', async (importOriginal) => ({ ...(await importOriginal<object>()), api: vi.fn() }));

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'stack-import-test-'));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

interface Part {
  name: string;
  data: Buffer;
  method: 0 | 8;
}

/** A zip built here from stored and deflated entries, with its central directory. */
function buildZip(entries: Part[], options: { zip64?: boolean } = {}): Buffer {
  const chunks: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name);
    const body = entry.method === 8 ? deflateRawSync(entry.data) : entry.data;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(entry.method, 8);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    chunks.push(local, name, body);
    const header = Buffer.alloc(46);
    header.writeUInt32LE(0x02014b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(20, 6);
    header.writeUInt16LE(entry.method, 10);
    header.writeUInt32LE(body.length, 20);
    header.writeUInt32LE(entry.data.length, 24);
    header.writeUInt16LE(name.length, 28);
    header.writeUInt32LE(offset, 42);
    central.push(header, name);
    offset += local.length + name.length + body.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(options.zip64 ? 0xffff : entries.length, 8);
  end.writeUInt16LE(options.zip64 ? 0xffff : entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, directory, end]);
}

const sha = (data: Buffer): string => createHash('sha256').update(data).digest('hex');

describe('the zip reader', () => {
  it('round-trips stored and deflated entries', async () => {
    const small = Buffer.from('hello stored world');
    const big = Buffer.from('conversation text '.repeat(1000));
    const zip = join(root, 'a.zip');
    writeFileSync(zip, buildZip([{ name: 'readme.txt', data: small, method: 0 }, { name: 'export/conversations.json', data: big, method: 8 }, { name: 'empty.txt', data: Buffer.alloc(0), method: 0 }]));
    const entries = listZip(zip);
    expect(entries.map((entry) => entry.name)).toEqual(['readme.txt', 'export/conversations.json', 'empty.txt']);
    await extractZipEntry(zip, entries[0]!, join(root, 'out0'));
    await extractZipEntry(zip, entries[1]!, join(root, 'out1'));
    await extractZipEntry(zip, entries[2]!, join(root, 'out2'));
    expect(readFileSync(join(root, 'out0'))).toEqual(small);
    expect(readFileSync(join(root, 'out1'))).toEqual(big);
    expect(statSync(join(root, 'out2')).size).toBe(0);
  });

  it('streams an entry of more than 50 MB to a file', async () => {
    const row = `${JSON.stringify({ text: 'row of an invented conversation '.repeat(40) })},`;
    const data = Buffer.from(`[${row.repeat(60_000)}{}]`);
    expect(data.length).toBeGreaterThan(50 * 1024 * 1024);
    const zip = join(root, 'big.zip');
    writeFileSync(zip, buildZip([{ name: 'conversations.json', data, method: 8 }]));
    const [entry] = listZip(zip);
    await extractZipEntry(zip, entry!, join(root, 'big.json'));
    expect(statSync(join(root, 'big.json')).size).toBe(data.length);
    expect(sha(readFileSync(join(root, 'big.json')))).toBe(sha(data));
  }, 60_000);

  it('says to extract a zip that needs zip64, and refuses a file that is not a zip', () => {
    const zip = join(root, 'z64.zip');
    writeFileSync(zip, buildZip([{ name: 'a', data: Buffer.from('x'), method: 0 }], { zip64: true }));
    expect(() => listZip(zip)).toThrow(/zip64.*Extract it first/);
    writeFileSync(join(root, 'no.zip'), 'not a zip at all, just text that goes on for a while');
    expect(() => listZip(join(root, 'no.zip'))).toThrow(ZipError);
  });
});

const conversation = (id: string, text: string) => ({
  uuid: id,
  name: `Chat ${id}`,
  created_at: '2026-01-05T10:00:00.000000Z',
  account: { uuid: 'acct-1234' },
  chat_messages: [
    { uuid: 'm1', sender: 'human', text, created_at: '2026-01-05T10:00:00Z', content: [{ type: 'text', text }] },
    { uuid: 'm2', sender: 'assistant', text: 'Sure.', created_at: '2026-01-05T10:01:00Z', content: [{ type: 'text', text: 'Sure.' }] },
  ],
});

function fakeUploader(): Uploader & { uploads: string[]; brain: string[][] } {
  const uploads: string[] = [];
  const brain: string[][] = [];
  return {
    uploads,
    brain,
    async uploadMarkdown(name) {
      uploads.push(name);
      return `drv_${uploads.length}xxxxxxxx`;
    },
    async addToBrain(ids) {
      brain.push(ids);
    },
  };
}

describe('import claude', () => {
  const makeZip = (): string => {
    const json = Buffer.from(JSON.stringify([conversation('c0000001-aaaa-bbbb-cccc-000000000001', 'first question'), conversation('c0000002-aaaa-bbbb-cccc-000000000002', 'second question')]));
    const zip = join(root, 'export.zip');
    writeFileSync(zip, buildZip([{ name: 'users.json', data: Buffer.from('[]'), method: 0 }, { name: 'conversations.json', data: json, method: 8 }]));
    return zip;
  };
  let output: string;
  let spy: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    output = '';
    spy = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: string) => {
      output += String(chunk);
      return true;
    }) as never);
  });
  afterEach(() => spy.mockRestore());

  it('says what it will send and what it costs before anything, and sends nothing on "no" (I14)', async () => {
    const uploader = fakeUploader();
    const paths = workPaths(join(root, 'home'));
    await expect(importConversations('claude', [makeZip()], { paths, uploader, tempRoot: root, confirm: { isTTY: true, ask: async () => 'no' } })).rejects.toThrow(/Nothing was sent/);
    expect(output).toContain('Found 2 conversations: 2 transcript parts');
    expect(output).toContain('3 metered actions (2 file uploads and 1 brain add call), against 2,000 included a month');
    expect(uploader.uploads).toEqual([]);
    expect(uploader.brain).toEqual([]);
    await expect(importConversations('claude', [makeZip()], { paths, uploader, tempRoot: root, confirm: { isTTY: false } })).rejects.toThrow(/Nothing was sent/);
    expect(uploader.uploads).toEqual([]);
    expect(readdirSync(root).filter((name) => name.startsWith('stack-import-'))).toEqual([]);
  });

  it('uploads each part, adds them to the brain in a batch, and skips what an earlier run did', async () => {
    const uploader = fakeUploader();
    const paths = workPaths(join(root, 'home'));
    await importConversations('claude', [makeZip(), '--yes'], { paths, uploader, tempRoot: root });
    expect(uploader.uploads).toHaveLength(2);
    expect(uploader.uploads[0]).toMatch(/^transcript-claude-ai-20260105-c0000001-0001\.md$/);
    expect(uploader.brain).toEqual([['drv_1xxxxxxxx', 'drv_2xxxxxxxx']]);
    expect(output).toContain('Done: 2 transcript parts uploaded and 2 added to the brain.');
    await importConversations('claude', [makeZip(), '--yes'], { paths, uploader, tempRoot: root });
    expect(uploader.uploads).toHaveLength(2);
    expect(output).toContain('Nothing to send.');
  });

  it('opens a zip into a temporary folder and removes it afterwards', async () => {
    const zip = makeZip();
    const opened = await openExport(zip, root);
    expect(readdirSync(opened.path)).toEqual(['conversations.json']);
    opened.cleanup();
    expect(existsSync(opened.path)).toBe(false);
  });
});

describe('import beads', () => {
  it('prints the draft and sends nothing without the goal-proving unit and an outcome, then sends a draft set', async () => {
    const repo = join(root, 'repo');
    const beads = join(repo, '.beads');
    mkdirSync(beads, { recursive: true });
    writeFileSync(join(beads, 'issues.jsonl'), [{ id: 'bd-1', title: 'First task', status: 'open' }, { id: 'bd-2', title: 'Second task', status: 'closed' }].map((issue) => JSON.stringify(issue)).join('\n'));
    vi.mocked(api).mockReset();
    vi.mocked(api).mockResolvedValue({ id: 'wst_abcdefgh1234' });
    const context = { key: { key: 'folder:repo', label: 'repo', canonical: null } } as never;
    const spy = vi.spyOn(process.stdout, 'write').mockImplementation((() => true) as never);
    try {
      await expect(importBeads([repo], { context })).rejects.toThrow(/Nothing was sent.*--proves-goal.*--outcome/);
      expect(api).not.toHaveBeenCalled();
      await importBeads([repo, '--proves-goal', 'bd-2', '--outcome', 'The shelf exists.'], { context });
    } finally {
      spy.mockRestore();
    }
    const call = vi.mocked(api).mock.calls[0]!;
    expect(call[1]).toBe('/v1/work/unit-sets');
    const body = (call[2] as { body: { source: string; set: { outcome: string; units: Array<{ key: string; check: null; proves_goal: boolean }> } } }).body;
    expect(body.source).toBe('beads');
    expect(body.set.units.map((unit) => [unit.key, unit.check, unit.proves_goal])).toEqual([['bd-1', null, false], ['bd-2', null, true]]);
  });
});
