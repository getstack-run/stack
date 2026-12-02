import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { API_URL } from '../api.js';
import { positional, takeSwitch } from '../account-args.js';
import { invokeHint } from '../auth.js';
import { chatgptExportTranscripts } from './imports/chatgpt-export.js';
import { claudeExportTranscripts, type ImportedTranscript } from './imports/claude-export.js';
import { ExportReadError } from './imports/json-array.js';
import { BRAIN_BATCH, fetchApi, type Uploader } from './http.js';
import { importsFile, readJson, workPaths, writeJson, type WorkPaths } from './local.js';
import { confirmYes, type ConfirmOptions } from './prompt.js';
import { out } from './render.js';
import { TokenSource } from './token-source.js';
import { sdkUploader } from './uploader.js';
import { importBeads, type UnitsOptions } from './units.js';
import { extractZipEntry, listZip } from './zip.js';

/** `import claude|chatgpt <path>` and `import beads <repository>`. */

export const INCLUDED_ACTIONS_PER_MONTH = 2000;
const CONVERSATION_FILE = /^conversations(?:-\d+)?\.json$/;

export interface ImportOptions extends UnitsOptions {
  paths?: WorkPaths;
  confirm?: ConfirmOptions;
  uploader?: Uploader;
  tempRoot?: string;
}

/** The export as something the readers take: a folder or file as it is, a zip's conversation files extracted to a temporary folder. */
export async function openExport(path: string, tempRoot: string = tmpdir()): Promise<{ path: string; cleanup: () => void }> {
  let stat;
  try {
    stat = statSync(path);
  } catch {
    throw new ExportReadError(`${path} does not exist.`);
  }
  if (stat.isDirectory() || !/\.zip$/i.test(path)) return { path, cleanup: () => undefined };
  const entries = listZip(path).filter((entry) => CONVERSATION_FILE.test(basename(entry.name)));
  if (entries.length === 0) throw new ExportReadError('There is no conversations.json in this zip.');
  const folder = mkdtempSync(join(tempRoot, 'stack-import-'));
  try {
    for (const entry of entries) await extractZipEntry(path, entry, join(folder, basename(entry.name)));
  } catch (error) {
    rmSync(folder, { recursive: true, force: true });
    throw error;
  }
  return { path: folder, cleanup: () => rmSync(folder, { recursive: true, force: true }) };
}

const transcriptsOf = (kind: 'claude' | 'chatgpt', path: string): Generator<ImportedTranscript> =>
  kind === 'claude' ? claudeExportTranscripts(path) : chatgptExportTranscripts(path);

export interface ImportPlan {
  conversations: number;
  parts: number;
  bytes: number;
  skipped: number;
  uploads: number;
  brainCalls: number;
  actions: number;
}

export function planImport(kind: 'claude' | 'chatgpt', path: string, done: ReadonlySet<string>): ImportPlan {
  let conversations = 0;
  let parts = 0;
  let bytes = 0;
  let skipped = 0;
  for (const transcript of transcriptsOf(kind, path)) {
    conversations += 1;
    for (const part of transcript.parts) {
      if (done.has(part.name)) skipped += 1;
      else {
        parts += 1;
        bytes += Buffer.byteLength(part.text, 'utf8');
      }
    }
  }
  const brainCalls = Math.ceil(parts / BRAIN_BATCH);
  return { conversations, parts, bytes, skipped, uploads: parts, brainCalls, actions: parts + brainCalls };
}

export async function importConversations(kind: 'claude' | 'chatgpt', argv: string[], options: ImportOptions = {}): Promise<void> {
  const args = [...argv];
  const yes = takeSwitch(args, '--yes');
  const source = positional(args, 'export path');
  const paths = options.paths ?? workPaths();
  const store = readJson<{ done?: Record<string, string> }>(importsFile(paths)) ?? {};
  const done: Record<string, string> = store.done ?? {};

  const opened = await openExport(source, options.tempRoot);
  try {
    const plan = planImport(kind, opened.path, new Set(Object.keys(done)));
    out(`Found ${plan.conversations} conversation${plan.conversations === 1 ? '' : 's'}: ${plan.parts} transcript part${plan.parts === 1 ? '' : 's'} to upload, ${(plan.bytes / 1024 / 1024).toFixed(1)} MiB${plan.skipped ? `, ${plan.skipped} already imported and skipped` : ''}.`);
    out(`Sending them uses ${plan.actions} metered action${plan.actions === 1 ? '' : 's'} (${plan.uploads} file upload${plan.uploads === 1 ? '' : 's'} and ${plan.brainCalls} brain add call${plan.brainCalls === 1 ? '' : 's'}), against ${INCLUDED_ACTIONS_PER_MONTH.toLocaleString('en-US')} included a month. The files are private to you; secret-shaped text is cut out here first.`);
    if (plan.parts === 0) {
      out('Nothing to send.');
      return;
    }
    const answer = await confirmYes('Type "yes" to send them: ', { ...options.confirm, yes: yes || options.confirm?.yes });
    if (answer.needsTerminal) throw new Error('Nothing was sent: importing needs you to type "yes" at a terminal, or --yes.');
    if (!answer.ok) throw new Error('Nothing was sent.');

    let uploader = options.uploader;
    if (!uploader) {
      const tokens = new TokenSource({ stackDir: paths.stackDir, apiUrl: API_URL });
      uploader = sdkUploader(tokens, API_URL, fetchApi(tokens, API_URL));
    }
    let uploaded = 0;
    let added = 0;
    let waiting: string[] = [];
    const flush = async (): Promise<void> => {
      if (waiting.length === 0) return;
      await (uploader as Uploader).addToBrain(waiting);
      added += waiting.length;
      waiting = [];
    };
    try {
      for (const transcript of transcriptsOf(kind, opened.path)) {
        for (const part of transcript.parts) {
          if (done[part.name]) continue;
          const id = await uploader.uploadMarkdown(part.name, part.text);
          done[part.name] = id;
          uploaded += 1;
          waiting.push(id);
          writeJson(importsFile(paths), { done });
          if (waiting.length >= BRAIN_BATCH) await flush();
        }
      }
      await flush();
    } catch (error) {
      await flush().catch(() => undefined);
      out(`Stopped after ${uploaded} upload${uploaded === 1 ? '' : 's'} and ${added} brain addition${added === 1 ? '' : 's'}. Run it again to continue; what is done is skipped.`);
      throw error;
    }
    out(`Done: ${uploaded} transcript part${uploaded === 1 ? '' : 's'} uploaded and ${added} added to the brain.`);
  } finally {
    opened.cleanup();
  }
}

export async function cmdImport(argv: string[], options: ImportOptions = {}): Promise<void> {
  const args = [...argv];
  const kind = args.shift();
  if (kind === 'claude' || kind === 'chatgpt') return importConversations(kind, args, options);
  if (kind === 'beads') return importBeads(args, options);
  throw new Error(`Invalid input: import takes claude <path>, chatgpt <path> or beads <repository folder> (try \`${invokeHint('import --help')}\`)`);
}
