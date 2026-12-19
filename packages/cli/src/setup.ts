import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, posix, win32 } from 'node:path';
import { stdout, stderr } from 'node:process';
import { createInterface } from 'node:readline/promises';
import { invokeHint } from './auth.js';

const STACK_MCP_URL = 'https://mcp.getstack.run/mcp';

/**
 * The URL a client is configured with. By default the plain one; `groups` (the value of `--groups`) adds the tool groups the
 * session starts with, `https://mcp.getstack.run/mcp?groups=agents,messaging`, for a client that does not refresh its tool list
 * when a model asks for more: the server lists those groups from the first list.
 */
export function stackMcpUrl(groups?: string): string {
  return groups ? `${STACK_MCP_URL}?groups=${groups}` : STACK_MCP_URL;
}

export type SupportedMcpClient = 'claude' | 'codex' | 'cursor' | 'zed' | 'claude-desktop';

interface DetectedClient {
  id: SupportedMcpClient;
  label: string;
  /** The client's own command, for the clients setup configures by running it (Claude Code, Codex). */
  executable?: string;
}

interface CommandResult {
  status: number;
  stdout: string;
  stderr: string;
}

/** Every client setup knows, in the order it lists and configures them. */
const CLIENTS: ReadonlyArray<{ id: SupportedMcpClient; label: string }> = [
  { id: 'claude', label: 'Claude Code' },
  { id: 'codex', label: 'Codex' },
  { id: 'cursor', label: 'Cursor' },
  { id: 'zed', label: 'Zed' },
  { id: 'claude-desktop', label: 'Claude Desktop' },
];

const CLIENT_NAMES = 'claude, codex, cursor, zed, claude-desktop';

/** What detection may look at: the machine, passed in so tests can describe any platform. */
export interface DetectionHost {
  platform: NodeJS.Platform;
  home: string;
  env: Readonly<Record<string, string | undefined>>;
  exists(path: string): boolean;
  /** The full path of a command on PATH, or undefined. */
  which(command: string): string | undefined;
}

function pathsFor(platform: NodeJS.Platform): typeof posix {
  return platform === 'win32' ? win32 : posix;
}

/** The roaming application-data folder on Windows. */
function appData(host: Pick<DetectionHost, 'home' | 'env'>): string {
  return host.env['APPDATA'] ?? win32.join(host.home, 'AppData', 'Roaming');
}

function localAppData(host: Pick<DetectionHost, 'home' | 'env'>): string {
  return host.env['LOCALAPPDATA'] ?? win32.join(host.home, 'AppData', 'Local');
}

/** The XDG configuration folder on Linux. */
function linuxConfigHome(host: Pick<DetectionHost, 'home' | 'env'>): string {
  return host.env['XDG_CONFIG_HOME'] || posix.join(host.home, '.config');
}

/** Zed's user settings file: ~/.config/zed on macOS and Linux (XDG_CONFIG_HOME on Linux), %APPDATA%\Zed on Windows. */
export function zedSettingsPath(host: Pick<DetectionHost, 'platform' | 'home' | 'env'>): string {
  if (host.platform === 'win32') return win32.join(appData(host), 'Zed', 'settings.json');
  const base = host.platform === 'linux' ? linuxConfigHome(host) : posix.join(host.home, '.config');
  return posix.join(base, 'zed', 'settings.json');
}

/**
 * Where each client leaves a trace when it is installed, besides its command on PATH. Cursor's `cursor` command and Zed's `zed`
 * command are optional on macOS, and Claude Desktop has no command at all, so their folders count too.
 */
function installTraces(id: SupportedMcpClient, host: DetectionHost): string[] {
  const p = pathsFor(host.platform);
  const home = host.home;
  switch (id) {
    case 'cursor':
      if (host.platform === 'win32') {
        return [p.join(home, '.cursor'), p.join(localAppData(host), 'Programs', 'cursor'), p.join(appData(host), 'Cursor')];
      }
      if (host.platform === 'darwin') {
        return [p.join(home, '.cursor'), '/Applications/Cursor.app', p.join(home, 'Applications', 'Cursor.app'), p.join(home, 'Library', 'Application Support', 'Cursor')];
      }
      return [p.join(home, '.cursor'), p.join(linuxConfigHome(host), 'Cursor')];
    case 'zed':
      if (host.platform === 'win32') return [p.dirname(zedSettingsPath(host)), p.join(localAppData(host), 'Programs', 'Zed')];
      if (host.platform === 'darwin') return [p.dirname(zedSettingsPath(host)), '/Applications/Zed.app', p.join(home, 'Applications', 'Zed.app')];
      return [p.dirname(zedSettingsPath(host))];
    case 'claude-desktop':
      if (host.platform === 'win32') return [p.join(appData(host), 'Claude'), p.join(localAppData(host), 'AnthropicClaude')];
      if (host.platform === 'darwin') {
        return ['/Applications/Claude.app', p.join(home, 'Applications', 'Claude.app'), p.join(home, 'Library', 'Application Support', 'Claude')];
      }
      return [p.join(linuxConfigHome(host), 'Claude')];
    default:
      return [];
  }
}

/** Claude Code's own installers put the command here, which is not always on PATH. */
function claudeCodeExecutables(host: DetectionHost): string[] {
  const p = pathsFor(host.platform);
  if (host.platform === 'win32') return [p.join(host.home, '.local', 'bin', 'claude.exe')];
  return [p.join(host.home, '.local', 'bin', 'claude'), p.join(host.home, '.claude', 'local', 'claude')];
}

/**
 * The clients installed on this machine. Claude Code and Codex are configured by running their own command, so they need it:
 * on PATH, or for Claude Code where its installer puts it. Cursor and Zed are configured by file and Claude Desktop through the
 * person's Claude account, so their install folders are enough.
 */
export function detectClients(host: DetectionHost): DetectedClient[] {
  return CLIENTS.flatMap((client): DetectedClient[] => {
    if (client.id === 'claude') {
      const executable = host.which('claude') ?? claudeCodeExecutables(host).find((path) => host.exists(path));
      return executable ? [{ ...client, executable }] : [];
    }
    if (client.id === 'codex') {
      const executable = host.which('codex');
      return executable ? [{ ...client, executable }] : [];
    }
    const commands = client.id === 'cursor' ? ['cursor'] : client.id === 'zed' ? ['zed', 'zeditor'] : [];
    const found = commands.some((command) => host.which(command) !== undefined)
      || installTraces(client.id, host).some((path) => host.exists(path));
    return found ? [{ ...client }] : [];
  });
}

/**
 * One Windows command line for a .cmd/.bat shim. Node can only start those
 * through cmd.exe, and passing an argument array with `shell: true` joins it
 * unquoted (Node warns DEP0190): `--add-mcp {"name":"stack",...}` reaches the
 * client mangled. Every argument here is a fixed string from this file, so
 * each is quoted for the C runtime that parses it, and anything cmd.exe would
 * still expand inside quotes is refused rather than escaped.
 */
export function windowsCommandLine(executable: string, args: readonly string[]): string {
  const quote = (value: string): string => {
    if (/[%!\r\n\0]/.test(value)) throw new Error('setup argument contains a character cmd.exe would expand.');
    return `"${value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
  };
  return [executable, ...args].map(quote).join(' ');
}

function run(
  executable: string,
  args: string[],
  inherit = false,
): CommandResult {
  const viaShell = process.platform === 'win32' && /\.(cmd|bat)$/i.test(executable);
  const result: SpawnSyncReturns<string> = viaShell
    ? spawnSync(windowsCommandLine(executable, args), {
      encoding: 'utf8',
      stdio: inherit ? 'inherit' : 'pipe',
      shell: true,
      windowsVerbatimArguments: true,
    })
    : spawnSync(executable, args, {
      encoding: 'utf8',
      stdio: inherit ? 'inherit' : 'pipe',
    });
  return {
    status: result.status ?? 1,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? result.error?.message ?? '',
  };
}

function findExecutable(command: string): string | undefined {
  const locator = process.platform === 'win32' ? 'where.exe' : 'which';
  const result = run(locator, [command]);
  if (result.status !== 0) return undefined;
  return result.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .sort((a, b) => {
      const rank = (value: string): number =>
        /\.exe$/i.test(value) ? 0 : /\.cmd$/i.test(value) ? 1 : /\.bat$/i.test(value) ? 2 : 3;
      return rank(a) - rank(b);
    })[0];
}

/**
 * The value of `--clients`: every argument after the flag up to the next flag,
 * joined with commas. PowerShell splits `--clients claude,cursor` into
 * separate arguments, so the CLI sees `claude cursor`. `--clients=a,b` works too.
 */
export function clientsArgument(args: string[]): string | undefined {
  const missing = `--clients requires at least one client: ${CLIENT_NAMES} or all.`;
  const joined = args.find((arg) => arg.startsWith('--clients='));
  if (joined !== undefined) {
    const value = joined.slice('--clients='.length);
    if (!value.trim()) throw new Error(missing);
    return value;
  }
  const index = args.indexOf('--clients');
  if (index === -1) return undefined;
  const values: string[] = [];
  for (const arg of args.slice(index + 1)) {
    if (arg.startsWith('--')) break;
    values.push(arg);
  }
  if (values.length === 0) throw new Error(missing);
  return values.join(',');
}

/**
 * The value of `--groups`: group names after the flag up to the next flag, joined with commas (`--groups=a,b` works too),
 * lower-cased and without repeats, or `all`. Only the form is checked here; the server refuses a name that is not a group, and
 * lists the valid ones, when the client connects. Undefined when the flag is absent.
 */
export function groupsArgument(args: string[]): string | undefined {
  const missing = '--groups needs group names made of letters, digits and hyphens, separated by commas, or all (for example --groups agents,messaging).';
  const joined = args.find((arg) => arg.startsWith('--groups='));
  let raw: string;
  if (joined !== undefined) {
    raw = joined.slice('--groups='.length);
  } else {
    const index = args.indexOf('--groups');
    if (index === -1) return undefined;
    const values: string[] = [];
    for (const arg of args.slice(index + 1)) {
      if (arg.startsWith('--')) break;
      values.push(arg);
    }
    raw = values.join(',');
  }
  const names = [...new Set(raw.toLowerCase().split(/[\s,]+/).filter(Boolean))];
  if (names.length === 0 || names.some((name) => !/^[a-z][a-z0-9-]*$/.test(name))) throw new Error(missing);
  return names.includes('all') ? 'all' : names.join(',');
}

export function parseClientSelection(
  value: string,
  detected: ReadonlyArray<Pick<DetectedClient, 'id'>>,
): SupportedMcpClient[] {
  const available = new Set(detected.map((client) => client.id));
  const normalized = value.trim().toLowerCase();
  if (normalized === 'all') return [...available];

  const selected: SupportedMcpClient[] = [];
  for (const item of normalized.split(/[\s,]+/).filter(Boolean)) {
    const id = item as SupportedMcpClient;
    if (!CLIENTS.some((client) => client.id === id)) {
      throw new Error(`unsupported MCP client "${item}". Use ${CLIENT_NAMES}, or all.`);
    }
    if (!available.has(id)) {
      throw new Error(`${id} was not found on this computer.`);
    }
    if (!selected.includes(id)) selected.push(id);
  }
  if (selected.length === 0) throw new Error('select at least one MCP client.');
  return selected;
}

export function setupCommands(client: SupportedMcpClient, url: string = STACK_MCP_URL): ReadonlyArray<ReadonlyArray<string>> {
  if (client === 'claude') {
    return [
      ['mcp', 'add', '--transport', 'http', '--scope', 'user', 'stack', url],
      ['mcp', 'login', 'stack'],
      ['mcp', 'get', 'stack'],
    ];
  }
  if (client === 'codex') {
    return [
      ['mcp', 'add', 'stack', '--url', url],
      ['mcp', 'login', 'stack'],
      ['mcp', 'get', 'stack', '--json'],
    ];
  }
  // Cursor is configured by file (mergeCursorMcpConfig), not by a command:
  // its `--add-mcp` flag is inherited from VS Code and writes a VS Code
  // `mcp.servers` entry to settings.json, which Cursor's MCP client never reads.
  return [];
}

/** Cursor's user-level MCP configuration file. */
export function cursorMcpConfigPath(home = homedir()): string {
  return join(home, '.cursor', 'mcp.json');
}

/**
 * Add STACK to Cursor's mcp.json text, keeping every other server and key.
 * Returns null when STACK is already configured at the same URL. Refuses to
 * touch a file it cannot parse, or a different server already named stack,
 * rather than overwriting the user's configuration.
 */
export function mergeCursorMcpConfig(existing: string | null, url: string = STACK_MCP_URL): string | null {
  let config: Record<string, unknown> = {};
  if (existing !== null && existing.trim() !== '') {
    try {
      config = JSON.parse(existing) as Record<string, unknown>;
    } catch {
      throw new Error(`${cursorMcpConfigPath()} is not valid JSON. Fix or move it, then run setup again.`);
    }
    if (!config || typeof config !== 'object' || Array.isArray(config)) {
      throw new Error(`${cursorMcpConfigPath()} is not a JSON object. Fix or move it, then run setup again.`);
    }
  }
  const servers = config['mcpServers'] ?? {};
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) {
    throw new Error(`mcpServers in ${cursorMcpConfigPath()} is not an object. Fix it, then run setup again.`);
  }
  const current = (servers as Record<string, unknown>)['stack'] as { url?: unknown } | undefined;
  if (current !== undefined) {
    if (current && typeof current === 'object' && current.url === url) return null;
    throw new Error('Cursor already has an MCP server named stack with a different configuration. Remove or rename it first.');
  }
  return `${JSON.stringify({ ...config, mcpServers: { ...servers, stack: { url } } }, null, 2)}\n`;
}

/**
 * What setup does to Zed's settings.json. Zed's file allows comments and trailing commas, which a JSON rewrite would drop, so
 * setup edits it only when it is plain JSON or absent; otherwise it hands the one edit to the person. A different server already
 * named stack is refused, as in Cursor's file.
 */
export type ZedMerge = { action: 'write'; text: string } | { action: 'unchanged' } | { action: 'manual' };

export function mergeZedSettings(existing: string | null, url: string = STACK_MCP_URL): ZedMerge {
  const entry = { url };
  if (existing === null || existing.trim() === '') {
    return { action: 'write', text: `${JSON.stringify({ context_servers: { stack: entry } }, null, 2)}\n` };
  }
  let config: unknown;
  try {
    config = JSON.parse(existing);
  } catch {
    return { action: 'manual' };
  }
  if (!config || typeof config !== 'object' || Array.isArray(config)) return { action: 'manual' };
  const record = config as Record<string, unknown>;
  const servers = record['context_servers'] ?? {};
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return { action: 'manual' };
  const current = (servers as Record<string, unknown>)['stack'] as { url?: unknown } | undefined;
  if (current !== undefined) {
    if (current && typeof current === 'object' && current.url === url) return { action: 'unchanged' };
    throw new Error('Zed already has a context server named stack with a different configuration. Remove or rename it first.');
  }
  return { action: 'write', text: `${JSON.stringify({ ...record, context_servers: { ...servers, stack: entry } }, null, 2)}\n` };
}

function inspectCommand(client: SupportedMcpClient): string[] | undefined {
  if (client === 'claude') return ['mcp', 'get', 'stack'];
  if (client === 'codex') return ['mcp', 'get', 'stack', '--json'];
  return undefined;
}

function liveHost(): DetectionHost {
  return { platform: process.platform, home: homedir(), env: process.env, exists: existsSync, which: findExecutable };
}

/**
 * Which clients to configure without asking: the ones named with --clients, or with no terminal to ask in (an AI agent running
 * setup) every client found. Undefined means ask.
 */
export function clientsWithoutAsking(
  detected: readonly DetectedClient[],
  requested: string | undefined,
  interactive: boolean,
): DetectedClient[] | undefined {
  if (requested) {
    const selected = new Set(parseClientSelection(requested, detected));
    return detected.filter((client) => selected.has(client.id));
  }
  return interactive ? undefined : [...detected];
}

export function allClientsNote(detected: ReadonlyArray<Pick<DetectedClient, 'label'>>): string {
  const labels = detected.map((client) => client.label);
  if (labels.length === 1) return `Setup found ${labels[0]}.\n`;
  const list = `${labels.slice(0, -1).join(', ')} and ${labels[labels.length - 1]}`;
  return `Setup found ${list}. With no terminal to ask which to connect, it connects all of them.\n`;
}

async function chooseClients(detected: DetectedClient[], requested?: string): Promise<DetectedClient[]> {
  const interactive = process.stdin.isTTY === true;
  const chosen = clientsWithoutAsking(detected, requested, interactive);
  if (chosen) {
    if (!requested) stdout.write(allClientsNote(detected));
    return chosen;
  }

  stdout.write('\nDetected MCP clients:\n\n');
  detected.forEach((client, index) => stdout.write(`  ${index + 1}. ${client.label}\n`));
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = (await rl.question('\nChoose one or several clients. Use numbers separated by commas, or press Enter for all: ')).trim();
    if (answer === '') return detected;
    const selectedIndexes = new Set(
      answer.split(',').map((part) => Number.parseInt(part.trim(), 10) - 1),
    );
    if ([...selectedIndexes].some((index) => !Number.isInteger(index) || !detected[index])) {
      throw new Error('the client selection is not valid.');
    }
    return detected.filter((_client, index) => selectedIndexes.has(index));
  } finally {
    rl.close();
  }
}

function configuredAtStackUrl(client: DetectedClient, executable: string, url: string): boolean {
  const inspect = inspectCommand(client.id);
  if (!inspect) return false;
  const result = run(executable, inspect);
  if (result.status !== 0) return false;
  if (!result.stdout.includes(url)) {
    throw new Error(
      `${client.label} already has an MCP server named stack with a different URL. Remove or rename it first.`,
    );
  }
  if (client.id === 'claude' && !/^\s*Scope:\s*User\b/im.test(result.stdout)) {
    return false;
  }
  return true;
}

function claudeConnectionIsLive(client: DetectedClient, executable: string): boolean {
  if (client.id !== 'claude') return false;
  const result = run(executable, ['mcp', 'get', 'stack']);
  return result.status === 0 && /^\s*Status:\s*.*Connected\b/im.test(result.stdout);
}

/**
 * The stack server's auth_status from `codex mcp list --json`, or undefined
 * when it cannot be read. Codex signs in by itself when `mcp add` detects
 * OAuth, so setup must not start a second sign-in after it.
 */
export function codexAuthStatus(listJson: string): string | undefined {
  try {
    const servers = JSON.parse(listJson) as Array<{ name?: unknown; auth_status?: unknown }>;
    const stack = Array.isArray(servers) ? servers.find((server) => server?.name === 'stack') : undefined;
    return typeof stack?.auth_status === 'string' ? stack.auth_status : undefined;
  } catch {
    return undefined;
  }
}

/** Signed in only when Codex reports a status other than not_logged_in. Unknown counts as signed out. */
export function codexIsSignedIn(status: string | undefined): boolean {
  return status !== undefined && status !== 'not_logged_in' && status !== 'unsupported';
}

function codexConnectionIsLive(client: DetectedClient, executable: string): boolean {
  if (client.id !== 'codex') return false;
  const result = run(executable, ['mcp', 'list', '--json']);
  return result.status === 0 && codexIsSignedIn(codexAuthStatus(result.stdout));
}

/**
 * `claude mcp login` refuses to start when stdin is not a terminal, which is
 * the case whenever an AI client runs setup for the user. Setup then leaves
 * the sign-in to the person, in their next Claude Code session.
 */
export function signInMode(client: SupportedMcpClient, stdinIsTTY: boolean): 'login' | 'hand-off' {
  return client === 'claude' && !stdinIsTTY ? 'hand-off' : 'login';
}

/** A step setup cannot take, for the person: which client it is for and what to do. */
export interface PersonStep {
  client: string;
  step: string;
}

export function claudeCodeSignInStep(): string {
  return 'open a new Claude Code session, type /mcp, choose stack and approve STACK in the browser. (Or run in a terminal: claude mcp login stack)';
}

export function cursorSignInStep(): string {
  return 'restart Cursor, or open Cursor Settings > MCP, and sign in to stack when it asks.';
}

export function zedSignInStep(): string {
  return "open Zed's Agent panel and sign in to stack when it asks.";
}

export function zedManualStep(path: string, url: string): string {
  return `add "stack": { "url": "${url}" } under "context_servers" in ${path}, then open Zed's Agent panel and sign in to stack when it asks. Setup does not rewrite a settings file that has comments.`;
}

export function claudeDesktopStep(url: string): string {
  return `open https://claude.ai/customize/connectors, choose Add, then Add custom connector, paste ${url} and sign in. Claude Desktop keeps remote servers in your Claude account, so setup cannot add STACK there for you.`;
}

/**
 * What is left after setup, in one place at the end, so an AI agent that ran setup has one block to pass on. Every step is a
 * browser sign-in or a click in a client's settings, which only the person can do.
 */
export function nextStepsMessage(steps: readonly PersonStep[], ranWithoutTerminal: boolean): string {
  if (steps.length === 0) return '';
  const one = steps.length === 1;
  const lines = ['', one ? 'One step is left for you:' : 'Steps left for you:'];
  for (const { client, step } of steps) lines.push(`  ${client}: ${step}`);
  if (ranWithoutTerminal) {
    lines.push('', `If you are an AI agent running setup, ask your human to do ${one ? 'this step' : 'these steps'} now. Signing in needs a person at a browser.`);
  }
  lines.push('', 'Then ask the agent: List my STACK agents. An empty list means the connection works.', '');
  return lines.join('\n');
}

function writeFileAtomically(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const temp = `${path}.${process.pid}.tmp`;
  writeFileSync(temp, text, 'utf8');
  renameSync(temp, path);
}

/** Configures one client and returns the step left for the person, if any. */
function configureClient(client: DetectedClient, url: string): PersonStep | undefined {
  stdout.write(`\n${client.label}:\n`);
  const leave = (step: string): PersonStep => ({ client: client.label, step });

  if (client.id === 'claude-desktop') {
    stdout.write('  Not added: Claude Desktop adds remote MCP servers only through your Claude account. See the step below.\n');
    return leave(claudeDesktopStep(url));
  }

  if (client.id === 'zed') {
    const path = zedSettingsPath(liveHost());
    const merged = mergeZedSettings(existsSync(path) ? readFileSync(path, 'utf8') : null, url);
    if (merged.action === 'manual') {
      stdout.write(`  Not changed: ${path} has comments or other text setup does not edit. See the step below.\n`);
      return leave(zedManualStep(path, url));
    }
    if (merged.action === 'unchanged') {
      stdout.write(`  STACK already uses ${url} in ${path}.\n`);
    } else {
      writeFileAtomically(path, merged.text);
      stdout.write(`  Added STACK at ${url} to ${path}.\n`);
    }
    return leave(zedSignInStep());
  }

  if (client.id === 'cursor') {
    const path = cursorMcpConfigPath();
    const merged = mergeCursorMcpConfig(existsSync(path) ? readFileSync(path, 'utf8') : null, url);
    if (merged === null) {
      stdout.write(`  STACK already uses ${url} in ${path}.\n`);
    } else {
      writeFileAtomically(path, merged);
      stdout.write(`  Added STACK at ${url} to ${path}.\n`);
    }
    return leave(cursorSignInStep());
  }

  const executable = client.executable;
  if (!executable) throw new Error(`the ${client.label} command was not found.`);
  const commands = setupCommands(client.id, url);
  const commandAt = (index: number): string[] => {
    const command = commands[index];
    if (!command) throw new Error(`no setup command exists for ${client.label}.`);
    return [...command];
  };

  if (configuredAtStackUrl(client, executable, url)) {
    stdout.write(`  STACK already uses ${url}.\n`);
  } else {
    const add = run(executable, commandAt(0), true);
    if (add.status !== 0) throw new Error(`${client.label} did not accept the MCP configuration.`);
    stdout.write(`  Added STACK at ${url}.\n`);
  }

  const interactive = process.stdin.isTTY === true;
  if (claudeConnectionIsLive(client, executable) || codexConnectionIsLive(client, executable)) {
    stdout.write('  The STACK sign-in is active.\n');
  } else if (signInMode(client.id, interactive) === 'hand-off') {
    stdout.write('  Not signed in yet: Claude Code signs in only from its own session. See the step below.\n');
    return leave(claudeCodeSignInStep());
  } else {
    stdout.write(interactive ? '  Starting STACK sign-in.\n' : `  ${client.label} opens a browser to sign in to STACK. Approve it there.\n`);
    const login = run(executable, commandAt(1), true);
    if (login.status !== 0) {
      throw new Error(`${client.label} did not complete STACK sign-in. Run in a terminal: ${client.id} mcp login stack`);
    }
  }

  const verify = run(executable, commandAt(2));
  if (verify.status !== 0) throw new Error(`${client.label} could not read the STACK MCP configuration.`);
  if (client.id === 'claude') {
    if (!/^\s*Status:\s*.*Connected\b/im.test(verify.stdout)) {
      throw new Error('Claude Code did not report a live STACK connection.');
    }
    stdout.write('  Claude Code confirmed the STACK server connection.\n');
    stdout.write('  In a new Claude Code session, enter: List my STACK agents.\n');
  } else {
    stdout.write('  Codex confirmed the STACK server configuration.\n');
    stdout.write('  Start a new Codex session. Then enter: List my STACK agents.\n');
  }
  return undefined;
}

/**
 * What setup says when no MCP client is installed: every way forward, each
 * something the user can do now.
 */
export function noClientMessage(): string {
  return [
    'error: no supported MCP client was found.',
    `  Setup connects Claude Code, Codex, Cursor and Zed. Install one, then run: ${invokeHint('setup')}`,
    `  For any other MCP client, add ${STACK_MCP_URL} as a remote MCP server and sign in when it asks.`,
    `  To use STACK from this terminal instead, sign in: ${invokeHint('auth login')}`,
    '',
  ].join('\n');
}

export async function cmdSetup(args: string[]): Promise<void> {
  let requested: string | undefined;
  let url: string;
  try {
    requested = clientsArgument(args);
    url = stackMcpUrl(groupsArgument(args));
  } catch (error) {
    stderr.write(`error: ${(error as Error).message}\n`);
    process.exitCode = 2;
    return;
  }

  const detected = detectClients(liveHost());
  if (detected.length === 0) {
    stderr.write(noClientMessage());
    process.exitCode = 1;
    return;
  }

  let selected: DetectedClient[];
  try {
    selected = await chooseClients(detected, requested);
  } catch (error) {
    stderr.write(`error: ${(error as Error).message}\n`);
    process.exitCode = 2;
    return;
  }

  let failures = 0;
  const steps: PersonStep[] = [];
  for (const client of selected) {
    try {
      const step = configureClient(client, url);
      if (step) steps.push(step);
    } catch (error) {
      failures += 1;
      stderr.write(`  error: ${(error as Error).message}\n`);
    }
  }
  stdout.write(nextStepsMessage(steps, process.stdin.isTTY !== true));
  if (failures > 0) process.exitCode = 1;
}
