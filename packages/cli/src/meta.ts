// `--version`, `-v`, `--help` and `-h`, answered before any command runs: no sign-in, no input check, no network.
// Pure apart from reading this package's own package.json, so the tests can call it directly.

import { readFileSync } from 'node:fs';
import { COMMAND_ALIASES, COMMAND_GROUPS, commandPath, commandVerb } from './commands.js';
import { CLI_COMMAND } from './auth.js';
import { PLAIN_PALETTE, renderEntry, renderHelp, type Palette } from './help.js';

/** The version in this package's package.json (next to `dist/` when installed, next to `src/` in the repo). */
export function packageVersion(): string {
  const raw: unknown = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const version = typeof raw === 'object' && raw !== null ? (raw as { version?: unknown }).version : undefined;
  if (typeof version !== 'string') throw new Error('the CLI package.json has no version.');
  return version;
}

const HELP_FLAGS = new Set(['--help', '-h']);

/** The names a command answers to: its registry verb and every alias of it. */
function namesOf(verb: string): string[] {
  const aliases = Object.entries(COMMAND_ALIASES).flatMap(([name, list]) =>
    name === verb || list.includes(verb) ? [name, ...list] : [],
  );
  return [...new Set([verb, ...aliases])];
}

/** The help section of one command: every registry entry of its verb, or null for a word the CLI does not know. */
export function renderCommandHelp(word: string, p: Palette = PLAIN_PALETTE, sub?: string): string | null {
  const names = namesOf(word);
  let entries = COMMAND_GROUPS.flatMap((group) => group.entries).filter((entry) => names.includes(commandVerb(entry.usage)));
  if (entries.length === 0) return null;
  // `<command> <subcommand> --help` is the help of that subcommand alone; a word that is no subcommand shows the whole command.
  if (sub !== undefined) {
    const own = entries.filter((entry) => commandPath(entry.usage).split(' ').slice(1)[0] === sub);
    if (own.length > 0) entries = own;
  }
  const lines = [`${p.white}Usage${p.reset}`, ...entries.flatMap((entry) => renderEntry(entry, p)), ''];
  lines.push(`Run ${CLI_COMMAND} --help for every command and the options they share.`);
  return `${lines.join('\n')}\n`;
}

/**
 * What the arguments (everything after the program name) ask for without running a command, or null when they ask for
 * a command. `--version` and `-v` count only as the first argument; `--help` and `-h` count anywhere.
 */
export function metaOutput(args: readonly string[], p: Palette = PLAIN_PALETTE, apiUrl?: string): string | null {
  const first = args[0];
  if (first === '--version' || first === '-v') return `${packageVersion()}\n`;
  if (first === undefined) return null;
  if (HELP_FLAGS.has(first) || first === 'help') return renderHelp(p, apiUrl);
  if (!args.some((arg) => HELP_FLAGS.has(arg))) return null;
  const sub = args[1] !== undefined && !args[1].startsWith('-') ? args[1] : undefined;
  return renderCommandHelp(first, p, sub);
}
