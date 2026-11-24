// What the command line says before any command runs: a word that is no command, an option that exists nowhere in the CLI,
// and a command that needs a subcommand and was given none. Pure, so the tests can call it directly.

import { COMMAND_GROUPS, OPTION_SECTIONS, routedVerbs } from './commands.js';
import { CLI_COMMAND } from './auth.js';
import { renderCommandHelp } from './meta.js';

/**
 * Options a command reads that its registry usage line leaves out. `cli-input.test.ts` fails on any `--option` the
 * sources read that is in neither the registry nor this list, so it cannot drift.
 */
const READ_BUT_NOT_LISTED = [
  '--help', '--version', '--control-ref',
  '--passport-token', '--token', '--on-warning', '--on-critical', '--credential-access', '--skill-access-mode',
  '--twin-policy', '--twin-llm-model', '--icon-url', '--allowed-skills', '--identity-claims', '--synthetic',
  '--clear-twin-llm-model', '--clear-icon', '--force', '--governance-approval-id', '--secret-stdin', '--jti',
  '--intent-claim-ref', '--no-persist', '--counterparties', '--coverage-cap-cents', '--max-actions',
  '--max-dropoff-bytes', '--max-duration-seconds', '--max-concurrent-intents', '--missions', '--tier', '--session',
  '--checkpoint-interval', '--estimated-duration', '--intent-refs-file', '--scopes-file', '--will-delegate',
  '--parent-token', '--wallet-key', '--key', '--private-key', '--api-key', '--webhook-secret', '--key-stdin',
  '--front-file', '--back-file', '--host', '--constraints-file', '--intents-file', '--alternatives-file',
  '--transport', '--add-mcp', '--result-file',
] as const;

/** Every `--option` any command of the CLI takes. */
export const KNOWN_OPTIONS: ReadonlySet<string> = (() => {
  const known = new Set<string>(READ_BUT_NOT_LISTED);
  const text = JSON.stringify([COMMAND_GROUPS, OPTION_SECTIONS]);
  for (const match of text.matchAll(/--[a-z][a-z0-9-]*/g)) known.add(match[0]);
  return known;
})();

function distance(a: string, b: string): number {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    let diagonal = row[0]!;
    row[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const above = row[j]!;
      row[j] = Math.min(above + 1, row[j - 1]! + 1, diagonal + (a[i - 1] === b[j - 1] ? 0 : 1));
      diagonal = above;
    }
  }
  return row[b.length]!;
}

function nearest(word: string, candidates: Iterable<string>): string | null {
  let best: string | null = null;
  let bestDistance = Math.min(3, Math.ceil(word.length / 3));
  for (const candidate of candidates) {
    const d = distance(word, candidate);
    if (d < bestDistance || (d === bestDistance && best === null)) {
      best = candidate;
      bestDistance = d;
    }
  }
  return best;
}

/** The refusal of a first word that is no command, or null when it is one. */
export function unknownCommandText(word: string): string | null {
  const verbs = routedVerbs();
  if (verbs.includes(word) || ['help', 'monitor', 'register'].includes(word)) return null;
  const guess = nearest(word, verbs);
  return `error: unknown command "${word}".${guess ? ` Did you mean "${guess}"?` : ''} Run \`${CLI_COMMAND} --help\` to see every command.\n`;
}

/** The refusal of the first `--option` no command of the CLI takes, or null when every option is known. */
export function unknownOptionText(args: readonly string[]): string | null {
  const verb = args[0] ?? '';
  for (const arg of args.slice(1)) {
    if (arg === '--') return null;
    if (!/^--[A-Za-z]/.test(arg)) continue;
    const name = arg.split('=')[0]!;
    if (KNOWN_OPTIONS.has(name)) continue;
    const guess = nearest(name, KNOWN_OPTIONS);
    return `error: unknown option "${name}".${guess ? ` Did you mean "${guess}"?` : ''} Run \`${CLI_COMMAND} ${verb} --help\` to see the options of ${verb}.\n`;
  }
  return null;
}

/** Commands whose module answers a bare call with its default (a read) or its own help, though no registry line says so. */
const RUNS_BARE = new Set(['flagged-content', 'message-access', 'messages', 'pii', 'trust', 'inbound-webhook', 'partner']);

/**
 * The subcommands of a command that was given nothing after its name, when it cannot run on its own (every one of its
 * registry lines names a subcommand); null for a command that runs bare.
 */
export function subcommandsText(verb: string): string | null {
  if (RUNS_BARE.has(verb)) return null;
  const help = renderCommandHelp(verb);
  if (help === null) return null;
  const lines = COMMAND_GROUPS.flatMap((group) => group.entries).filter((entry) => {
    const path = entry.usage.split(/\s(?=[<[("'-])/)[0]!;
    return path.split(' ')[0] === verb;
  });
  const runsBare = lines.some((entry) => entry.usage.split(/\s(?=[<[("'-])/)[0] === verb);
  if (runsBare || lines.length < 2) return null;
  return `error: "${verb}" needs a subcommand. These are its subcommands:\n\n${help}`;
}
