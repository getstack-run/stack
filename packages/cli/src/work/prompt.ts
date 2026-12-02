import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';

/** Asking a person to type "yes". A terminal is the only place a person is known to be there. */

export interface ConfirmOptions {
  /** `--yes` given on the command line. */
  yes?: boolean;
  /** Whether a person can answer. */
  isTTY?: boolean;
  /** Reads the answer; injected by tests. */
  ask?: (question: string) => Promise<string>;
}

export const stdinIsTTY = (): boolean => stdin.isTTY === true && stdout.isTTY === true;

async function askOnTerminal(question: string): Promise<string> {
  const readline = createInterface({ input: stdin, output: stdout });
  try {
    return await readline.question(question);
  } finally {
    readline.close();
  }
}

/**
 * True when the person typed "yes" on a terminal, or `--yes` was given. Without a terminal and without `--yes` the
 * answer is no and `needsTerminal` says so.
 */
export async function confirmYes(question: string, options: ConfirmOptions = {}): Promise<{ ok: boolean; needsTerminal: boolean }> {
  if (options.yes) return { ok: true, needsTerminal: false };
  const tty = options.isTTY ?? stdinIsTTY();
  if (!tty) return { ok: false, needsTerminal: true };
  const answer = await (options.ask ?? askOnTerminal)(question);
  return { ok: answer.trim().toLowerCase() === 'yes', needsTerminal: false };
}
