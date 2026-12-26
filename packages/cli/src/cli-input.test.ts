import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { KNOWN_OPTIONS, subcommandsText, unknownCommandText, unknownOptionText } from './cli-input.js';
import { metaOutput } from './meta.js';
import { CliExit, endRunsGracefully, exit } from './exit.js';

describe('an unknown command', () => {
  it('is named, with the nearest command, and does not print the whole help', () => {
    const text = unknownCommandText('agnet')!;
    expect(text).toContain('unknown command "agnet"');
    expect(text).toContain('Did you mean "agent"?');
    expect(text.split('\n').length).toBeLessThan(4);
  });
  it('is no refusal for a real command or an alias', () => {
    expect(unknownCommandText('agent')).toBeNull();
    expect(unknownCommandText('agents')).toBeNull();
    expect(unknownCommandText('monitor')).toBeNull();
  });
});

describe('an unknown option', () => {
  it('is refused by name with the nearest option', () => {
    const text = unknownOptionText(['audit', '--limt', '5'])!;
    expect(text).toContain('unknown option "--limt"');
    expect(text).toContain('Did you mean "--limit"?');
  });
  it('lets a known option, an option with =, and everything after -- through', () => {
    expect(unknownOptionText(['audit', '--limit', '5', '--json'])).toBeNull();
    expect(unknownOptionText(['audit', '--limit=5'])).toBeNull();
    expect(unknownOptionText(['scan', '--', '--nonsense'])).toBeNull();
  });
  it('knows every option the sources read, so a real option is never refused', () => {
    const missing: string[] = [];
    for (const file of readdirSync(new URL('.', import.meta.url))) {
      if (!file.endsWith('.ts') || file.endsWith('.test.ts') || file === 'cli-input.ts') continue;
      // Every option it writes is git's own, given to git and never read from the command line.
      if (file === 'runner-source.ts') continue;
      const source = readFileSync(new URL(file, import.meta.url), 'utf8');
      for (const match of source.matchAll(/['"`](--[a-z][a-z0-9-]*[a-z0-9])['"`]/g)) {
        // `--flag` and `--return-` are fragments in comments and prefix handling, not options.
        if (!KNOWN_OPTIONS.has(match[1]!) && match[1] !== '--flag') missing.push(`${match[1]} in ${file}`);
      }
    }
    expect(missing).toEqual([]);
  });
});

describe('a command given no subcommand', () => {
  it('lists its subcommands', () => {
    const text = subcommandsText('account')!;
    expect(text).toContain('"account" needs a subcommand');
    expect(text).toContain('account list');
  });
  it('is left alone when it runs bare', () => {
    expect(subcommandsText('me')).toBeNull();
  });
});

describe('<command> <subcommand> --help', () => {
  it('prints that subcommand only', () => {
    const one = metaOutput(['account', 'list', '--help'])!;
    const all = metaOutput(['account', '--help'])!;
    expect(one).toContain('account list');
    expect(one.split('\n').length).toBeLessThan(all.split('\n').length / 4);
  });
});

describe('ending a run', () => {
  it('unwinds with the code in process.exitCode once the entry point asked for it', () => {
    const before = process.exitCode;
    endRunsGracefully();
    try {
      expect(() => exit(2)).toThrow(CliExit);
      expect(process.exitCode).toBe(2);
    } finally {
      // Bun keeps an assigned `undefined` as a non-zero exit code; 0 is the same reset on Node.
      process.exitCode = before ?? 0;
    }
  });
});
