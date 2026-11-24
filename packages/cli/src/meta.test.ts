import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { routedVerbs } from './commands.js';
import { metaOutput, packageVersion, renderCommandHelp } from './meta.js';
import { renderHelp } from './help.js';

const PACKAGE_VERSION = (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version;

describe('metaOutput', () => {
  it('prints only the package version for --version and -v', () => {
    expect(packageVersion()).toBe(PACKAGE_VERSION);
    expect(metaOutput(['--version'])).toBe(`${PACKAGE_VERSION}\n`);
    expect(metaOutput(['-v'])).toBe(`${PACKAGE_VERSION}\n`);
  });

  it('prints the whole help for --help, -h and help', () => {
    for (const flag of ['--help', '-h', 'help']) expect(metaOutput([flag])).toBe(renderHelp());
  });

  it('prints a command own help section for --help or -h anywhere after it', () => {
    const agent = renderCommandHelp('agent') as string;
    expect(agent).toContain('agent show');
    expect(agent).not.toContain('passport issue');
    expect(metaOutput(['agent', '--help'])).toBe(agent);
    // A subcommand's own --help is that subcommand's section, not the whole command's.
    const show = metaOutput(['agent', 'show', 'my-agent', '-h']) as string;
    expect(show).toContain('agent show');
    expect(show).not.toContain('agent register');
    expect(show).toBe(renderCommandHelp('agent', undefined, 'show'));
    expect(metaOutput(['agents', '--help'])).toBe(agent);
  });

  it('leaves everything else to the router', () => {
    expect(metaOutput([])).toBeNull();
    expect(metaOutput(['agent', 'list'])).toBeNull();
    expect(metaOutput(['agent', 'list', '-v'])).toBeNull();
    expect(metaOutput(['nonsense', '--help'])).toBeNull();
  });

  it('has a help section for every command the router accepts', () => {
    for (const verb of routedVerbs()) {
      const text = renderCommandHelp(verb);
      expect(text, verb).not.toBeNull();
    }
  });

  it('lists the quickstart flags', () => {
    const text = renderCommandHelp('quickstart') as string;
    expect(text).toContain('--provider');
    expect(text).toContain('--agent');
  });
});

describe('the real entry point', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.resetModules();
  });

  async function run(args: string[]): Promise<{ out: string; exit: number | null }> {
    const saved = process.argv.slice(2);
    process.argv.splice(2, process.argv.length - 2, ...args);
    let out = '';
    let exit: number | null = null;
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
      out += String(chunk);
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
      exit = code ?? 0;
      throw new Error('exit');
    }) as never);
    vi.resetModules();
    try {
      await import('./index.js');
      await vi.waitFor(() => expect(out.length > 0 || exit !== null).toBe(true), { timeout: 5000 });
    } finally {
      process.argv.splice(2, process.argv.length - 2, ...saved);
    }
    return { out, exit };
  }

  it('prints the version and exits 0', async () => {
    for (const flag of ['--version', '-v']) {
      const { out, exit } = await run([flag]);
      expect(out).toBe(`${PACKAGE_VERSION}\n`);
      expect(exit).toBeNull();
    }
  }, 120_000);

  it('prints every command own help with --help and -h, before any sign-in or input check', async () => {
    for (const verb of routedVerbs()) {
      for (const flag of ['--help', '-h']) {
        const { out, exit } = await run([verb, flag]);
        expect(exit, `${verb} ${flag}`).toBeNull();
        expect(out, `${verb} ${flag}`).toBe(renderCommandHelp(verb));
      }
    }
  }, 120_000);
});
