import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { watchdogLine } from './process-watchdog.js';

// Each case is a real child process (`node`, never this runner's own binary: the point is Node's own threads and signals). The child
// loads the BUILT modules, so `pnpm --filter @stack/shared build` comes first.
const DIST = fileURLToPath(new URL('../../dist/utils/', import.meta.url));
const WATCHDOG = pathToFileURL(`${DIST}process-watchdog.js`).href;
const WAIT = pathToFileURL(`${DIST}provider-wait.js`).href;

interface ChildResult {
  code: number | null;
  signal: string | null;
  out: string;
  err: string;
  ms: number;
}

// The scripts are files, not `node -e`: that is how the apps start, and a watchdog thread started from `-e` code does not act.
const scriptDir = mkdtempSync(join(tmpdir(), 'stack-watchdog-'));
let scriptCount = 0;
afterAll(() => rmSync(scriptDir, { recursive: true, force: true }));

function runChild(script: string, limitMs: number): Promise<ChildResult> {
  if (!existsSync(`${DIST}process-watchdog.js`)) throw new Error('packages/shared/dist is missing: run "pnpm --filter @stack/shared build" first');
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const file = join(scriptDir, `child-${(scriptCount += 1)}.mjs`);
    writeFileSync(file, script);
    const child = spawn('node', [file], {
      env: { PATH: process.env['PATH'], ...(process.env['SystemRoot'] ? { SystemRoot: process.env['SystemRoot'] } : {}), STACK_WATCHDOG_STALE_MS: '1500' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    child.stdout.on('data', (d: Buffer) => (out += d.toString()));
    child.stderr.on('data', (d: Buffer) => (err += d.toString()));
    // A child that is still running past the limit is a failure of the watchdog; it is ended so the run does not hang on it.
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`the child was still running after ${limitMs} ms\n${out}${err}`));
    }, limitMs);
    child.on('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, out, err, ms: Date.now() - started });
    });
  });
}

describe('the process watchdog', () => {
  it('ends a process whose event loop is blocked, with one fixed line', async () => {
    const result = await runChild(
      `import { startProcessWatchdog } from '${WATCHDOG}';
       startProcessWatchdog({ label: 'api', feedEveryMs: 100 });
       // Alive for a moment, then the loop is blocked for ever.
       setTimeout(() => { console.log('blocking'); for (;;); }, 300);`,
      20_000,
    );
    expect(result.out).toContain('blocking');
    // Killed from its watchdog thread: SIGKILL where signals exist, a plain failure code on Windows. Never a clean exit.
    expect(result.signal === 'SIGKILL' || (result.code !== null && result.code !== 0)).toBe(true);
    expect(result.err).toContain(watchdogLine('api').trim());
    expect(result.ms).toBeGreaterThan(1500);
  }, 30_000);

  it('leaves a process that is slow but still answering alone', async () => {
    const result = await runChild(
      `import { startProcessWatchdog } from '${WATCHDOG}';
       startProcessWatchdog({ label: 'api', feedEveryMs: 100 });
       // Busy for 400 ms out of every 500 for four seconds: slow, never stuck.
       const stop = Date.now() + 4000;
       const tick = () => {
         const until = Date.now() + 400;
         while (Date.now() < until);
         if (Date.now() < stop) setTimeout(tick, 100); else { console.log('answered'); process.exit(0); }
       };
       tick();`,
      20_000,
    );
    expect(result).toMatchObject({ code: 0, signal: null });
    expect(result.out).toContain('answered');
    expect(result.err).not.toContain('[watchdog]');
  }, 30_000);

  it('leaves a process that waits for an absent database alone: waiting is a timer, not a stuck loop', async () => {
    const result = await runChild(
      `import { startProcessWatchdog } from '${WATCHDOG}';
       import { waitForProvider, providersAway } from '${WAIT}';
       startProcessWatchdog({ label: 'api', feedEveryMs: 100 });
       // The database never answers: the wait backs off 1 s, 2 s, 4 s... for four seconds, longer than the watchdog's silence of 1.5 s.
       let away = null;
       setTimeout(() => { console.log('away ' + JSON.stringify(away)); process.exit(0); }, 4500);
       waitForProvider('database', async () => { throw new Error('refused'); }, { reason: 'database_unreachable' });
       setTimeout(() => { away = providersAway(); }, 3000);`,
      20_000,
    );
    expect(result).toMatchObject({ code: 0, signal: null });
    expect(result.out).toContain('away ["database"]');
    expect(result.err).not.toContain('[watchdog]');
  }, 30_000);

  it('in manual mode ends a process whose work stopped finishing, and not one that keeps finishing', async () => {
    const stuck = await runChild(
      `import { startProcessWatchdog } from '${WATCHDOG}';
       const dog = startProcessWatchdog({ label: 'worker', mode: 'manual' });
       dog.feed();
       // The loop is alive, but no tick ever finishes.
       setInterval(() => {}, 100);`,
      20_000,
    );
    expect(stuck.err).toContain(watchdogLine('worker').trim());
    expect(stuck.signal === 'SIGKILL' || (stuck.code !== null && stuck.code !== 0)).toBe(true);

    const fed = await runChild(
      `import { startProcessWatchdog } from '${WATCHDOG}';
       const dog = startProcessWatchdog({ label: 'worker', mode: 'manual' });
       const timer = setInterval(() => dog.feed(), 300);
       setTimeout(() => { clearInterval(timer); console.log('fed'); process.exit(0); }, 4000);`,
      20_000,
    );
    expect(fed).toMatchObject({ code: 0, signal: null });
    expect(fed.err).not.toContain('[watchdog]');
  }, 60_000);

  it('does nothing when switched off for a test', async () => {
    const result = await runChild(
      `process.env.STACK_WATCHDOG = 'off';
       const { startProcessWatchdog } = await import('${WATCHDOG}');
       startProcessWatchdog({ label: 'api' });
       const until = Date.now() + 2500; while (Date.now() < until);
       console.log('survived'); process.exit(0);`,
      20_000,
    );
    expect(result).toMatchObject({ code: 0, signal: null });
    expect(result.out).toContain('survived');
  }, 30_000);
});
