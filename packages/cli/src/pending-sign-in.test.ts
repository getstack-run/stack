import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { platform, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MIN_LIFE_LEFT_MS, PENDING_SIGN_IN_FILE, clearPendingSignIn, readPendingSignIn, writePendingSignIn, type PendingSignIn } from './pending-sign-in.js';

const REQUEST = { api_url: 'https://api.test', resource: 'https://api.test', scope: 'agents:read' };
const pendingAt = (expiresAt: number): PendingSignIn => ({
  ...REQUEST, client_id: 'client-1', device_code: 'device-1', user_code: 'ABCD-EFGH',
  verification_uri_complete: 'https://site.test/cli/auth?code=ABCD-EFGH', interval: 5, expires_at: expiresAt,
});

let dir: string;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'stack-pending-')); });
afterEach(() => { rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); });

describe('the sign-in that is kept', () => {
  it('is read back for the same request, and is gone once cleared', async () => {
    const pending = pendingAt(Date.now() + 600_000);
    await writePendingSignIn(dir, pending);
    expect(await readPendingSignIn(dir, REQUEST)).toEqual(pending);
    await clearPendingSignIn(dir);
    expect(await readPendingSignIn(dir, REQUEST)).toBeNull();
    await clearPendingSignIn(dir);
  });

  it.skipIf(platform() === 'win32')('is readable by its owner only', async () => {
    await writePendingSignIn(dir, pendingAt(Date.now() + 600_000));
    expect(statSync(join(dir, PENDING_SIGN_IN_FILE)).mode & 0o777).toBe(0o600);
  });

  it.each([
    ['another API', { api_url: 'https://other.test' }],
    ['another resource', { resource: 'https://other.test' }],
    ['another scope', { scope: 'agents:read agents:write' }],
  ])('is not used for %s', async (_name, change) => {
    await writePendingSignIn(dir, pendingAt(Date.now() + 600_000));
    expect(await readPendingSignIn(dir, { ...REQUEST, ...change })).toBeNull();
  });

  it('is not used when it is about to lapse', async () => {
    const now = 1_800_000_000_000;
    await writePendingSignIn(dir, pendingAt(now + MIN_LIFE_LEFT_MS));
    expect(await readPendingSignIn(dir, REQUEST, now)).not.toBeNull();
    expect(await readPendingSignIn(dir, REQUEST, now + 1)).toBeNull();
  });

  it.each(['', 'not json', 'null', '{}', JSON.stringify({ ...pendingAt(9e15), device_code: '' }), JSON.stringify({ ...pendingAt(9e15), interval: 0 })])('ignores a file that holds %j', async (text) => {
    writeFileSync(join(dir, PENDING_SIGN_IN_FILE), text);
    expect(await readPendingSignIn(dir, REQUEST)).toBeNull();
  });
});

// The command itself, run for real: a home folder of its own and a server that answers as STACK's does.
describe('auth login after a run that was stopped', () => {
  // One process, not tsx's two: stopping it stops the command, as an agent's shell does.
  const TSX = pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href;
  const NODE = execFileSync('node', ['-p', 'process.execPath'], { encoding: 'utf8' }).trim();
  const INDEX = fileURLToPath(new URL('./index.ts', import.meta.url));
  let server: Server;
  let origin: string;
  let started: string[];
  let polled: string[];
  /** What the server says about each device code; a code it has no entry for is waiting for the person. */
  let answers: Map<string, 'approved' | 'expired_token' | 'invalid_grant' | 'access_denied'>;
  let children: ChildProcess[];

  beforeEach(async () => {
    started = []; polled = []; answers = new Map(); children = [];
    server = createServer((request, response) => {
      let body = '';
      request.on('data', (chunk) => (body += chunk));
      request.on('end', () => {
        const reply = (status: number, data: unknown): void => { response.writeHead(status, { 'content-type': 'application/json' }); response.end(JSON.stringify(data)); };
        if (request.url === '/oauth/register') return reply(201, { client_id: `client-${started.length + 1}` });
        if (request.url === '/oauth/device/authorize') {
          const n = started.push(`device-${started.length + 1}`);
          return reply(200, { device_code: `device-${n}`, user_code: `CODE-000${n}`, verification_uri: `${origin}/cli/auth`, verification_uri_complete: `${origin}/cli/auth?code=CODE-000${n}`, expires_in: 900, interval: 0.2 });
        }
        if (request.url === '/oauth/token') {
          const code = new URLSearchParams(body).get('device_code') ?? '';
          polled.push(code);
          const answer = answers.get(code);
          if (answer === 'approved') return reply(200, { access_token: 'access-1', refresh_token: `refresh-of-${code}`, scope: 'agents:read' });
          return reply(400, { error: answer ?? 'authorization_pending' });
        }
        return reply(200, { email: 'person@example.test' });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });
  afterEach(async () => {
    for (const child of children) child.kill();
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  function login(): { child: ChildProcess; output: () => string; ended: Promise<number | null> } {
    // An empty PATH: no browser opens from a test.
    const child = spawn(NODE, ['--import', TSX, INDEX, 'auth', 'login'], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      env: { SystemRoot: process.env['SystemRoot'], TEMP: tmpdir(), PATH: '', HOME: dir, USERPROFILE: dir, STACK_API_URL: origin, STACK_OAUTH_SCOPE: 'agents:read', NO_COLOR: '1' } as NodeJS.ProcessEnv,
    });
    children.push(child);
    let text = '';
    child.stdout?.on('data', (chunk) => (text += chunk));
    child.stderr?.on('data', (chunk) => (text += chunk));
    return { child, output: () => text, ended: new Promise((resolve) => child.on('close', resolve)) };
  }
  const pendingPath = (): string => join(dir, '.stack', PENDING_SIGN_IN_FILE);
  const signedInAs = (): string => (JSON.parse(readFileSync(join(dir, '.stack', 'credentials.json'), 'utf8')) as { refresh_token: string }).refresh_token;
  async function stoppedWhileWaiting(): Promise<void> {
    const run = login();
    // The first start of the command compiles it: on a computer busy with every other test that has taken more than 20 seconds.
    await expect.poll(() => polled.length > 0 || run.output(), { timeout: 90_000 }).toBe(true);
    run.child.kill('SIGKILL');
    await run.ended;
    expect(existsSync(pendingPath())).toBe(true);
  }

  it('finishes with the approval the person gave in between, without a new code', async () => {
    await stoppedWhileWaiting();
    answers.set('device-1', 'approved');
    const run = login();
    expect(await run.ended).toBe(0);
    expect(started).toEqual(['device-1']);
    expect(run.output()).toContain('CODE-0001');
    expect(run.output()).toContain('Going on with the sign-in you started');
    expect(run.output()).toContain('Signed in as person@example.test');
    expect(signedInAs()).toBe('refresh-of-device-1');
    expect(existsSync(pendingPath())).toBe(false);
  }, 180_000);

  it.each(['expired_token', 'invalid_grant'] as const)('starts a new sign-in when the kept code answers %s', async (answer) => {
    await stoppedWhileWaiting();
    answers.set('device-1', answer);
    answers.set('device-2', 'approved');
    const run = login();
    expect(await run.ended).toBe(0);
    expect(started).toEqual(['device-1', 'device-2']);
    expect(signedInAs()).toBe('refresh-of-device-2');
    expect(existsSync(pendingPath())).toBe(false);
  }, 180_000);

  it('ends with an error when the person refused, and forgets the code', async () => {
    await stoppedWhileWaiting();
    answers.set('device-1', 'access_denied');
    const run = login();
    expect(await run.ended).toBe(1);
    expect(run.output()).toContain('user denied the request');
    expect(started).toEqual(['device-1']);
    expect(existsSync(pendingPath())).toBe(false);
    expect(existsSync(join(dir, '.stack', 'credentials.json'))).toBe(false);
  }, 180_000);
});
