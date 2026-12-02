import { spawn } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

// The sign-in lock of the CLI's normal path, run for real: separate processes, a home folder of their own and a token endpoint
// that behaves like the server does, ending the whole family when a refresh token is presented a second time.

const TSX = createRequire(import.meta.url).resolve('tsx/cli');
const AUTH = pathToFileURL(fileURLToPath(new URL('./auth.ts', import.meta.url))).href;
const INDEX = fileURLToPath(new URL('./index.ts', import.meta.url));

let home: string;
let server: Server;
let port: number;
const stats = { refreshes: 0, reused: 0, revoked: false, presented: [] as string[] };

beforeEach(async () => {
  stats.refreshes = 0;
  stats.reused = 0;
  stats.revoked = false;
  stats.presented = [];
  home = mkdtempSync(join(tmpdir(), 'stack-auth-lock-'));
  mkdirSync(join(home, '.stack'), { recursive: true });
  writeFileSync(credentialsPath(), JSON.stringify({ client_id: 'client-1', refresh_token: 'refresh-0', issued_at: 1, refresh_expires_at: 2, scope: 'x' }, null, 2));
  const valid = new Set(['refresh-0']);
  const used = new Set<string>();
  server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      response.setHeader('content-type', 'application/json');
      if (request.url !== '/oauth/token') {
        response.statusCode = 500;
        response.end('{}');
        return;
      }
      const presented = new URLSearchParams(body).get('refresh_token') ?? '';
      stats.presented.push(presented);
      // A refresh token spent twice ends the family: every later refresh fails, as on the real server.
      if (stats.revoked || !valid.has(presented)) {
        if (used.has(presented)) {
          stats.reused += 1;
          stats.revoked = true;
        }
        response.statusCode = 400;
        response.end(JSON.stringify({ error: 'invalid_grant' }));
        return;
      }
      valid.delete(presented);
      used.add(presented);
      stats.refreshes += 1;
      const next = `refresh-${stats.refreshes}`;
      valid.add(next);
      // The exchange takes a moment, as a real one does, so two processes that did not take turns would overlap.
      setTimeout(() => response.end(JSON.stringify({ access_token: `access-${stats.refreshes}`, refresh_token: next, expires_in: 300 })), 150);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as { port: number }).port;
});
afterEach(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
  rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

const credentialsPath = (): string => join(home, '.stack', 'credentials.json');
const lockPath = (): string => join(home, '.stack', 'credentials.lock');

interface Run {
  code: number | null;
  stdout: string;
  stderr: string;
  ms: number;
}

function run(args: string[]): Promise<Run> {
  const started = Date.now();
  const env = { ...process.env, HOME: home, USERPROFILE: home, STACK_API_URL: `http://127.0.0.1:${port}`, STACK_API_KEY: '', NO_COLOR: '1' } as Record<string, string>;
  delete env['STACK_API_KEY'];
  delete env['STACK_AGENT_ID'];
  return new Promise((resolve) => {
    const child = spawn('node', [TSX, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (code) => resolve({ code, stdout, stderr, ms: Date.now() - started }));
  });
}

/** A program that asks for an access token the way every command of the CLI does. */
function tokenScript(): string {
  const file = join(home, 'token.mjs');
  writeFileSync(
    file,
    `const { getAccessToken } = await import(${JSON.stringify(AUTH)});\ntry { console.log(JSON.stringify({ token: await getAccessToken() })); } catch (error) { console.error(error.message); process.exit(1); }\n`,
  );
  return file;
}

describe('the sign-in lock of the CLI\'s normal path', () => {
  it('lets two processes started together renew one after the other: no refresh token is spent twice and no one is signed out', async () => {
    const script = tokenScript();
    const [a, b] = await Promise.all([run([script]), run([script])]);
    expect([a.code, b.code], `${a.stderr}${b.stderr}`).toEqual([0, 0]);
    const tokens = [a, b].map((result) => (JSON.parse(result.stdout) as { token: string }).token).sort();
    expect(tokens).toEqual(['access-1', 'access-2']);
    // Each process needs an access token of its own, so the server sees two renewals, in turn: refresh-0 then refresh-1.
    expect(stats.presented).toEqual(['refresh-0', 'refresh-1']);
    expect(stats.reused).toBe(0);
    expect(stats.revoked).toBe(false);
    expect(JSON.parse(readFileSync(credentialsPath(), 'utf8')).refresh_token).toBe('refresh-2');
    expect(() => readFileSync(lockPath())).toThrow();
  }, 60_000);

  it('renews once when the lock is held and then let go within the wait', async () => {
    writeFileSync(lockPath(), '4242');
    setTimeout(() => rmSync(lockPath(), { force: true }), 1_000);
    const result = await run([tokenScript()]);
    expect(result.code, result.stderr).toBe(0);
    expect(stats.refreshes).toBe(1);
    expect(result.ms).toBeGreaterThanOrEqual(900);
  }, 60_000);

  it('makes no renewal when the lock stays held past the wait: the command fails, plainly, and the credentials file is untouched', async () => {
    const before = readFileSync(credentialsPath());
    writeFileSync(lockPath(), '4242');
    const result = await run([INDEX, 'me']);
    expect(result.code).not.toBe(0);
    expect(result.stderr).toContain('error: Another STACK command is renewing the sign-in. Run the command again.');
    expect(stats.presented).toEqual([]);
    expect(readFileSync(credentialsPath()).equals(before)).toBe(true);
    // The lock is not ours, so it is not removed.
    expect(readFileSync(lockPath(), 'utf8')).toBe('4242');
    expect(result.ms).toBeGreaterThanOrEqual(4_500);
  }, 60_000);

});
