import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';

// postgres.js fetches its array types on each new connection and nobody awaits that fetch. Unpatched, a socket reset during it was
// an unhandled promise rejection, which ends a Node process: any database blip killed the worker. `patches/postgres@3.4.8.patch`
// catches it. The child is a real `node` process (an unhandled rejection is a process-level event) that talks to a fake server which
// completes the start-up handshake and then drops the socket when the type query arrives.
const scriptDir = mkdtempSync(join(tmpdir(), 'stack-pg-reset-'));
afterAll(() => rmSync(scriptDir, { recursive: true, force: true }));

function driverUrl(): string {
  const cjsEntry = createRequire(import.meta.url).resolve('postgres');
  return pathToFileURL(cjsEntry.replace(/[\\/]cjs[\\/]src[\\/]index\.js$/, '/src/index.js')).href;
}

const SCRIPT = (driver: string): string => `
import net from 'node:net';
import postgres from ${JSON.stringify(driver)};
let rejected = null;
process.on('unhandledRejection', (e) => { rejected = e; });
const server = net.createServer((socket) => {
  socket.on('error', () => {});
  let started = false;
  socket.on('data', () => {
    if (!started) {
      started = true;
      const authOk = Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 0]);
      const ready = Buffer.from([0x5a, 0, 0, 0, 5, 0x49]);
      socket.write(Buffer.concat([authOk, ready]));
      return;
    }
    socket.resetAndDestroy(); // the type query arrived: the provider is gone, with a reset as a dropped route gives
  });
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const sql = postgres({ host: '127.0.0.1', port: server.address().port, user: 'u', database: 'd', max: 1, fetch_types: true, prepare: false, connect_timeout: 3 });
sql\`select 1\`.catch(() => {});
await new Promise((r) => setTimeout(r, 1500));
sql.end({ timeout: 0 }).catch(() => {});
server.close();
process.exit(rejected ? 3 : 0);
`;

// An authentication step awaits the password (and the hashes) and then writes. A socket that closed during the wait left the
// write with no socket, and it threw from a timer, which ends a process as surely as an unhandled rejection: the worker died
// when the database went away while it was signing in. The fake server asks for a password and drops the route while the
// driver is still reading it; the same patch drops the bytes meant for the closed connection.
const AUTH_SCRIPT = (driver: string): string => `
import net from 'node:net';
import postgres from ${JSON.stringify(driver)};
const server = net.createServer((socket) => {
  socket.on('error', () => {});
  socket.once('data', () => {
    socket.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 3])); // AuthenticationCleartextPassword
    setTimeout(() => socket.resetAndDestroy(), 50);
  });
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const pass = () => new Promise((r) => setTimeout(() => r('p'), 400));
const sql = postgres({ host: '127.0.0.1', port: server.address().port, user: 'u', database: 'd', max: 1, pass, connect_timeout: 3 });
sql\`select 1\`.catch(() => {});
await new Promise((r) => setTimeout(r, 1500));
sql.end({ timeout: 0 }).catch(() => {});
server.close();
process.exit(0);
`;

async function runChild(
  name: string,
  script: string,
): Promise<{ code: number | null; err: string }> {
  const file = join(scriptDir, name);
  writeFileSync(file, script);
  return await new Promise<{ code: number | null; err: string }>((resolve, reject) => {
    const child = spawn('node', [file], {
      env: {
        PATH: process.env['PATH'],
        ...(process.env['SystemRoot'] ? { SystemRoot: process.env['SystemRoot'] } : {}),
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let err = '';
    child.stderr.on('data', (d: Buffer) => (err += d.toString()));
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('the child did not finish'));
    }, 20_000);
    child.on('exit', (code) => {
      clearTimeout(timer);
      resolve({ code, err });
    });
  });
}

describe('a database connection reset while postgres.js fetches its array types', () => {
  it('does not end the process with an unhandled rejection', async () => {
    const result = await runChild('reset.mjs', SCRIPT(driverUrl()));
    expect(result.err).toBe('');
    expect(result.code).toBe(0);
  }, 30_000);
});

describe('a database connection reset while postgres.js signs in', () => {
  it('does not end the process when the closed connection is written to', async () => {
    const result = await runChild('auth-reset.mjs', AUTH_SCRIPT(driverUrl()));
    expect(result.err).toBe('');
    expect(result.code).toBe(0);
  }, 30_000);
});
