import { spawn, type ChildProcess } from 'node:child_process';
import { createConnection, createServer, type Server, type Socket } from 'node:net';
import { join, resolve } from 'node:path';

// What the tests that boot the BUILT API, MCP server and worker share: a free port, a wait, the three entry points, a child process with
// its log, and a TCP forwarder that can be switched off and on again at the same address (a provider that goes away and comes back).

export const API_ROOT = resolve(__dirname, '..', '..');
export const ENTRY = {
  api: join(API_ROOT, 'dist', 'hosted', 'main.js'),
  'mcp-server': join(API_ROOT, '..', 'mcp-server', 'dist', 'hosted', 'main.js'),
  worker: join(API_ROOT, '..', 'worker', 'dist', 'hosted', 'main.js'),
} as const;

export type BootedApp = keyof typeof ENTRY;

export function freePort(): Promise<number> {
  return new Promise((done) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => done(port));
    });
  });
}

export async function waitFor<T>(check: () => Promise<T | undefined>, ms: number, what: string, context: () => string = () => ''): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await check().catch(() => undefined);
    if (value !== undefined) return value;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}\n${context()}`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

export interface BootedProcess {
  child: ChildProcess;
  log(): string;
  /** Ends the process and waits for it. */
  stop(): Promise<void>;
}

/** Starts one built entry point with exactly this environment (plus PATH and, on Windows, SystemRoot). */
export function startBuilt(app: BootedApp, env: Record<string, string>): BootedProcess {
  let output = '';
  const child = spawn('node', [ENTRY[app]], {
    env: {
      PATH: process.env['PATH'] ?? '',
      ...(process.env['SystemRoot'] ? { SystemRoot: process.env['SystemRoot'] } : {}),
      // A test that boots a process must not leave a watchdog of its own to be judged by a slow machine.
      STACK_WATCHDOG: 'off',
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout?.on('data', (d: Buffer) => (output += d.toString()));
  child.stderr?.on('data', (d: Buffer) => (output += d.toString()));
  return {
    child,
    log: () => output,
    async stop() {
      if (child.exitCode !== null || child.signalCode !== null) return;
      const exited = new Promise((r) => child.once('exit', r));
      child.kill('SIGTERM');
      await Promise.race([exited, new Promise((r) => setTimeout(r, 5_000))]);
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await Promise.race([exited, new Promise((r) => setTimeout(r, 5_000))]);
      }
    },
  };
}

export async function healthOf(port: number): Promise<{ status: number; body: Record<string, unknown> } | undefined> {
  const res = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(5_000) }).catch(() => undefined);
  if (!res) return undefined;
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: res.status, body };
}

export interface SwitchableProxy {
  /** The address a process is given instead of the provider's. */
  readonly port: number;
  /** Closes the listener and every open connection: the provider is gone. */
  down(): Promise<void>;
  /** Listens again on the same port: the provider is back. */
  up(): Promise<void>;
  close(): Promise<void>;
}

/** A TCP forwarder to `target` that can be taken away and brought back on the same port. */
export async function switchableProxy(target: { host: string; port: number }, port?: number): Promise<SwitchableProxy> {
  const sockets = new Set<Socket>();
  let server: Server | null = null;
  const chosen = port ?? (await freePort());
  const listen = (): Promise<void> =>
    new Promise((done, fail) => {
      const next = createServer((client) => {
        const upstream = createConnection(target);
        sockets.add(client);
        sockets.add(upstream);
        const drop = (): void => {
          client.destroy();
          upstream.destroy();
          sockets.delete(client);
          sockets.delete(upstream);
        };
        client.on('error', drop);
        upstream.on('error', drop);
        client.on('close', drop);
        upstream.on('close', drop);
        client.pipe(upstream);
        upstream.pipe(client);
      });
      next.once('error', fail);
      next.listen(chosen, '127.0.0.1', () => {
        server = next;
        done();
      });
    });
  await listen();
  const down = async (): Promise<void> => {
    const closing = server;
    server = null;
    for (const s of sockets) s.destroy();
    sockets.clear();
    if (closing) await new Promise((r) => closing.close(() => r(undefined)));
  };
  return {
    port: chosen,
    down,
    up: async () => {
      if (!server) await listen();
    },
    close: down,
  };
}
