import { Worker } from 'node:worker_threads';

// A watchdog that ends a process which has stopped answering. The platform never restarts a machine that runs but is stuck, and a process that
// exits is started again, so a sick process is ended and the platform does the rest.
//
// How it works: a worker thread holds the time of the last feed. The main thread feeds it (a message) every few seconds from its own
// event loop, so a loop that is blocked, or a tick that never ends, stops the feeds. When the thread has seen none for `staleMs`
// it writes one fixed line straight to the error stream (`writeSync`: the thread's own console goes through the main thread, which
// is the thing that is stuck) and sends the process SIGKILL. A thread can kill its process this way even while the main thread is
// blocked; `process.exit` from a thread would only end the thread.
//
// It holds no key and calls nothing, and it never reads a provider: a database or Redis being away does not stop the loop, so it
// never fires for that. The worst it can do is a restart that was not needed.

/** Default silence, in milliseconds, after which the process is ended. */
export const WATCHDOG_STALE_MS = 90_000;
/** How often the main thread feeds the watchdog on its own. */
export const WATCHDOG_FEED_EVERY_MS = 5_000;

/** The one line written when the watchdog fires; it names the part and nothing else. */
export function watchdogLine(label: string): string {
  return `[watchdog] ${label} stopped answering, ending the process so the platform starts a fresh one\n`;
}

export interface ProcessWatchdog {
  /** Tells the watchdog the process is alive. */
  feed(): void;
  stop(): void;
}

export interface ProcessWatchdogOptions {
  /** A fixed word for the log line: `api`, `mcp-server`, `worker`. */
  label: string;
  staleMs?: number;
  /** The silence used when neither `staleMs` nor `STACK_WATCHDOG_STALE_MS` is given; `WATCHDOG_STALE_MS` when this is not either. */
  defaultStaleMs?: number;
  /**
   * `loop` (default): the main thread feeds it every few seconds, so it fires for a blocked event loop. `manual`: only `feed()` does,
   * so it fires when the work the caller feeds from (a finished tick) stops finishing.
   */
  mode?: 'loop' | 'manual';
  feedEveryMs?: number;
}

const THREAD_SOURCE = `
const { parentPort, workerData } = require('node:worker_threads');
const fs = require('node:fs');
let last = Date.now();
parentPort.on('message', () => { last = Date.now(); });
const every = Math.max(50, Math.min(5000, Math.floor(workerData.staleMs / 4)));
setInterval(() => {
  if (Date.now() - last > workerData.staleMs) {
    try { fs.writeSync(2, workerData.line); } catch {}
    process.kill(process.pid, 'SIGKILL');
  }
}, every);
`;

/**
 * Starts the watchdog. It does nothing when `STACK_WATCHDOG` is `off`: a test that blocks its own loop on purpose sets that, and nothing
 * else does. The thread and the timer never keep the process alive.
 */
export function startProcessWatchdog(options: ProcessWatchdogOptions): ProcessWatchdog {
  if (process.env['STACK_WATCHDOG'] === 'off') return { feed() {}, stop() {} };
  const staleMs = options.staleMs ?? envStaleMs() ?? options.defaultStaleMs ?? WATCHDOG_STALE_MS;
  const thread = new Worker(THREAD_SOURCE, { eval: true, workerData: { staleMs, line: watchdogLine(options.label) } });
  thread.unref();
  // A thread that fails must not take the process with it; a missing watchdog is no worse than none.
  thread.on('error', () => {});
  const feed = (): void => {
    try {
      thread.postMessage(0);
    } catch {
      // The thread is gone: nothing to feed.
    }
  };
  let timer: NodeJS.Timeout | undefined;
  if ((options.mode ?? 'loop') === 'loop') {
    timer = setInterval(feed, options.feedEveryMs ?? WATCHDOG_FEED_EVERY_MS);
    timer.unref();
  }
  return {
    feed,
    stop() {
      if (timer) clearInterval(timer);
      void thread.terminate();
    },
  };
}

function envStaleMs(): number | null {
  const raw = Number(process.env['STACK_WATCHDOG_STALE_MS']);
  return Number.isFinite(raw) && raw >= 1000 ? raw : null;
}
