import { sql } from 'drizzle-orm';
import { safeErrorSummary } from './safe-telemetry.js';
import { StartupReasonError } from './startup-reason.js';

type Sleep = (ms: number) => Promise<void>;
const realSleep: Sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Wait before retry number `attempt` (1-based): one second, doubling, at most thirty. The same for every provider. */
export function providerBackoffMs(attempt: number): number {
  return Math.min(1000 * 2 ** (attempt - 1), backoffCapMs());
}

/**
 * The longest wait between tries: 30 seconds. A test that makes a provider come back after a few seconds sets `STACK_TEST_BACKOFF_MAX_MS` (1 to
 * 30000) to shorten it; it is read only outside production, so it can never change how production waits.
 */
export function backoffCapMs(): number {
  if (process.env['NODE_ENV'] === 'production') return 30_000;
  const raw = Number(process.env['STACK_TEST_BACKOFF_MAX_MS']);
  return Number.isInteger(raw) && raw >= 1 && raw <= 30_000 ? raw : 30_000;
}

/** A provider the process depends on, for the answer of a health check and for a log line. */
export type ProviderName = 'database' | 'redis';

const away = new Set<ProviderName>();

/** Records that a provider answered or did not. The waits below and the health answers use it; it holds a word, never an error. */
export function markProvider(name: ProviderName, reachable: boolean): void {
  if (reachable) away.delete(name);
  else away.add(name);
}

/** The providers that last failed to answer, by name only: safe to put in a health answer. */
export function providersAway(): ProviderName[] {
  return [...away].sort();
}

/** The most often one wait writes a line. */
export const PROVIDER_WAIT_LOG_EVERY_MS = 30_000;

/**
 * Blocks until `probe` succeeds, retrying with backoff (1 s doubling to 30 s). A server passes no `maxAttempts` and waits for as
 * long as it takes: a machine that exits is restarted only a few times, and a provider outage must not use them up. A one-shot
 * command passes a cap and gets a `StartupReasonError` with `reason` instead. It writes a fixed line on the first failure and at most
 * one every 30 seconds after, with the driver's text left out.
 */
export async function waitForProvider(
  name: ProviderName,
  probe: () => Promise<unknown>,
  options: { sleep?: Sleep; maxAttempts?: number; now?: () => number; reason: 'database_unreachable' | 'redis_unreachable' },
): Promise<void> {
  const sleep = options.sleep ?? realSleep;
  const now = options.now ?? Date.now;
  const maxAttempts = options.maxAttempts ?? Infinity;
  let lastLogged = -Infinity;
  for (let attempt = 1; ; attempt += 1) {
    try {
      await probe();
      markProvider(name, true);
      return;
    } catch (err) {
      markProvider(name, false);
      if (attempt >= maxAttempts) {
        throw new StartupReasonError(options.reason, `[${name}] not reachable after ${attempt} attempts; ${JSON.stringify(safeErrorSummary(err))}`);
      }
      const waitMs = providerBackoffMs(attempt);
      if (now() - lastLogged >= PROVIDER_WAIT_LOG_EVERY_MS) {
        lastLogged = now();
        // The label is a literal in each branch: the console guard reads it.
        if (name === 'redis') console.warn('[redis] not reachable yet and retrying:', 'attempt', attempt, 'wait s', Math.round(waitMs / 1000));
        else console.warn('[database] not reachable yet and retrying:', 'attempt', attempt, 'wait s', Math.round(waitMs / 1000));
      }
      await sleep(waitMs);
    }
  }
}

/** Waits for the database to answer `select 1`. See `waitForProvider`. */
export function waitForDatabase(
  db: { execute(query: ReturnType<typeof sql>): PromiseLike<unknown> },
  options: { sleep?: Sleep; maxAttempts?: number; now?: () => number } = {},
): Promise<void> {
  return waitForProvider('database', async () => db.execute(sql`select 1`), { ...options, reason: 'database_unreachable' });
}

/** How often a running process asks its providers whether they answer. */
export const PROVIDER_PROBE_EVERY_MS = 15_000;
const PROVIDER_PROBE_TIMEOUT_MS = 5_000;

/**
 * For a process that serves no requests of its own to read (the worker): asks each provider a trivial question every 15 seconds and
 * records, by name, which one did not answer, so its health answer can say so. It writes nothing and calls no paid service. The timer
 * never keeps the process alive. Returns a function that stops it.
 */
export function startProviderProbe(
  probes: Partial<Record<ProviderName, () => Promise<unknown>>>,
  everyMs: number = PROVIDER_PROBE_EVERY_MS,
): () => void {
  const run = async (): Promise<void> => {
    for (const [name, probe] of Object.entries(probes) as Array<[ProviderName, () => Promise<unknown>]>) {
      let timer: NodeJS.Timeout | undefined;
      try {
        const pending = probe();
        pending.catch(() => {});
        await Promise.race([
          pending,
          new Promise((_resolve, reject) => {
            timer = setTimeout(() => reject(new Error('probe timeout')), PROVIDER_PROBE_TIMEOUT_MS);
          }),
        ]);
        markProvider(name, true);
      } catch {
        markProvider(name, false);
      } finally {
        clearTimeout(timer);
      }
    }
  };
  // The same test knob as the backoff: a probe every second when a test shortens the waits.
  const period = backoffCapMs() < 30_000 ? Math.max(500, backoffCapMs()) : everyMs;
  const timer = setInterval(() => void run(), period);
  timer.unref();
  return () => clearInterval(timer);
}
