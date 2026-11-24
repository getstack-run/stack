// Which API machine runs each background runner.
//
// Every API machine used to run every runner, so each machine polled the database every couple of seconds for work
// another machine was equally polling for: with N machines, N times the statements at idle, for the same work. Each gated
// runner now has a lease of its own in Redis (the key `runners:leader:<runner name>`); the machine that holds a runner's
// lease runs that runner, and the others keep only the lease loop (one Redis command per runner every few seconds, sent
// together, no database).
//
// What the lease is, and is not:
//   - It is an efficiency measure, never a correctness one. Every runner it gates was already safe to run on several
//     machines at once (a row lease, a conditional update or a Redis lock fences each unit of work), so the worst thing a
//     moment of two leaders can do is what every machine used to do all the time.
//   - A machine that dies loses its leases within `ttlMs`: the keys expire and the next machine to look takes them, so work
//     stops for at most `ttlMs + renewEveryMs` (25 seconds at the defaults).
//   - A machine that is alive but stalled (a long pause, a partition from Redis) stops acting as leader on its own, a
//     quarter of the lease before the key can expire, so a new leader never overlaps one that cannot tell it was replaced.
//   - Redis unreachable means "not the leader" once the last confirmed lease runs out (fail closed): Redis is down for
//     everything else of the API too.
//   - A runner that hangs costs only itself. Every gated runner records when a pass starts and ends (`trackPass`, with the
//     longest the pass may take), and a machine with a pass of runner X past its maximum stops acting as X's leader, stops
//     renewing X's lease, hands it over at once and says so (`onStuck`), so another machine runs X. It takes X's lease
//     again, as a standby, only when the pass has ended. Its other leases are untouched, and so are the other machines':
//     one input that hangs the next leader of X as well still costs X alone, as it did before there was a lease.
//   - The runners that wait on someone and cannot be done by one machine as fast as several (control event delivery, network
//     delivery, the agent account upkeep with its fifteen sub-passes) are not gated at all.
//
// What stays on every machine regardless: anything that acts on this process's own state (the browser sessions this
// machine owns and their heartbeat, the credentials this process loaded, the error counts in this process's memory).

import { randomBytes } from 'node:crypto';
import { hostname } from 'node:os';

/** Each gated runner's lease is the key `runners:leader:<runner name>`. */
const RUNNER_LEADER_KEY = 'runners:leader';
/** How long a lease lives in Redis without a renewal. */
const RUNNER_LEADER_TTL_MS = 20_000;
/** How often the leader renews, and a machine that is not the leader looks again. */
const RUNNER_LEADER_RENEW_MS = 5_000;
/** The longest `stop` waits for a tick already in flight before it releases the leases. */
const RUNNER_LEADER_STOP_WAIT_MS = 3_000;

/** Extends the lease only while this machine still holds it. */
export const RENEW_SCRIPT = `if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end`;
/** Drops the lease only while this machine still holds it. */
export const RELEASE_SCRIPT = `if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end`;

/** The Redis commands the lease uses (ioredis satisfies it). */
export interface RunnerLeaderRedis {
  set(key: string, value: string, mode: 'PX', ms: number, flag: 'NX'): Promise<string | null>;
  eval(script: string, keys: number, key: string, ...args: string[]): Promise<unknown>;
}

/**
 * How many API machines the gated runners are sized for: the number a deployment runs (two). It must
 * follow the machine count: raise it with the machines, and never above what the services the runners call and the receivers
 * of their deliveries were measured to take, because the leader runs the capacity of every machine together (at 4 it ran
 * twice the measured total concurrency and twice the fan-out to one customer).
 */
export const ASSUMED_API_MACHINES = 2;

/** The factor a gated runner multiplies its per-pass capacity by, so one machine does what all of them did together. */
export const gatedCapacity = (leader: unknown): number => (leader === undefined ? 1 : ASSUMED_API_MACHINES);

export interface RunnerLeaderOptions {
  /** Each runner's lease is the key `<keyPrefix>:<runner name>`. */
  keyPrefix?: string;
  ttlMs?: number;
  renewEveryMs?: number;
  /** The longest `stop` waits for a tick in flight. */
  stopWaitMs?: number;
  /** Names this process in the leases. */
  id?: string;
  now?: () => number;
  /** Told when this machine becomes or stops being the leader of a runner. */
  onChange?: (name: string, leading: boolean) => void;
  /** Told, once for each pass, that a gated pass has run past its maximum and its runner's lease is being handed over. Must not throw. */
  onStuck?: (name: string) => void;
}

interface Lease {
  /** This machine may still own the key in Redis (it held it and has not seen it lost): its renewal is tried first. */
  maybeOwner: boolean;
  /** The instant this machine must stop acting as this runner's leader unless a renewal lands first. */
  actUntil: number;
  announced: boolean;
}

interface RunningPass {
  name: string;
  startedAt: number;
  maxMs: number;
  told: boolean;
}

export class RunnerLeader {
  private readonly keyPrefix: string;
  private readonly ttlMs: number;
  private readonly renewEveryMs: number;
  private readonly stopWaitMs: number;
  private readonly id: string;
  private readonly now: () => number;
  private readonly onChange: ((name: string, leading: boolean) => void) | undefined;
  private readonly onStuck: ((name: string) => void) | undefined;
  private readonly passes = new Set<RunningPass>();
  /** One lease for each gated runner, made the first time the runner asks (`isLeader`) or records a pass. */
  private readonly leases = new Map<string, Lease>();
  private timer: NodeJS.Timeout | null = null;
  private inFlight: Promise<void> | null = null;
  private stopped = false;

  constructor(
    private readonly redis: RunnerLeaderRedis,
    options: RunnerLeaderOptions = {},
  ) {
    this.keyPrefix = options.keyPrefix ?? RUNNER_LEADER_KEY;
    this.ttlMs = options.ttlMs ?? RUNNER_LEADER_TTL_MS;
    this.renewEveryMs = options.renewEveryMs ?? RUNNER_LEADER_RENEW_MS;
    this.stopWaitMs = options.stopWaitMs ?? RUNNER_LEADER_STOP_WAIT_MS;
    this.id = options.id ?? `${hostname()}:${process.pid}:${randomBytes(4).toString('hex')}`;
    this.now = options.now ?? (() => Date.now());
    this.onChange = options.onChange;
    this.onStuck = options.onStuck;
  }

  private leaseOf(name: string): Lease {
    let lease = this.leases.get(name);
    if (!lease) {
      lease = { maybeOwner: false, actUntil: 0, announced: false };
      this.leases.set(name, lease);
    }
    return lease;
  }

  private keyOf(name: string): string {
    return `${this.keyPrefix}:${name}`;
  }

  /** Records that a pass of the named gated runner has started; call the returned function when it ends, however it ends. */
  beginPass(name: string, maxMs: number): () => void {
    this.leaseOf(name);
    const pass: RunningPass = { name, startedAt: this.now(), maxMs, told: false };
    this.passes.add(pass);
    return () => {
      this.passes.delete(pass);
    };
  }

  /** A pass of this runner that has run past its maximum, if there is one. */
  private stuckPass(name: string): RunningPass | undefined {
    const now = this.now();
    for (const pass of this.passes) if (pass.name === name && now - pass.startedAt > pass.maxMs) return pass;
    return undefined;
  }

  private tellStuck(pass: RunningPass): void {
    if (pass.told) return;
    pass.told = true;
    console.error('[runner-leader] a pass has run past its maximum: its lease is handed over', pass.name);
    try {
      this.onStuck?.(pass.name);
    } catch {
      // Raising the alert never fails the lease loop.
    }
  }

  /** Whether this machine runs the named runner right now. Synchronous and free: a runner asks it on every tick. */
  isLeader(name: string): boolean {
    const lease = this.leaseOf(name);
    const leading = this.now() < lease.actUntil && this.stuckPass(name) === undefined;
    if (leading !== lease.announced) {
      lease.announced = leading;
      this.onChange?.(name, leading);
    }
    return leading;
  }

  /** Takes or renews one runner's lease. Never throws. */
  private async step(name: string, lease: Lease): Promise<void> {
    const key = this.keyOf(name);
    // Counted from before the command is sent: the lease cannot have been granted earlier than this, and may have been
    // granted a little later, so acting for less than the lease's life is always safe.
    const startedAt = this.now();
    try {
      const stuck = this.stuckPass(name);
      if (stuck) {
        // A pass of this runner has hung: this machine neither renews nor takes this runner's lease, and hands over the
        // one it holds. Every other runner's lease is untouched.
        this.tellStuck(stuck);
        lease.actUntil = 0;
        if (lease.maybeOwner) {
          lease.maybeOwner = false;
          await this.redis.eval(RELEASE_SCRIPT, 1, key, this.id);
        }
        return;
      }
      let granted = false;
      // The key may still be this machine's even after a stall that outlasted its own fence: renew it first (owner-checked), and
      // only then try to take a free one. A machine that never held it, or saw it lost, asks once.
      if (lease.maybeOwner) {
        granted = Number(await this.redis.eval(RENEW_SCRIPT, 1, key, this.id, String(this.ttlMs))) === 1;
        // Stopped while the renewal was on the wire: never take a key this machine has just let go of.
        if (this.stopped) return;
      }
      if (!granted) {
        granted = (await this.redis.set(key, this.id, 'PX', this.ttlMs, 'NX')) === 'OK';
        if (this.stopped) {
          // The key was taken after stop() began (stop() gave up waiting): give it straight back instead of holding it for its life.
          if (granted) await this.redis.eval(RELEASE_SCRIPT, 1, key, this.id);
          return;
        }
      }
      lease.maybeOwner = granted;
      // A quarter of the lease is held back: this machine stops acting before the key can expire under it.
      lease.actUntil = granted ? startedAt + Math.floor(this.ttlMs * 0.75) : 0;
    } catch {
      // Redis could not be asked. The last confirmed lease runs out by itself; nothing extends it.
    }
  }

  /** Takes or renews every runner's lease once, together (each is one Redis command, sent without waiting for the others). Never throws. */
  tick(): Promise<void> {
    if (this.inFlight || this.stopped) return Promise.resolve();
    const run = Promise.all([...this.leases].map(([name, lease]) => this.step(name, lease))).then(() => {
      this.inFlight = null;
      for (const name of this.leases.keys()) this.isLeader(name);
    });
    this.inFlight = run;
    return run;
  }

  /** Starts the loop: one attempt now, then one every `renewEveryMs`. */
  start(): void {
    if (this.timer || this.stopped) return;
    void this.tick();
    this.timer = setInterval(() => void this.tick(), this.renewEveryMs);
    this.timer.unref();
  }

  /**
   * Stops the loop and hands every lease over at once, so the next machine need not wait for them to expire. It waits for a
   * tick already in flight first (up to `stopWaitMs`), and no tick takes or renews anything after it, so a late reply cannot
   * leave this machine holding a key it released.
   */
  async stop(): Promise<void> {
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    for (const [name, lease] of this.leases) {
      lease.actUntil = 0;
      lease.maybeOwner = false;
      this.isLeader(name);
    }
    const flying = this.inFlight;
    if (flying) {
      let wait: NodeJS.Timeout | undefined;
      await Promise.race([
        flying,
        new Promise<void>((resolve) => {
          wait = setTimeout(resolve, this.stopWaitMs);
          wait.unref();
        }),
      ]);
      clearTimeout(wait);
    }
    await Promise.all(
      [...this.leases.keys()].map(async (name) => {
        try {
          await this.redis.eval(RELEASE_SCRIPT, 1, this.keyOf(name), this.id);
        } catch {
          // The key expires on its own.
        }
      }),
    );
  }
}

/**
 * Records that a pass of the named gated runner has started, with the longest it may take; call the returned function when
 * the pass ends, however it ends. A runner given no leader tracks nothing.
 */
export function trackPass(leader: Pick<RunnerLeader, 'beginPass'> | undefined, name: string, maxMs: number): () => void {
  return leader === undefined ? () => undefined : leader.beginPass(name, maxMs);
}

/** The check the named runner's tick makes: a runner given no leader (a test, a single process) always runs. */
export function mayRun(leader: Pick<RunnerLeader, 'isLeader'> | undefined, name: string): boolean {
  return leader === undefined || leader.isLeader(name);
}
