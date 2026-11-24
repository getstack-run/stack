import { describe, expect, it } from 'vitest';
import { RELEASE_SCRIPT, RENEW_SCRIPT, RunnerLeader, mayRun, trackPass, type RunnerLeaderRedis } from './runner-leader.js';

const KEY = 'runners:leader';
const RUNNERS = ['wake:dispatch', 'memory:ingest', 'sso_domain:recheck'];

/** The two Redis commands the lease uses, in memory, expiring on a clock the test moves. A reply can be held on the wire (the command has run). */
class FakeRedis implements RunnerLeaderRedis {
  readonly keys = new Map<string, { value: string; until: number }>();
  readonly log: string[] = [];
  down = false;
  private held: Promise<void> | null = null;
  constructor(private readonly clock: { now: number }) {}
  private live(key: string) {
    const entry = this.keys.get(key);
    return entry && entry.until > this.clock.now ? entry : undefined;
  }
  /** The reply of the next command waits for `until`. */
  holdNextReply(until: Promise<void>) {
    this.held = until;
  }
  /** The key is gone (a failover, an eviction) without anyone releasing it. */
  lose(key: string) {
    this.keys.delete(key);
  }
  holder(key: string) {
    return this.live(key)?.value;
  }
  private async reply<T>(value: T): Promise<T> {
    const hold = this.held;
    this.held = null;
    if (hold) await hold;
    return value;
  }
  async set(key: string, value: string, _mode: 'PX', ms: number, _flag: 'NX') {
    if (this.down) throw new Error('redis down');
    if (this.live(key)) {
      this.log.push(`SETNX ${value} ${key} nil`);
      return this.reply(null);
    }
    this.keys.set(key, { value, until: this.clock.now + ms });
    this.log.push(`SETNX ${value} ${key} OK`);
    return this.reply('OK');
  }
  async eval(script: string, _keys: number, key: string, ...args: string[]) {
    if (this.down) throw new Error('redis down');
    const entry = this.live(key);
    const owner = Boolean(entry && entry.value === args[0]);
    const name = script === RENEW_SCRIPT ? 'RENEW' : script === RELEASE_SCRIPT ? 'RELEASE' : 'unknown';
    if (name === 'unknown') throw new Error('unknown script');
    this.log.push(`${name} ${args[0]} ${key} ${owner ? 1 : 0}`);
    if (!owner) return this.reply(0);
    if (script === RENEW_SCRIPT) entry!.until = this.clock.now + Number(args[1]);
    else this.keys.delete(key);
    return this.reply(1);
  }
}

function machines(count: number, options: { onStuck?: (id: string, name: string) => void } = {}) {
  const clock = { now: 1_000_000 };
  const redis = new FakeRedis(clock);
  const leaders = Array.from({ length: count }, (_, i) => {
    const id = `m${i}`;
    return new RunnerLeader(redis, { id, now: () => clock.now, onStuck: (name) => options.onStuck?.(id, name) });
  });
  /** Every runner of every machine asks once, as each runner's first tick does. */
  const register = () => {
    for (const leader of leaders) for (const name of RUNNERS) leader.isLeader(name);
  };
  return { clock, redis, leaders, register, advance: (ms: number) => { clock.now += ms; } };
}

const leadersOf = (leaders: RunnerLeader[], name: string) => leaders.map((l) => l.isLeader(name));

describe('one lease for each gated runner', () => {
  it('is one machine at a time for each runner, and every runner has its own key', async () => {
    const { leaders, redis, register } = machines(3);
    register();
    for (const leader of leaders) await leader.tick();
    for (const name of RUNNERS) {
      expect(leadersOf(leaders, name)).toEqual([true, false, false]);
      expect(redis.holder(`${KEY}:${name}`)).toBe('m0');
    }
    expect(leaders.map((l) => mayRun(l, RUNNERS[0]!))).toEqual([true, false, false]);
  });

  it('a stuck pass of one runner drops only that runner on that machine; every other runner stays led, and the standby takes the stuck one', async () => {
    const stuck: string[] = [];
    const { clock, leaders, register } = machines(2, { onStuck: (id, name) => stuck.push(`${id}:${name}`) });
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    await b.tick();
    trackPass(a, 'sso_domain:recheck', 30 * 60_000); // never ends
    let elapsed = 0;
    while (!b.isLeader('sso_domain:recheck') && elapsed < 30 * 60_000 + 30_000) {
      clock.now += 5_000;
      elapsed += 5_000;
      await a.tick();
      await b.tick();
    }
    expect(elapsed).toBeLessThanOrEqual(30 * 60_000 + 5_000 + 5_000);
    expect(a.isLeader('sso_domain:recheck')).toBe(false);
    expect(b.isLeader('sso_domain:recheck')).toBe(true);
    // The others never moved.
    expect(leadersOf(leaders, 'wake:dispatch')).toEqual([true, false]);
    expect(leadersOf(leaders, 'memory:ingest')).toEqual([true, false]);
    expect(stuck).toEqual(['m0:sso_domain:recheck']);
  });

  it('the same input hanging each machine in turn costs that one runner only, a day later every other runner is still led', async () => {
    const stuck: string[] = [];
    const { clock, leaders, register } = machines(2, { onStuck: (id, name) => stuck.push(`${id}:${name}`) });
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    await b.tick();
    const hang = 'sso_domain:recheck';
    trackPass(a, hang, 30 * 60_000);
    clock.now += 30 * 60_000 + 1;
    await a.tick();
    await b.tick();
    expect(b.isLeader(hang)).toBe(true);
    trackPass(b, hang, 30 * 60_000); // the same input hangs the next leader
    clock.now += 30 * 60_000 + 1;
    await b.tick();
    await a.tick();
    clock.now += 24 * 60 * 60_000;
    await a.tick();
    await b.tick();
    // Nobody leads the hung runner, and that is all that is lost.
    expect(leadersOf(leaders, hang)).toEqual([false, false]);
    const others = RUNNERS.filter((name) => name !== hang);
    for (const name of others) expect(leadersOf(leaders, name).filter(Boolean)).toHaveLength(1);
    expect(stuck).toEqual([`m0:${hang}`, `m1:${hang}`]);
  });

  it('a runner whose pass ended is eligible again, said once for one stuck pass', async () => {
    const stuck: string[] = [];
    const { clock, leaders, register } = machines(2, { onStuck: (id, name) => stuck.push(`${id}:${name}`) });
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    await b.tick();
    const end = trackPass(a, 'wake:dispatch', 60_000);
    for (let i = 0; i < 20; i += 1) {
      clock.now += 5_000;
      await a.tick();
      await b.tick();
    }
    expect(a.isLeader('wake:dispatch')).toBe(false);
    end();
    await b.stop();
    await a.tick();
    expect(a.isLeader('wake:dispatch')).toBe(true);
    expect(stuck).toEqual(['m0:wake:dispatch']);
  });

  it('does not count a pass that settles inside its maximum, and a runner given no leader tracks nothing', async () => {
    const { leaders, advance, register } = machines(1);
    const [a] = leaders as [RunnerLeader];
    register();
    await a.tick();
    const end = trackPass(a, 'wake:dispatch', 60_000);
    advance(30_000);
    await a.tick();
    expect(a.isLeader('wake:dispatch')).toBe(true);
    end();
    expect(trackPass(undefined, 'wake:dispatch', 1)).toBeTypeOf('function');
    expect(mayRun(undefined, 'wake:dispatch')).toBe(true);
  });

  it('a stuck pass only counts for its own runner: another runner stuck on the other machine leaves the first runner with its leader', async () => {
    const { clock, leaders, register } = machines(2);
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    await b.tick();
    trackPass(a, 'memory:ingest', 60_000);
    for (let i = 0; i < 20; i += 1) {
      clock.now += 5_000;
      await a.tick();
      await b.tick();
    }
    expect(b.isLeader('memory:ingest')).toBe(true);
    trackPass(b, 'wake:dispatch', 60_000);
    for (let i = 0; i < 20; i += 1) {
      clock.now += 5_000;
      await a.tick();
      await b.tick();
    }
    // memory:ingest stays with b (its own pass is fine); wake:dispatch went to a.
    expect(b.isLeader('memory:ingest')).toBe(true);
    expect(a.isLeader('wake:dispatch')).toBe(true);
    expect(a.isLeader('memory:ingest')).toBe(false);
  });
});

describe('the lease for each runner', () => {
  it('renews its own key after a stall (missed renewals, key still its own for a few seconds) instead of sitting out', async () => {
    const { leaders, advance, register } = machines(2);
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    advance(16_000);
    await a.tick();
    await b.tick();
    for (const name of RUNNERS) {
      expect(a.isLeader(name)).toBe(true);
      expect(b.isLeader(name)).toBe(false);
    }
  });

  it('keeps the lease while it renews, however long that goes on', async () => {
    const { leaders, advance, register } = machines(2);
    register();
    for (let i = 0; i < 40; i += 1) {
      for (const leader of leaders) await leader.tick();
      advance(5_000);
    }
    expect(leadersOf(leaders, RUNNERS[0]!)).toEqual([true, false]);
  });

  it('is taken over for each runner within the lease time when the leader dies without letting go', async () => {
    const { leaders, advance, register } = machines(2);
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    await b.tick();
    let waited = 0;
    while (RUNNERS.some((n) => !b.isLeader(n)) && waited < 60_000) {
      advance(5_000);
      waited += 5_000;
      await b.tick();
    }
    for (const name of RUNNERS) expect(b.isLeader(name)).toBe(true);
    expect(waited).toBeLessThanOrEqual(25_000);
  });

  it('stops acting by itself a quarter of the lease before the key can expire, when it cannot renew', async () => {
    const { leaders, advance, redis, register } = machines(2);
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    expect(a.isLeader(RUNNERS[0]!)).toBe(true);
    redis.down = true;
    advance(14_999);
    expect(a.isLeader(RUNNERS[0]!)).toBe(true);
    advance(2);
    expect(a.isLeader(RUNNERS[0]!)).toBe(false);
    expect(redis.holder(`${KEY}:${RUNNERS[0]}`)).toBe('m0');
    redis.down = false;
    await b.tick();
    expect(b.isLeader(RUNNERS[0]!)).toBe(false);
    advance(5_000);
    await b.tick();
    expect(b.isLeader(RUNNERS[0]!)).toBe(true);
    expect(a.isLeader(RUNNERS[0]!)).toBe(false);
  });

  it('two machines never both act on one runner, except the stall window the quarter of the lease covers', async () => {
    const { leaders, advance, redis, register } = machines(2);
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    await b.tick();
    redis.down = true; // a is cut off from Redis; b is not (modelled by switching it per call below)
    let both = 0;
    for (let t = 0; t < 60_000; t += 1_000) {
      advance(1_000);
      redis.down = true;
      await a.tick();
      redis.down = false;
      await b.tick();
      for (const name of RUNNERS) if (a.isLeader(name) && b.isLeader(name)) both += 1;
    }
    expect(both).toBe(0);
    expect(RUNNERS.every((n) => b.isLeader(n))).toBe(true);
  });

  it('does not take the lease back from a successor after a stall: it becomes a standby', async () => {
    const { leaders, advance, register } = machines(2);
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    advance(25_000);
    await b.tick();
    expect(b.isLeader(RUNNERS[0]!)).toBe(true);
    await a.tick();
    expect(a.isLeader(RUNNERS[0]!)).toBe(false);
    expect(b.isLeader(RUNNERS[0]!)).toBe(true);
  });

  it('is not the leader while Redis cannot be asked', async () => {
    const { leaders, redis, register } = machines(1);
    register();
    redis.down = true;
    await leaders[0]!.tick();
    expect(leaders[0]!.isLeader(RUNNERS[0]!)).toBe(false);
  });
});

describe('stopping the lease', () => {
  it('hands every lease over at once on a clean stop', async () => {
    const { leaders, redis, register } = machines(2);
    const [a, b] = leaders as [RunnerLeader, RunnerLeader];
    register();
    await a.tick();
    await a.stop();
    for (const name of RUNNERS) {
      expect(a.isLeader(name)).toBe(false);
      expect(redis.keys.has(`${KEY}:${name}`)).toBe(false);
    }
    await b.tick();
    for (const name of RUNNERS) expect(b.isLeader(name)).toBe(true);
  });

  it('stop() racing a tick whose renewal found the key gone: the stopped machine takes nothing and holds nothing afterwards', async () => {
    const { clock, leaders, redis } = machines(1);
    const [a] = leaders as [RunnerLeader];
    const name = RUNNERS[0]!;
    a.isLeader(name);
    await a.tick();
    clock.now += 5_000;
    redis.lose(`${KEY}:${name}`);
    let open!: () => void;
    redis.holdNextReply(new Promise<void>((r) => (open = r)));
    const inFlight = a.tick(); // RENEW runs and finds nothing, its reply is on the wire
    const stopping = a.stop();
    open();
    await stopping;
    await inFlight;
    expect(redis.log.filter((l) => l.startsWith('SETNX'))).toHaveLength(1); // only the first take
    expect(redis.holder(`${KEY}:${name}`)).toBeUndefined();
    expect(a.isLeader(name)).toBe(false);
  });

  it('stop() that gives up waiting for a reply that never comes still leaves nothing held when the tick resumes', async () => {
    const clock = { now: 1_000_000 };
    const redis = new FakeRedis(clock);
    const a = new RunnerLeader(redis, { id: 'A', now: () => clock.now, stopWaitMs: 5 });
    const name = RUNNERS[0]!;
    a.isLeader(name);
    await a.tick();
    clock.now += 5_000;
    redis.lose(`${KEY}:${name}`);
    let open!: () => void;
    redis.holdNextReply(new Promise<void>((r) => (open = r)));
    const inFlight = a.tick();
    await a.stop(); // waits 5 ms, then releases
    open();
    await inFlight;
    expect(redis.log.filter((l) => l.startsWith('SETNX'))).toHaveLength(1);
    expect(redis.holder(`${KEY}:${name}`)).toBeUndefined();
  });

  it('a renewal that succeeds just before the release is released by stop(), which waited for it', async () => {
    const { leaders, redis } = machines(1);
    const [a] = leaders as [RunnerLeader];
    const name = RUNNERS[0]!;
    a.isLeader(name);
    await a.tick();
    let open!: () => void;
    redis.holdNextReply(new Promise<void>((r) => (open = r)));
    const inFlight = a.tick(); // RENEW succeeds on the server, its reply is on the wire
    const stopping = a.stop();
    open();
    await stopping;
    await inFlight;
    expect(redis.holder(`${KEY}:${name}`)).toBeUndefined();
    expect(redis.log.at(-1)).toBe(`RELEASE m0 ${KEY}:${name} 1`);
  });

  it('a take that lands after stop() began is given back by the tick itself', async () => {
    const clock = { now: 1_000_000 };
    const redis = new FakeRedis(clock);
    const a = new RunnerLeader(redis, { id: 'A', now: () => clock.now, stopWaitMs: 5 });
    const name = RUNNERS[0]!;
    a.isLeader(name);
    let open!: () => void;
    redis.holdNextReply(new Promise<void>((r) => (open = r)));
    const inFlight = a.tick(); // SETNX runs, its reply is on the wire
    await a.stop();
    open();
    await inFlight;
    expect(redis.holder(`${KEY}:${name}`)).toBeUndefined();
  });
});
