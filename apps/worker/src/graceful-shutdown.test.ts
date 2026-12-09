import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SHUTDOWN_DRAIN_MS, createGracefulShutdown, startGuardedInterval } from './loop.js';

describe('the worker\'s graceful shutdown', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  const deferred = () => {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => { resolve = r; });
    return { promise, resolve };
  };

  it('stops scheduling, waits for the tick in flight, then exits', async () => {
    const exit = vi.fn();
    const lifecycle = createGracefulShutdown({ exit, log: () => undefined });
    const tick = deferred();
    const task = vi.fn(() => tick.promise);
    const stopInterval = vi.fn();
    lifecycle.onStop(stopInterval);

    void lifecycle.track(task);
    const done = lifecycle.shutdown('SIGTERM');
    expect(stopInterval).toHaveBeenCalledTimes(1);
    expect(lifecycle.stopping).toBe(true);

    await vi.advanceTimersByTimeAsync(5_000);
    expect(exit).not.toHaveBeenCalled();

    // Nothing new starts while stopping.
    await lifecycle.track(task);
    expect(task).toHaveBeenCalledTimes(1);

    tick.resolve();
    await done;
    expect(exit).toHaveBeenCalledWith(0);
  });

  it('exits at the deadline when the tick in flight does not finish', async () => {
    const exit = vi.fn();
    const lines: string[] = [];
    const lifecycle = createGracefulShutdown({ exit, log: (line) => lines.push(line) });
    void lifecycle.track(() => new Promise<void>(() => undefined));

    const done = lifecycle.shutdown('SIGTERM');
    await vi.advanceTimersByTimeAsync(SHUTDOWN_DRAIN_MS - 1);
    expect(exit).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    await done;
    expect(exit).toHaveBeenCalledWith(0);
    expect(lines.some((line) => line.includes('did not finish in time'))).toBe(true);
  });

  it('exits at once with nothing in flight, waits through a tick that fails, and a second signal does not wait', async () => {
    const idleExit = vi.fn();
    await createGracefulShutdown({ exit: idleExit, log: () => undefined }).shutdown('SIGINT');
    expect(idleExit).toHaveBeenCalledWith(0);

    const exit = vi.fn();
    const lifecycle = createGracefulShutdown({ exit, log: () => undefined });
    const tick = deferred();
    const failing = lifecycle.track(() => tick.promise.then(() => { throw new Error('job failed'); }));
    failing.catch(() => undefined);
    void lifecycle.shutdown('SIGTERM');
    await lifecycle.shutdown('SIGTERM');
    expect(exit).toHaveBeenCalledTimes(1);
    tick.resolve();
    await vi.advanceTimersByTimeAsync(0);
  });

  it('the stop of the guarded interval means no further tick is started', async () => {
    const exit = vi.fn();
    const lifecycle = createGracefulShutdown({ exit, log: () => undefined });
    const task = vi.fn(async () => undefined);
    lifecycle.onStop(startGuardedInterval(() => lifecycle.track(task), 1_000));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(task).toHaveBeenCalledTimes(1);
    await lifecycle.shutdown('SIGTERM');
    await vi.advanceTimersByTimeAsync(10_000);
    expect(task).toHaveBeenCalledTimes(1);
  });
});
