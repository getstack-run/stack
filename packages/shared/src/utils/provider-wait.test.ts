import { describe, expect, it, vi } from 'vitest';
import {
  PROVIDER_WAIT_LOG_EVERY_MS,
  StartupReasonError,
  markProvider,
  providerBackoffMs,
  providersAway,
  waitForDatabase,
  waitForProvider,
} from './index.js';

describe('the wait for a provider', () => {
  it('backs off from one second, doubling, to thirty', () => {
    expect([1, 2, 3, 4, 5, 6, 7, 20].map(providerBackoffMs)).toEqual([1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
  });

  it('waits without limit for a server and goes on the moment the provider answers', async () => {
    let calls = 0;
    const waits: number[] = [];
    await waitForProvider(
      'database',
      async () => {
        calls += 1;
        if (calls < 9) throw new Error('the driver said: password secret for host 10.0.0.1 refused');
      },
      { reason: 'database_unreachable', sleep: async (ms) => void waits.push(ms) },
    );
    expect(calls).toBe(9);
    expect(waits).toEqual([1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
    expect(providersAway()).not.toContain('database');
  });

  it('says which provider is away while it waits, and clears it when it answers', async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    let calls = 0;
    const waiting = waitForProvider(
      'database',
      async () => {
        calls += 1;
        if (calls === 1) throw new Error('away');
      },
      { reason: 'database_unreachable', sleep: async () => gate },
    );
    await Promise.resolve();
    await Promise.resolve();
    expect(providersAway()).toEqual(['database']);
    release();
    await waiting;
    expect(providersAway()).toEqual([]);
  });

  it('writes one fixed line at most every thirty seconds and never the driver text', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    let clock = 0;
    let calls = 0;
    await waitForProvider(
      'redis',
      async () => {
        calls += 1;
        if (calls < 30) throw new Error('redis://:hunter2@10.1.1.1:6379 ECONNREFUSED');
      },
      { reason: 'redis_unreachable', now: () => clock, sleep: async (ms) => void (clock += ms) },
    );
    const lines = warn.mock.calls.map((call) => call.join(' '));
    warn.mockRestore();
    // 29 failed attempts take about 14 minutes of waiting: one line per 30 seconds, not one per attempt.
    expect(lines.length).toBeLessThanOrEqual(Math.ceil(clock / PROVIDER_WAIT_LOG_EVERY_MS) + 1);
    expect(lines.length).toBeLessThan(29);
    expect(lines.join('\n')).not.toMatch(/hunter2|10\.1\.1\.1|ECONNREFUSED/);
  });

  it('gives a one-shot command its own reason when it caps the attempts', async () => {
    const err = await waitForProvider('database', async () => { throw new Error('boom'); }, {
      reason: 'database_unreachable',
      maxAttempts: 2,
      sleep: async () => {},
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(StartupReasonError);
    expect((err as StartupReasonError).reason).toBe('database_unreachable');
    markProvider('database', true);
  });

  it('asks the database with select 1', async () => {
    const seen: unknown[] = [];
    await waitForDatabase({ execute: async (query) => void seen.push(query) });
    expect(seen).toHaveLength(1);
  });
});
