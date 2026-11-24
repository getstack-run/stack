import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushSentry, provideSentry, withSentry } from './sentry.js';

afterEach(() => provideSentry(null));

describe('error tracking reports', () => {
  it('are made before the call returns when Sentry is loaded', () => {
    const captureMessage = vi.fn();
    provideSentry({ captureMessage } as never);
    withSentry((sentry) => sentry.captureMessage('before a crash'));
    expect(captureMessage).toHaveBeenCalledTimes(1);
    expect(captureMessage).toHaveBeenCalledWith('before a crash');
  });

  it('never fail the work that raised them', () => {
    provideSentry({ captureMessage: () => { throw new Error('transport down'); } } as never);
    expect(() => withSentry((sentry) => sentry.captureMessage('x'))).not.toThrow();
  });

  it('are flushed before an exit when Sentry was loaded, and there is nothing to flush when it was not', async () => {
    await expect(flushSentry(10)).resolves.toBeUndefined();
    const flush = vi.fn(async () => true);
    provideSentry({ flush } as never);
    await flushSentry(1_500);
    expect(flush).toHaveBeenCalledWith(1_500);
  });
});
