import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SECURITY_SIGNAL_BATCH, detectCheckpointSilence, detectExpiredNoCheckout } from './jobs/security-signals.js';

describe('the Passport security signals', () => {
  beforeEach(() => {
    vi.spyOn(console, 'log').mockImplementation(() => undefined);
  });
  afterEach(() => vi.restoreAllMocks());

  const now = new Date('2026-12-09T12:00:00Z');

  it('asks the repository for a bounded batch and records each silent Passport once, by its key, with no extra lookup', async () => {
    const passportRepo = {
      findCheckpointSilent: vi.fn(async () => [
        { jti: 'ppt_a', operator_id: 'op_1', agent_id: 'agt_1', checkpoint_interval_seconds: 300, last_activity_at: new Date(now.getTime() - 1200_000) },
      ]),
    };
    const securityEvent = { record: vi.fn(async () => ({ id: 'sev_1' })), existsForPassport: vi.fn() };

    await detectCheckpointSilence({ passportRepo, securityEvent } as never, now);

    expect(passportRepo.findCheckpointSilent).toHaveBeenCalledWith({ limit: SECURITY_SIGNAL_BATCH, now });
    expect(securityEvent.existsForPassport).not.toHaveBeenCalled();
    expect(securityEvent.record).toHaveBeenCalledWith(expect.objectContaining({
      passportJti: 'ppt_a',
      signalType: 'checkpoint_silence',
      uniqueKey: 'checkpoint_silence:ppt_a',
      metadata: { silence_seconds: 1200, interval_seconds: 300 },
      message: 'No checkpoint for 20m (interval: 5m)',
    }));
  });

  it('records each Passport that expired without a checkout once, by its key', async () => {
    const expiresAt = new Date(now.getTime() - 3600_000);
    const passportRepo = {
      findExpiredWithoutCheckout: vi.fn(async () => [{ jti: 'ppt_b', operator_id: 'op_1', agent_id: 'agt_1', expires_at: expiresAt }]),
    };
    // Another machine already wrote it: the insert did nothing and the job carries on.
    const securityEvent = { record: vi.fn(async () => null) };

    await detectExpiredNoCheckout({ passportRepo, securityEvent } as never, now);

    expect(passportRepo.findExpiredWithoutCheckout).toHaveBeenCalledWith({ sinceHoursAgo: 24, limit: SECURITY_SIGNAL_BATCH, now });
    expect(securityEvent.record).toHaveBeenCalledWith(expect.objectContaining({
      passportJti: 'ppt_b',
      signalType: 'expired_no_checkout',
      uniqueKey: 'expired_no_checkout:ppt_b',
    }));
    expect(console.log).not.toHaveBeenCalled();
  });
});
