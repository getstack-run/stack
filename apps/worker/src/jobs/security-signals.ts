import type { WorkerRuntime } from '../runtime.js';

/**
 * Passports one signal takes per tick (every 10 seconds). The query reads only Passports that have no event for the
 * signal yet, oldest first, so a backlog drains over a few ticks instead of in one.
 */
export const SECURITY_SIGNAL_BATCH = 200;

/**
 * Signal 6: checkpoint_silence. An enforced Passport whose last checkpoint (or issue) is older than twice its checkpoint
 * interval. The repository finds them in SQL, leaving out every Passport that already has the event, and the event is
 * recorded once per Passport (`uniqueKey`, ON CONFLICT DO NOTHING), so two worker machines in the same tick write one.
 */
export async function detectCheckpointSilence(
  deps: Pick<WorkerRuntime, 'passportRepo' | 'securityEvent'>,
  now: Date = new Date(),
): Promise<void> {
  const { passportRepo, securityEvent } = deps;
  const passports = await passportRepo.findCheckpointSilent({ limit: SECURITY_SIGNAL_BATCH, now });

  for (const passport of passports) {
    const interval = passport.checkpoint_interval_seconds ?? 300;
    const silenceSecs = Math.max(0, (now.getTime() - passport.last_activity_at.getTime()) / 1000);
    const event = await securityEvent.record({
      operatorId: passport.operator_id,
      agentId: passport.agent_id,
      passportJti: passport.jti,
      signalType: 'checkpoint_silence',
      severity: 'warning',
      message: `No checkpoint for ${Math.round(silenceSecs / 60)}m (interval: ${Math.round(interval / 60)}m)`,
      metadata: { silence_seconds: Math.round(silenceSecs), interval_seconds: interval },
      uniqueKey: `checkpoint_silence:${passport.jti}`,
    });
    if (event) console.log(`Signal: checkpoint_silence for passport ${passport.jti}`);
  }
}

/**
 * Signal 7: expired_no_checkout. A Passport with a checkpoint interval that expired within the last 24 hours without a
 * checkout. Found in SQL without the ones already signalled, and recorded once per Passport.
 */
export async function detectExpiredNoCheckout(
  deps: Pick<WorkerRuntime, 'passportRepo' | 'securityEvent'>,
  now: Date = new Date(),
): Promise<void> {
  const { passportRepo, securityEvent } = deps;
  const passports = await passportRepo.findExpiredWithoutCheckout({ sinceHoursAgo: 24, limit: SECURITY_SIGNAL_BATCH, now });

  for (const passport of passports) {
    const event = await securityEvent.record({
      operatorId: passport.operator_id,
      agentId: passport.agent_id,
      passportJti: passport.jti,
      signalType: 'expired_no_checkout',
      severity: 'warning',
      message: `Passport expired at ${passport.expires_at.toISOString()} without checkout`,
      uniqueKey: `expired_no_checkout:${passport.jti}`,
    });
    if (event) console.log(`Signal: expired_no_checkout for passport ${passport.jti}`);
  }
}
