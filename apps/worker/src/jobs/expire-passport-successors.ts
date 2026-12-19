import { PassportRepository } from '@stack/vault';
import type { WorkerRuntime } from '../runtime.js';

/**
 * Forget the sealed Passports kept for a refresh's retry window once the window has passed, so a refresh's answer is
 * not stored longer than the minute a retry may ask for it. Every tick; one statement over an index of the rows that
 * still hold one.
 */
export async function expirePassportSuccessors(
  deps: Pick<WorkerRuntime, 'db'>,
  now: Date = new Date(),
): Promise<void> {
  await new PassportRepository(deps.db as never).clearExpiredSuccessors(now);
}
