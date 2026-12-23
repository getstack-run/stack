// A sign-in that was started and not finished yet, kept so that the next `auth login` goes on with the same code.
//
// The person approves in a browser while the command waits. An agent's shell often ends a command after a minute or two, so the
// approval comes when nobody is waiting for it any more, and a fresh code would ask the person to approve again. The code stays good
// at the server until it expires, so it is written down, and the next run asks for its answer first.
//
// The device code is a secret for as long as it lives (15 minutes): whoever holds it can collect the sign-in the person approves. It
// is kept beside the sign-in itself, written the same way (mode 0600, through a rename), and removed once it is used, refused or expired.

import { readFile, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { writeFileAtomic } from '@getstackrun/sdk/credentials-file';

export const PENDING_SIGN_IN_FILE = 'pending-sign-in.json';

/** A code with less than this left is not worth going on with: the person could not approve it in time. */
export const MIN_LIFE_LEFT_MS = 30_000;

/** What the person is asked to approve. A run that asks for anything else starts its own sign-in. */
export interface SignInRequest {
  api_url: string;
  resource: string;
  scope: string;
}

export interface PendingSignIn extends SignInRequest {
  client_id: string;
  device_code: string;
  user_code: string;
  verification_uri_complete: string;
  interval: number;
  /** Milliseconds since the epoch. */
  expires_at: number;
}

export async function readPendingSignIn(dir: string, request: SignInRequest, now: number = Date.now()): Promise<PendingSignIn | null> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(join(dir, PENDING_SIGN_IN_FILE), 'utf8'));
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== 'object') return null;
  const p = parsed as Partial<Record<keyof PendingSignIn, unknown>>;
  const texts = [p.client_id, p.device_code, p.user_code, p.verification_uri_complete];
  if (!texts.every((text) => typeof text === 'string' && text !== '')) return null;
  if (typeof p.interval !== 'number' || !(p.interval > 0) || typeof p.expires_at !== 'number') return null;
  if (p.api_url !== request.api_url || p.resource !== request.resource || p.scope !== request.scope) return null;
  if (p.expires_at - now < MIN_LIFE_LEFT_MS) return null;
  return parsed as PendingSignIn;
}

/** Best effort: a folder that cannot be written costs only the going on, never the sign-in that is under way. */
export async function writePendingSignIn(dir: string, pending: PendingSignIn): Promise<void> {
  try {
    await writeFileAtomic(join(dir, PENDING_SIGN_IN_FILE), JSON.stringify(pending, null, 2), { mode: 0o600 });
  } catch {
    /* the next run starts a new sign-in */
  }
}

export async function clearPendingSignIn(dir: string): Promise<void> {
  await unlink(join(dir, PENDING_SIGN_IN_FILE)).catch(() => undefined);
}
