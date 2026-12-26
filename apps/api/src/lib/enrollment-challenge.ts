// The proof that whoever sends an Ed25519 public key holds its private half: a challenge STACK stored for a short while, signed
// with the key, spent once. Used when an agent enrolls and when a host opens an account with its bot's key.

import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { AGENT_ENROLLMENT_CHALLENGE_TTL_SECONDS, ServiceUnavailableError } from '@stack/shared';
import type { Services } from '../config/services.js';
import { enrollmentTicketClaimKey } from '../middleware/auth.js';

/** Store a challenge. With a ticket, only while that ticket is unspent. */
export async function storeEnrollmentChallenge(
  services: Pick<Services, 'redis'>,
  key: string,
  value: string,
  ticketJti: string | null,
): Promise<boolean> {
  try {
    if (!ticketJti) {
      await services.redis.setex(key, AGENT_ENROLLMENT_CHALLENGE_TTL_SECONDS, value);
      return true;
    }
    const result = await services.redis.eval(
      `if redis.call('EXISTS', KEYS[1]) == 1 then
         return 0
       end
       redis.call('SETEX', KEYS[2], ARGV[1], ARGV[2])
       return 1`,
      2,
      enrollmentTicketClaimKey(ticketJti),
      key,
      String(AGENT_ENROLLMENT_CHALLENGE_TTL_SECONDS),
      value,
    );
    return Number(result) === 1;
  } catch {
    throw new ServiceUnavailableError('Enrollment temporarily unavailable, please retry');
  }
}

/** Compare and delete one exact challenge. Returns its remaining TTL. */
export async function claimEnrollmentChallenge(
  services: Pick<Services, 'redis'>,
  key: string,
  expectedValue: string,
): Promise<number | null> {
  try {
    const result = await services.redis.eval(
      `local current = redis.call('GET', KEYS[1])
       if not current or current ~= ARGV[1] then
         return 0
       end
       local ttl = redis.call('PTTL', KEYS[1])
       if ttl < 1 then
         return 0
       end
       redis.call('DEL', KEYS[1])
       return ttl`,
      1,
      key,
      expectedValue,
    );
    const ttlMs = Number(result);
    return ttlMs > 0 ? ttlMs : null;
  } catch {
    throw new ServiceUnavailableError('Enrollment temporarily unavailable, please retry');
  }
}

/**
 * Ed25519 verification of a base64url-encoded signature over the raw
 * challenge bytes (UTF-8). jose has its own SubtleCrypto wrappers but
 * for a single one-shot verify we use the Node primitives directly —
 * fewer moving parts, no JOSE wrapping/header parsing.
 */
export function verifyEd25519Signature(
  challenge: string,
  signatureB64Url: string,
  publicJwk: { kty?: string; crv?: string; x?: string },
): boolean {
  try {
    const keyObject = createPublicKey({ key: publicJwk as { kty: string; crv: string; x: string }, format: 'jwk' });
    const sig = Buffer.from(signatureB64Url, 'base64url');
    // Node's `verify(null, …)` is the Ed25519 entry-point — passing null
    // for the algorithm means "use the algorithm baked into the key
    // (Ed25519)". The challenge is signed as raw UTF-8 bytes; the SDK
    // does the same on its side.
    return cryptoVerify(null, Buffer.from(challenge, 'utf8'), keyObject, sig);
  } catch {
    return false;
  }
}
