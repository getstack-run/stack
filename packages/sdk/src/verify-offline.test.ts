import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest';
import { SignJWT, generateKeyPair, exportJWK, type JWK } from 'jose';
// The issuer's constant, read from its source by path (the vitest alias for @stack/shared points at the schemas only).
import { PASSPORT_MAX_TTL_SECONDS as SHARED_PASSPORT_MAX_TTL_SECONDS } from '../../shared/src/constants/index.js';
import { PASSPORT_MAX_TTL_SECONDS, verifyPassportOffline } from './verify-offline.js';

type GeneratedPrivateKey = Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];

let privateKey: GeneratedPrivateKey;
let publicJwk: JWK;

beforeAll(async () => {
  const pair = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
  privateKey = pair.privateKey;
  publicJwk = await exportJWK(pair.publicKey);
  publicJwk.kid = 'offline-test-key';
  publicJwk.alg = 'EdDSA';
  publicJwk.use = 'sig';
});

afterEach(() => {
  vi.unstubAllGlobals();
});

async function sign(lifetimeSeconds: number, issuedAgoSeconds = 0): Promise<string> {
  const iat = Math.floor(Date.now() / 1000) - issuedAgoSeconds;
  return new SignJWT({
    stk: { operator_id: 'op_x', agent_id: 'agt_x', agent_name: 'x', services: [], identity_claims: [], delegation_depth: 0, session_id: 's' },
  })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'offline-test-key' })
    .setJti('pp_offline_test')
    .setSubject('agt_x')
    .setIssuer('getstack.run')
    .setAudience('stack:passport')
    .setIssuedAt(iat)
    .setExpirationTime(iat + lifetimeSeconds)
    .sign(privateKey);
}

describe('verifyPassportOffline: lifetime', () => {
  it('keeps the same maximum as the issuer', () => {
    expect(PASSPORT_MAX_TTL_SECONDS).toBe(SHARED_PASSPORT_MAX_TTL_SECONDS);
  });

  it('accepts a passport that lives exactly the maximum', async () => {
    const claims = await verifyPassportOffline(await sign(PASSPORT_MAX_TTL_SECONDS), { publicJwk });
    expect(claims.exp - claims.iat).toBe(PASSPORT_MAX_TTL_SECONDS);
  });

  it('refuses a validly signed passport that lives longer than the maximum, even while it is unexpired', async () => {
    await expect(verifyPassportOffline(await sign(PASSPORT_MAX_TTL_SECONDS + 1), { publicJwk })).rejects.toThrow(/lifetime/);
    await expect(verifyPassportOffline(await sign(30 * 24 * 3600), { publicJwk })).rejects.toThrow(/lifetime/);
  });

  it('refuses a passport whose expiry is not after its issue time', async () => {
    // exp == iat: jose would call it expired anyway; the lifetime check refuses it first or alongside.
    await expect(verifyPassportOffline(await sign(0, -60), { publicJwk })).rejects.toThrow();
  });
});

describe('verifyPassportOffline: JWKS URL', () => {
  it('refuses a plain http JWKS URL on any other host, before anything is fetched', async () => {
    const fetchSpy = vi.fn(async () => { throw new Error('must not fetch'); });
    vi.stubGlobal('fetch', fetchSpy);
    const token = await sign(900);
    for (const jwksUrl of [
      'http://api.getstack.run/v1/.well-known/jwks.json',
      'http://10.0.0.5/v1/.well-known/jwks.json',
      'http://localhost.evil.example/jwks.json',
      'ftp://api.getstack.run/jwks.json',
      'not a url',
    ]) {
      await expect(verifyPassportOffline(token, { jwksUrl })).rejects.toThrow(/jwksUrl/);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('allows http on localhost, 127.0.0.1 and [::1], and https anywhere', async () => {
    const jwks = { keys: [publicJwk] };
    const fetchSpy = vi.fn(async () => new Response(JSON.stringify(jwks), { status: 200, headers: { 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchSpy);
    const token = await sign(900);
    for (const jwksUrl of [
      'http://localhost:3001/v1/.well-known/jwks.json',
      'http://127.0.0.1:3001/v1/.well-known/jwks.json',
      'http://[::1]:3001/v1/.well-known/jwks.json',
      'https://api.example.test/v1/.well-known/jwks.json',
    ]) {
      const claims = await verifyPassportOffline(token, { jwksUrl });
      expect(claims.sub).toBe('agt_x');
    }
  });
});
