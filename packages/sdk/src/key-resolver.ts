import { createLocalJWKSet, createRemoteJWKSet, type JWK } from 'jose';

/** Where to get STACK's public keys: exactly one of these. */
export interface JwksKeySource {
  jwks?: { keys: JWK[] } | JWK[];
  jwksUrl?: string;
  publicJwk?: JWK;
}

const remoteCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

/** The key set a verifier checks signatures against: the one source given, a remote set being fetched once per process. */
export function keyResolver(source: JwksKeySource) {
  const given = [source.jwks, source.jwksUrl, source.publicJwk].filter((v) => v !== undefined).length;
  if (given !== 1) throw new Error('Pass exactly one of jwks, jwksUrl or publicJwk');
  if (source.jwksUrl) {
    let remote = remoteCache.get(source.jwksUrl);
    if (!remote) {
      remote = createRemoteJWKSet(new URL(source.jwksUrl));
      remoteCache.set(source.jwksUrl, remote);
    }
    return remote;
  }
  const keys = source.publicJwk ? [source.publicJwk] : Array.isArray(source.jwks) ? source.jwks : source.jwks!.keys;
  return createLocalJWKSet({ keys });
}
