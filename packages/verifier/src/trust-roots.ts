/**
 * The root of trust compiled into this build of the verifier.
 *
 * A Signed record verifies only when every signature in it chains to one of
 * these keys: the pack claim, the STACK co-signature, every claim envelope and
 * the signed audit chain head. Operator keys chain through an operator key
 * certificate that a root signed (`verification_material.operator_key_certificates`).
 * The key sets inside a pack are a lookup convenience and are never trusted on
 * their own, because anyone can generate a key and embed it.
 *
 * Each entry is a PUBLIC Ed25519 JWK of STACK's deployment signing key (the
 * key that co-signs every pack and signs the operator key certificates). Never
 * put private key material (`d`) here; the verifier refuses it.
 *
 * This build pins STACK's production deployment key, `stack-passport-v1`
 * (RFC 7638 thumbprint `qS4dK8blaV5aGSFgtAVjIsQb5Kqjwe6aqnXpji3cpt8`), the key
 * production publishes at https://api.getstack.run/v1/.well-known/jwks.json.
 * A caller that passes a trust anchor (`--trust-anchor` or
 * `VerifyOptions.trustAnchors`) replaces it. Before a release of
 * `@getstackrun/verify` that adds or changes a root, its thumbprint is
 * compared with one computed from the KMS-held key on the API machine, never
 * from a fetched copy alone, and a changed root is a new major version.
 *
 * Rotating the deployment key does not need a new release when the outgoing
 * root signs a trust root list naming the incoming key before it retires
 * (see `SignedTrustRootList` in `./types.ts`).
 */

import type { JwkLike } from './cose.js';

export const PINNED_TRUST_ROOTS: readonly JwkLike[] = Object.freeze([
  Object.freeze({ kty: 'OKP', crv: 'Ed25519', x: 'mA_GrR0ztc3eQ-kuZP_DpUQ0NwmR5mCvEjr6oqE0zvA', kid: 'stack-passport-v1' }),
]);
