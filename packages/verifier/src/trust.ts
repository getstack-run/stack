/**
 * Trust anchoring: which keys a Signed record's signatures must chain to.
 *
 *   - Roots come from the set pinned in this build (`./trust-roots.ts`) or,
 *     instead, from the caller's trust anchors, extended by any signed trust
 *     root list a root signed and that has not expired.
 *   - An operator key is trusted only through an operator key certificate a
 *     root signed, and only for signatures made inside the certificate's
 *     validity window.
 *
 * Nothing here reads a key set inside the pack as trusted.
 */

import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { canonicalize } from './canonicalize.js';
import type { JwkLike } from './cose.js';
import { PINNED_TRUST_ROOTS } from './trust-roots.js';
import type { VerifyOptions } from './types.js';

export const OPERATOR_KEY_CERTIFICATE_TYPE = 'stack_operator_key_certificate';
export const TRUST_ROOT_LIST_TYPE = 'stack_trust_root_list';

/** How far in the future a trust root list's `issued_at_ms` may sit (clock skew). */
const LIST_ISSUE_SKEW_MS = 5 * 60 * 1000;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

export interface TrustRoot {
  kid: string;
  thumbprint: string;
  jwk: JwkLike;
  source: 'pinned' | 'anchor' | 'list';
}

export interface TrustProblem {
  code: 'NO_TRUST_ROOT' | 'TRUST_ANCHOR_INVALID' | 'TRUST_ROOT_LIST_INVALID' | 'TRUST_ROOT_LIST_EXPIRED';
  message: string;
}

export interface TrustContext {
  roots: TrustRoot[];
  problems: TrustProblem[];
  /** Where the base roots came from, for the report. */
  base: 'pinned' | 'anchor' | 'anchor+pinned';
}

/** RFC 7638 thumbprint of an Ed25519 public JWK (SHA-256, base64url). */
export function jwkThumbprint(jwk: { kty?: unknown; crv?: unknown; x?: unknown }): string | null {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') return null;
  return createHash('sha256')
    .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }), 'utf8')
    .digest('base64url');
}

/**
 * A root key must be a public Ed25519 JWK with a kid. Returns the
 * normalised key (only the members a verifier needs) or an error.
 */
export function parseRootJwk(value: unknown): { ok: true; jwk: JwkLike; thumbprint: string } | { ok: false; error: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { ok: false, error: 'a root key is not a JWK object' };
  const jwk = value as Record<string, unknown>;
  if (jwk['d'] !== undefined) return { ok: false, error: 'private key material is forbidden in a root key' };
  if (jwk['kty'] !== 'OKP' || jwk['crv'] !== 'Ed25519') return { ok: false, error: 'a root key must be an Ed25519 OKP key' };
  if (typeof jwk['kid'] !== 'string' || jwk['kid'].length === 0) return { ok: false, error: 'a root key must have a kid' };
  const x = jwk['x'];
  if (typeof x !== 'string' || !BASE64URL.test(x) || Buffer.from(x, 'base64url').length !== 32) {
    return { ok: false, error: `root key '${jwk['kid']}' has no 32-byte base64url x` };
  }
  if (jwk['alg'] !== undefined && jwk['alg'] !== 'EdDSA') return { ok: false, error: `root key '${jwk['kid']}' alg must be EdDSA` };
  if (jwk['use'] !== undefined && jwk['use'] !== 'sig') return { ok: false, error: `root key '${jwk['kid']}' use must be sig` };
  const normalised: JwkLike = { kty: 'OKP', crv: 'Ed25519', x, kid: jwk['kid'] };
  return { ok: true, jwk: normalised, thumbprint: jwkThumbprint(normalised)! };
}

/** Verify a raw Ed25519 signature (base64url) over `data` with any of `keys`. */
export function verifyRawSignature(data: Buffer, signature: unknown, keys: readonly JwkLike[]): boolean {
  if (typeof signature !== 'string' || !BASE64URL.test(signature)) return false;
  const sig = Buffer.from(signature, 'base64url');
  if (sig.length !== 64) return false;
  for (const jwk of keys) {
    try {
      const key = createPublicKey({ key: jwk as import('node:crypto').JsonWebKey, format: 'jwk' });
      if (cryptoVerify(null, data, key, sig)) return true;
    } catch {
      // an unusable key verifies nothing
    }
  }
  return false;
}

function isSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function addRoot(roots: TrustRoot[], root: TrustRoot): void {
  if (!roots.some((r) => r.kid === root.kid && r.thumbprint === root.thumbprint)) roots.push(root);
}

/**
 * Check one signed trust root list against the base roots. Only base roots
 * (pinned or caller anchors) may sign a list; a key a list adds cannot sign
 * another list.
 */
export function verifyTrustRootList(
  value: unknown,
  baseRoots: readonly TrustRoot[],
  nowMs: number,
): { ok: true; roots: TrustRoot[] } | { ok: false; problem: TrustProblem } {
  const invalid = (message: string) => ({ ok: false as const, problem: { code: 'TRUST_ROOT_LIST_INVALID' as const, message } });
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid('the trust root list is not an object');
  const { list, signer_kid: signerKid, signature } = value as Record<string, unknown>;
  if (!list || typeof list !== 'object' || Array.isArray(list)) return invalid('the trust root list has no `list` object');
  if (typeof signerKid !== 'string' || signerKid.length === 0) return invalid('the trust root list has no signer_kid');
  const body = list as Record<string, unknown>;
  if (body['type'] !== TRUST_ROOT_LIST_TYPE || body['version'] !== 1) {
    return invalid(`the trust root list is not a version 1 ${TRUST_ROOT_LIST_TYPE}`);
  }
  const issuedAt = body['issued_at_ms'];
  const notAfter = body['not_after_ms'];
  if (!isSafeInt(issuedAt) || !isSafeInt(notAfter) || notAfter <= issuedAt) {
    return invalid('the trust root list has no valid issued_at_ms / not_after_ms window');
  }
  const signers = baseRoots.filter((root) => root.kid === signerKid).map((root) => root.jwk);
  if (signers.length === 0) return invalid(`the trust root list is signed by '${signerKid}', which is not a pinned root or trust anchor`);
  if (!verifyRawSignature(Buffer.from(canonicalize(body), 'utf8'), signature, signers)) {
    return invalid(`the trust root list signature by '${signerKid}' does not verify`);
  }
  // Time checks come after the signature so an unsigned list never reports
  // anything but invalid.
  if (nowMs > notAfter) {
    return {
      ok: false,
      problem: {
        code: 'TRUST_ROOT_LIST_EXPIRED',
        message: `the trust root list signed by '${signerKid}' expired at ${new Date(notAfter).toISOString()}`,
      },
    };
  }
  if (issuedAt > nowMs + LIST_ISSUE_SKEW_MS) return invalid('the trust root list is issued in the future');
  const keys = body['keys'];
  if (!Array.isArray(keys) || keys.length === 0) return invalid('the trust root list names no keys');
  const roots: TrustRoot[] = [];
  for (const key of keys) {
    const parsed = parseRootJwk(key);
    if (!parsed.ok) return invalid(`the trust root list holds an unusable key: ${parsed.error}`);
    addRoot(roots, { kid: parsed.jwk.kid!, thumbprint: parsed.thumbprint, jwk: parsed.jwk, source: 'list' });
  }
  return { ok: true, roots };
}

/** Build the trusted root set for one verification. Never throws. */
export function resolveTrust(options: VerifyOptions, pinned: readonly unknown[] = PINNED_TRUST_ROOTS): TrustContext {
  const problems: TrustProblem[] = [];
  const base: TrustRoot[] = [];
  const anchors = options.trustAnchors;
  const usePinned = anchors === undefined || options.includePinnedRoots === true;
  if (usePinned) {
    for (const key of pinned) {
      const parsed = parseRootJwk(key);
      // A malformed pinned key is a build defect: leave it out, which can
      // only make verification fail.
      if (parsed.ok) addRoot(base, { kid: parsed.jwk.kid!, thumbprint: parsed.thumbprint, jwk: parsed.jwk, source: 'pinned' });
    }
  }
  if (anchors !== undefined) {
    if (!Array.isArray(anchors)) {
      problems.push({ code: 'TRUST_ANCHOR_INVALID', message: 'trustAnchors must be an array of JWKs' });
    } else {
      for (const key of anchors) {
        const parsed = parseRootJwk(key);
        if (!parsed.ok) {
          problems.push({ code: 'TRUST_ANCHOR_INVALID', message: parsed.error });
          continue;
        }
        addRoot(base, { kid: parsed.jwk.kid!, thumbprint: parsed.thumbprint, jwk: parsed.jwk, source: 'anchor' });
      }
    }
  }
  const roots = [...base];
  const nowMs = options.now ?? Date.now();
  for (const list of options.trustRootLists ?? []) {
    const checked = verifyTrustRootList(list, base, nowMs);
    if (!checked.ok) {
      problems.push(checked.problem);
      continue;
    }
    for (const root of checked.roots) addRoot(roots, root);
  }
  if (roots.length === 0) {
    problems.push({
      code: 'NO_TRUST_ROOT',
      message: anchors === undefined
        ? 'no pinned root configured for this build; pass a trust anchor (--trust-anchor) to verify'
        : 'no usable trust anchor was given',
    });
  }
  return {
    roots,
    problems,
    base: anchors === undefined ? 'pinned' : usePinned ? 'anchor+pinned' : 'anchor',
  };
}

export interface CertifiedOperatorKey {
  kid: string;
  thumbprint: string;
  notBeforeMs: number;
  notAfterMs: number;
}

/** Check one operator key certificate against the trusted roots. */
export function verifyOperatorKeyCertificate(
  value: unknown,
  roots: readonly TrustRoot[],
  operatorId: string | null,
): { ok: true; key: CertifiedOperatorKey } | { ok: false; error: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { ok: false, error: 'a certificate is not an object' };
  const { certificate, signer_kid: signerKid, signature } = value as Record<string, unknown>;
  if (!certificate || typeof certificate !== 'object' || Array.isArray(certificate)) {
    return { ok: false, error: 'a certificate has no `certificate` object' };
  }
  if (typeof signerKid !== 'string' || signerKid.length === 0) return { ok: false, error: 'a certificate has no signer_kid' };
  const body = certificate as Record<string, unknown>;
  const kid = typeof body['kid'] === 'string' ? body['kid'] : '?';
  const signers = roots.filter((root) => root.kid === signerKid).map((root) => root.jwk);
  if (signers.length === 0) {
    return { ok: false, error: `certificate for '${kid}' is signed by '${signerKid}', which is not a trusted root` };
  }
  if (!verifyRawSignature(Buffer.from(canonicalize(body), 'utf8'), signature, signers)) {
    return { ok: false, error: `certificate for '${kid}' has a signature by '${signerKid}' that does not verify` };
  }
  if (body['type'] !== OPERATOR_KEY_CERTIFICATE_TYPE || body['version'] !== 1) {
    return { ok: false, error: `certificate for '${kid}' is not a version 1 ${OPERATOR_KEY_CERTIFICATE_TYPE}` };
  }
  if (typeof body['kid'] !== 'string' || body['kid'].length === 0) return { ok: false, error: 'a certificate names no kid' };
  if (typeof body['jwk_thumbprint'] !== 'string' || !BASE64URL.test(body['jwk_thumbprint'])) {
    return { ok: false, error: `certificate for '${kid}' has no jwk_thumbprint` };
  }
  if (operatorId === null || body['operator_id'] !== operatorId) {
    return { ok: false, error: `certificate for '${kid}' names operator '${String(body['operator_id'])}', not the pack's issuer` };
  }
  const notBefore = body['not_before_ms'];
  const notAfter = body['not_after_ms'];
  if (!isSafeInt(notBefore) || !isSafeInt(notAfter) || notAfter < notBefore || !isSafeInt(body['issued_at_ms'])) {
    return { ok: false, error: `certificate for '${kid}' has no valid validity window` };
  }
  return {
    ok: true,
    key: { kid: body['kid'], thumbprint: body['jwk_thumbprint'], notBeforeMs: notBefore, notAfterMs: notAfter },
  };
}

/**
 * Fetch a signed trust root list over HTTPS. The answer is NOT trusted
 * because it arrived over TLS: pass it to `verifyPack` in
 * `trustRootLists`, which accepts it only when a root signed it.
 */
export async function fetchTrustRootList(
  url: string,
  options: { timeoutMs?: number; maxBytes?: number; fetchImpl?: typeof fetch } = {},
): Promise<unknown> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('the trust root list URL is not a URL');
  }
  if (parsed.protocol !== 'https:') throw new Error('the trust root list URL must use https');
  if (parsed.username || parsed.password) throw new Error('the trust root list URL must not carry credentials');
  const maxBytes = options.maxBytes ?? 256 * 1024;
  const response = await (options.fetchImpl ?? fetch)(parsed, {
    redirect: 'error',
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
  });
  if (response.status !== 200) throw new Error(`the trust root list URL answered ${response.status}`);
  const declared = Number(response.headers.get('content-length') ?? '0');
  if (declared > maxBytes) throw new Error('the trust root list is too large');
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) throw new Error('the trust root list is too large');
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new Error('the trust root list is not JSON');
  }
}
