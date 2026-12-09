import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { CmekRevokedError } from '@stack/shared';
import { AwsKeyProvider, parseKmsRegion } from './aws-key-provider.js';
import type { EncryptionContext, KeyProvider } from './key-provider.js';

export { parseKmsRegion };
export type { EncryptionContext };

/** How long an unwrapped data key may be remembered, counted from the unwrap and never extended by reads. */
export const DECRYPT_KEY_MAX_AGE_MS = 24 * 60 * 60 * 1000;
/** The most unwrapped data keys, and the most reusable encrypt keys, kept in memory at once. */
export const KEY_CACHE_MAX_ENTRIES = 5_000;
/** How long one generated data key keeps sealing new values for the same account and purpose. */
export const ENCRYPT_KEY_MAX_AGE_MS = 24 * 60 * 60 * 1000;
/** How many values one generated data key may seal before a new one is made (2^24; random 96-bit IVs stay safe far beyond it). */
export const ENCRYPT_KEY_MAX_USES = 2 ** 24;
/** The entries of a context that the key service sees: the account and the purpose, never the row. */
const KEY_SERVICE_CONTEXT_FIELDS = ['operator_id', 'purpose'] as const;
/** How often the key-service usage line is logged. */
export const KEY_SERVICE_REPORT_INTERVAL_MS = 60 * 60 * 1000;
/** Purposes shown by name in the usage line; the rest are folded into "other". */
const REPORT_MAX_PURPOSES = 10;

/** A purpose is logged only when it looks like a purpose word, never an id or a value. */
const PURPOSE_PATTERN = /^[a-z0-9_.:-]{1,40}$/i;

interface CachedKey {
  buffer: Buffer;
  operatorId: string | undefined;
}

interface DecryptEntry extends CachedKey {
  unwrappedAt: number;
}

interface EncryptEntry extends CachedKey {
  wrapped: Buffer;
  createdAt: number;
  uses: number;
}

/**
 * Least-recently-used map of key buffers. A buffer is zeroed the moment it
 * leaves the map, whether it was evicted, replaced, expired or forgotten.
 */
class KeyMap<V extends CachedKey> {
  private readonly map = new Map<string, V>();

  constructor(private readonly maxEntries: number) {}

  get size(): number {
    return this.map.size;
  }

  entries(): IterableIterator<[string, V]> {
    return this.map.entries();
  }

  get(key: string): V | undefined {
    const entry = this.map.get(key);
    if (!entry) return undefined;
    this.map.delete(key);
    this.map.set(key, entry);
    return entry;
  }

  set(key: string, entry: V): void {
    this.delete(key);
    this.map.set(key, entry);
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value as string;
      this.delete(oldest);
    }
  }

  delete(key: string): void {
    const entry = this.map.get(key);
    if (!entry) return;
    entry.buffer.fill(0);
    this.map.delete(key);
  }

  forgetOperator(operatorId: string): void {
    for (const [key, entry] of [...this.map]) {
      if (entry.operatorId === operatorId) this.delete(key);
    }
  }

  clear(): void {
    for (const key of [...this.map.keys()]) this.delete(key);
  }
}

export interface KeyServiceStats {
  /** Calls made to the key service in the period, by purpose. */
  calls: Record<string, number>;
  /** Data keys answered from memory in the period, by purpose. */
  hits: Record<string, number>;
  totalCalls: number;
  totalHits: number;
}

/** The part of a context the key service sees: only the account and the purpose, whichever are present. */
export function reducedContext(ctx: EncryptionContext): EncryptionContext {
  const reduced: EncryptionContext = {};
  for (const field of KEY_SERVICE_CONTEXT_FIELDS) {
    const value = ctx[field];
    if (value !== undefined) reduced[field] = value;
  }
  return reduced;
}

/** A context handed to the key service, or none at all when it is empty. */
function keyServiceContext(ctx: EncryptionContext | undefined): EncryptionContext | undefined {
  return ctx && Object.keys(ctx).length > 0 ? ctx : undefined;
}

function purposeOf(context?: EncryptionContext): string {
  const purpose = context?.['purpose'];
  if (!purpose) return 'none';
  return PURPOSE_PATTERN.test(purpose) ? purpose : 'other';
}

function sortedCounts(counts: Record<string, number>): Array<[string, number]> {
  return Object.entries(counts).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

/** The one line logged each period. Holds purposes and counts only. */
export function formatKeyServiceLine(stats: KeyServiceStats): string {
  const sorted = sortedCounts(stats.calls);
  const shown = sorted.slice(0, REPORT_MAX_PURPOSES);
  const rest = sorted.slice(REPORT_MAX_PURPOSES).reduce((sum, [, n]) => sum + n, 0);
  const parts = shown.map(([purpose, n]) => `${purpose} ${n}`);
  if (rest > 0) parts.push(`other ${rest}`);
  const detail = parts.length > 0 ? ` (${parts.join(', ')})` : '';
  return `[kms] last hour: ${stats.totalCalls.toLocaleString('en-US')} key-service calls${detail}, ${stats.totalHits.toLocaleString('en-US')} answered from memory`;
}

/**
 * Per-operator CMEK status as resolved at encrypt/decrypt time.
 * Mirrors the operators.cmek_status column added in migration 0034.
 */
type CmekStatus = 'none' | 'migrating' | 'active' | 'revoking' | 'revoked';

interface OperatorCmekState {
  keyArn: string | null;
  status: CmekStatus;
}

export type ResolveOperatorKey = (operatorId: string) => Promise<OperatorCmekState>;

export interface OperatorKeyHandlers {
  /** Resolves the per-operator CMEK state (status + keyArn). */
  resolve: ResolveOperatorKey;
  /**
   * Called when a KMS Encrypt or Decrypt throws AccessDeniedException — i.e.
   * the customer has revoked our IAM grant on their CMK — BEFORE the KmsService
   * rethrows as CmekRevokedError. Lets the caller evict its per-operator
   * resolver cache so the next request after a revoke does not sit on a stale
   * 5-minute-cached `active` state and route to the same revoked key again.
   */
  evict?: (operatorId: string) => void;
  /**
   * Called when decryptDirect succeeds via the no-context fallback path AFTER
   * the with-context attempt failed with InvalidCiphertextException. Indicates
   * a legacy (pre-CMEK-AAD) row was redeemed. Telemetry signal — new (post-3.5)
   * rows hitting this callback would mean the forward-only AAD rule was
   * violated somewhere. Caller typically wires this to a Sentry breadcrumb so
   * we can watch the redemption rate trend to zero.
   */
  onLegacyFallback?: (info: { operatorId?: string; hasExpectedContext: boolean }) => void;
}

export interface KmsConfig {
  /**
   * Who wraps and unwraps. Omitted, STACK's hosted deployment is assumed:
   * AWS KMS in `region`. A deployment with its own key service or key file
   * passes a provider.
   */
  provider?: KeyProvider;
  /** AWS region of the default key. Required unless a provider is given. */
  region?: string;
  /**
   * STACK platform default key. Used when:
   *  - the call has no operator_id context (system-scoped ciphertext)
   *  - the operator's CMEK status is 'none'
   *  - the operator's CMEK status is 'revoking' (we're migrating back to platform)
   *  - the operator is op_stack_system (dogfood carve-out — never use a customer key)
   */
  defaultKeyId: string;
  /**
   * The dogfood operator's ID — when present, encrypt routes for this operator
   * short-circuit to the platform key BEFORE the resolver is consulted, even
   * if a resolver is configured. Defense-in-depth against any callsite that
   * reaches `kms.encrypt` for `op_stack_system` without going through
   * `CmekService.enable` (which has its own carve-out gate at the service
   * layer). Empty / unset means no short-circuit — fine in tests + dev.
   */
  stackSystemOperatorId?: string;
  /**
   * Resolves the per-operator CMEK state. Implementations are expected to
   * cache (e.g. 5-min TTL with Redis pub/sub invalidation on `stack:cmek-updated`).
   * If omitted, every call uses the default key — useful in dev/test.
   */
  resolveOperatorKey?: ResolveOperatorKey;
  /** Clock in milliseconds; tests inject one. Defaults to `Date.now`. */
  now?: () => number;
}

interface Envelope {
  /**
   * Envelope version — absent/1 means no context, 2 means context-bound, 3 means
   * context-bound with the data key wrapped under the reduced context `kctx`.
   */
  v?: number;
  iv: string;
  authTag: string;
  data: string;
  encryptedDataKey: string;
  ctx?: EncryptionContext;
  /**
   * Version 3 only: the context the data key was wrapped under at the key service, the
   * `operator_id` and `purpose` entries of `ctx`. Stored so decrypt never re-derives what
   * the key was wrapped under, and checked against `ctx` so it cannot be swapped.
   */
  kctx?: EncryptionContext;
  /**
   * The reference the provider needs to route the unwrap of
   * `encryptedDataKey` back to the key that wrapped it. For AWS KMS it is the
   * full key ARN, because a client is bound to one region and the region is in
   * the ARN. Absent on pre-Path-B (pre-2026-05-14) envelopes — those were
   * always written by a single-region client (eu-north-1 in prod) so decrypt
   * falls back to the provider's default.
   *
   * Only written when the provider says the key id is routable (a full ARN).
   * Bare-UUID platform keys, and every key of a local provider, leave it absent.
   */
  keyRef?: string;
}

/**
 * Direct-encrypt wrapper. AWS KMS Encrypt returns opaque ciphertext bytes
 * with no region in them. To route Decrypt to the right regional endpoint
 * we prepend a tiny wrapper carrying the wrapping key's ARN. Only used
 * when the provider names a routable key reference — platform-key (bare UUID)
 * direct encrypts stay raw, matching the legacy shape.
 *
 *   [ 0xDC 0xCE 0x4B 0x4D ][ keyRef_len uint16 BE ][ keyRef utf-8 ][ raw KMS blob ]
 *      ^ magic prefix ^
 *
 * 4-byte magic collision against a raw KMS blob is ~1/2^32. AWS KMS blobs
 * in practice start with `0x01` (their internal version byte); we picked a
 * sentinel that does not collide with that prefix and would not collide
 * with any plausible future KMS version byte either.
 */
const DIRECT_WRAP_MAGIC = Buffer.from([0xdc, 0xce, 0x4b, 0x4d]);

function wrapDirectBlob(rawBlob: Buffer, keyRef: string): Buffer {
  const keyRefBytes = Buffer.from(keyRef, 'utf8');
  if (keyRefBytes.length > 0xffff) {
    throw new Error('KMS keyRef exceeds 65535 bytes — refusing to wrap');
  }
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(keyRefBytes.length, 0);
  return Buffer.concat([DIRECT_WRAP_MAGIC, lenBuf, keyRefBytes, rawBlob]);
}

interface UnwrappedDirect {
  keyRef: string | null;
  rawBlob: Buffer;
}

function unwrapDirectBlob(blob: Buffer): UnwrappedDirect {
  if (blob.length < DIRECT_WRAP_MAGIC.length + 2) {
    return { keyRef: null, rawBlob: blob };
  }
  for (let i = 0; i < DIRECT_WRAP_MAGIC.length; i++) {
    if (blob[i] !== DIRECT_WRAP_MAGIC[i]) {
      return { keyRef: null, rawBlob: blob };
    }
  }
  const keyRefLen = blob.readUInt16BE(DIRECT_WRAP_MAGIC.length);
  const headerEnd = DIRECT_WRAP_MAGIC.length + 2 + keyRefLen;
  if (blob.length < headerEnd) {
    return { keyRef: null, rawBlob: blob };
  }
  const keyRef = blob
    .slice(DIRECT_WRAP_MAGIC.length + 2, headerEnd)
    .toString('utf8');
  const rawBlob = blob.slice(headerEnd);
  return { keyRef, rawBlob };
}

function contextsMatch(a: EncryptionContext, b: EncryptionContext): boolean {
  const aKeys = Object.keys(a).sort();
  const bKeys = Object.keys(b).sort();
  if (aKeys.length !== bKeys.length) return false;
  return aKeys.every((k, i) => bKeys[i] === k && a[k] === b[k]);
}

export class KmsService {
  private readonly provider: KeyProvider;
  private defaultKeyId: string;
  private stackSystemOperatorId?: string;
  private resolveOperatorKey?: ResolveOperatorKey;
  private evictCache?: (operatorId: string) => void;
  private onLegacyFallback?: (info: { operatorId?: string; hasExpectedContext: boolean }) => void;
  private readonly now: () => number;
  /** Unwrapped data keys by (wrapped key, context, keyRef). Platform default key only. */
  private readonly decryptCache = new KeyMap<DecryptEntry>(KEY_CACHE_MAX_ENTRIES);
  /** Generated data keys still sealing new values, by (key id, context). Platform default key only. */
  private readonly encryptKeys = new KeyMap<EncryptEntry>(KEY_CACHE_MAX_ENTRIES);
  private readonly pendingGenerate = new Map<string, Promise<EncryptEntry>>();
  private statCalls = new Map<string, number>();
  private statHits = new Map<string, number>();

  constructor(config: KmsConfig) {
    this.now = config.now ?? Date.now;
    if (config.provider) {
      this.provider = config.provider;
    } else if (config.region) {
      this.provider = new AwsKeyProvider({ region: config.region });
    } else {
      throw new Error('KmsService needs a key provider or an AWS region');
    }
    this.defaultKeyId = config.defaultKeyId;
    this.stackSystemOperatorId = config.stackSystemOperatorId || undefined;
    this.resolveOperatorKey = config.resolveOperatorKey;
  }

  /** Which provider wraps this deployment's keys. For startup logs and health output. */
  get providerKind(): KeyProvider['kind'] {
    return this.provider.kind;
  }

  /** Whether an operator may bring a key of their own (CMEK). False on a local key file. */
  get supportsCustomerKeys(): boolean {
    return this.provider.supportsCustomerKeys;
  }

  /**
   * Late-wire per-operator key handlers. Used by the API + worker bootstraps
   * after operatorRepo + a cache (and optional Sentry hook) exist.
   *
   * Replaces the older `setResolveOperatorKey` so all callbacks ride a single
   * setter and new hooks can be added without growing the surface area.
   */
  setOperatorKeyHandlers(handlers: OperatorKeyHandlers): void {
    this.resolveOperatorKey = handlers.resolve;
    this.evictCache = handlers.evict;
    this.onLegacyFallback = handlers.onLegacyFallback;
  }

  /**
   * Resolve which KMS key to use for an outgoing Encrypt/GenerateDataKey,
   * honouring the per-operator CMEK status when context carries operator_id.
   *
   * Status semantics:
   *  - none:      default key (no CMEK configured)
   *  - migrating: customer key (new writes go to customer key so backfill
   *               can verify zero rows under the old keyRef)
   *  - active:    customer key
   *  - revoking:  default key (new writes go back to platform key; backfill
   *               re-encrypts existing customer-keyed rows)
   *  - revoked:   throw CmekRevokedError — writing new ciphertext we can
   *               never read is worse than failing the request.
   */
  private async resolveEncryptKey(
    context?: EncryptionContext,
  ): Promise<{ keyId: string; platformOnly: boolean }> {
    const platform = { keyId: this.defaultKeyId, platformOnly: true };
    if (!this.resolveOperatorKey || !context?.operator_id) return platform;
    // Dogfood carve-out, asserted at the resolver layer so the carve-out at
    // CmekService.enable + CmekMigrationWorker.tick is not the only line of
    // defense. If anything ever reaches `kms.encrypt` for the dogfood operator
    // via a path that bypasses those services, the platform key stays in use.
    if (this.stackSystemOperatorId && context.operator_id === this.stackSystemOperatorId) {
      return platform;
    }
    const state = await this.resolveOperatorKey(context.operator_id);
    switch (state.status) {
      case 'active':
      case 'migrating':
        return { keyId: state.keyArn ?? this.defaultKeyId, platformOnly: false };
      case 'revoked':
        throw new CmekRevokedError(context.operator_id, state.keyArn ?? undefined);
      case 'revoking':
        // Writes go back to the platform key, but the operator is mid-change:
        // nothing about them is remembered.
        return { keyId: this.defaultKeyId, platformOnly: false };
      case 'none':
      default:
        return platform;
    }
  }

  /**
   * Whether an operator's data keys may be remembered: only while the operator
   * has no customer-managed key in play. An unreadable state is never cached.
   */
  private async operatorUsesPlatformKey(operatorId: string | undefined): Promise<boolean> {
    if (!operatorId || !this.resolveOperatorKey) return true;
    if (this.stackSystemOperatorId && operatorId === this.stackSystemOperatorId) return true;
    try {
      return (await this.resolveOperatorKey(operatorId)).status === 'none';
    } catch {
      return false;
    }
  }

  private countCall(purpose: string): void {
    this.statCalls.set(purpose, (this.statCalls.get(purpose) ?? 0) + 1);
  }

  private countHit(purpose: string): void {
    this.statHits.set(purpose, (this.statHits.get(purpose) ?? 0) + 1);
  }

  /** Counts since the last report, by purpose. Never holds a key, an operator or a row id. */
  keyServiceStats(): KeyServiceStats {
    const toRecord = (m: Map<string, number>): Record<string, number> => Object.fromEntries(m);
    const sum = (m: Map<string, number>): number => [...m.values()].reduce((a, b) => a + b, 0);
    return {
      calls: toRecord(this.statCalls),
      hits: toRecord(this.statHits),
      totalCalls: sum(this.statCalls),
      totalHits: sum(this.statHits),
    };
  }

  /**
   * Log one usage line every `intervalMs` (an hour by default) and start the
   * count again. The timer never keeps the process alive. Returns a stop function.
   */
  startKeyServiceReport(
    log: (line: string) => void,
    intervalMs: number = KEY_SERVICE_REPORT_INTERVAL_MS,
  ): () => void {
    const timer = setInterval(() => {
      const stats = this.keyServiceStats();
      this.statCalls = new Map();
      this.statHits = new Map();
      log(formatKeyServiceLine(stats));
    }, intervalMs);
    timer.unref();
    return () => clearInterval(timer);
  }

  /** Drop every remembered key of one operator (its customer key changed or was revoked). */
  forgetOperator(operatorId: string): void {
    this.decryptCache.forgetOperator(operatorId);
    this.encryptKeys.forgetOperator(operatorId);
  }

  /** Drop every remembered key. For tests. */
  clearKeyCache(): void {
    this.decryptCache.clear();
    this.encryptKeys.clear();
  }

  /** The operator's customer key failed: forget its keys here and in the caller's resolver cache. */
  private evictOperator(operatorId: string): void {
    this.forgetOperator(operatorId);
    this.evictCache?.(operatorId);
  }

  private decryptCacheKey(wrapped: Buffer, canonicalContext: string, keyRef: string | undefined): string {
    return createHash('sha256')
      .update(wrapped)
      .update('\0')
      .update(canonicalContext)
      .update('\0')
      .update(keyRef ?? '')
      .digest('hex');
  }

  private rememberUnwrapped(cacheKey: string, key: Buffer, operatorId: string | undefined): void {
    this.decryptCache.set(cacheKey, {
      buffer: Buffer.from(key),
      operatorId,
      unwrappedAt: this.now(),
    });
  }

  private async generateDataKey(
    keyId: string,
    context: EncryptionContext | undefined,
  ): Promise<{ plaintext: Buffer; wrapped: Buffer }> {
    this.countCall(purposeOf(context));
    try {
      return await this.provider.generateDataKey({
        keyId,
        ...(context ? { context } : {}),
      });
    } catch (err) {
      if (
        this.provider.classify(err) === 'access_denied'
        && context?.operator_id
        && keyId !== this.defaultKeyId
      ) {
        this.evictOperator(context.operator_id);
        throw new CmekRevokedError(context.operator_id, keyId);
      }
      throw err;
    }
  }

  /**
   * A data key for the platform default key and this key-service context, reused
   * while it is young and has sealed few values. The caller gets a copy to zero after use.
   */
  private async reusableDataKey(
    keyId: string,
    context: EncryptionContext | undefined,
    canonicalContext: string,
    operatorId: string | undefined,
  ): Promise<{ plaintext: Buffer; wrapped: Buffer }> {
    const mapKey = `${keyId}\0${canonicalContext}`;
    for (;;) {
      const current = this.encryptKeys.get(mapKey);
      if (current) {
        const fresh = this.now() - current.createdAt < ENCRYPT_KEY_MAX_AGE_MS
          && current.uses < ENCRYPT_KEY_MAX_USES;
        if (fresh) {
          current.uses += 1;
          return { plaintext: Buffer.from(current.buffer), wrapped: current.wrapped };
        }
        this.encryptKeys.delete(mapKey);
      }
      let pending = this.pendingGenerate.get(mapKey);
      if (!pending) {
        pending = this.generateDataKey(keyId, context)
          .then((generated) => {
            const entry: EncryptEntry = {
              buffer: Buffer.from(generated.plaintext),
              wrapped: Buffer.from(generated.wrapped),
              operatorId,
              createdAt: this.now(),
              uses: 0,
            };
            this.encryptKeys.set(mapKey, entry);
            // Reading back what this process wrote costs nothing.
            const keyRef = this.provider.routableKeyRef(keyId) ?? undefined;
            this.rememberUnwrapped(
              this.decryptCacheKey(entry.wrapped, canonicalContext, keyRef),
              generated.plaintext,
              operatorId,
            );
            return entry;
          })
          .finally(() => {
            this.pendingGenerate.delete(mapKey);
          });
        this.pendingGenerate.set(mapKey, pending);
      }
      await pending;
    }
  }

  /**
   * Encrypt credential using KMS envelope encryption.
   * If `context` is provided it is bound into both the KMS EncryptionContext
   * (protecting the data key unwrap) and the local AES-GCM AAD (protecting
   * the payload). The context is stored in the envelope so decrypt can re-bind it.
   *
   * If context carries operator_id and a CMEK resolver is configured, the
   * outgoing data key is generated under the customer's CMK instead of the
   * platform default. The envelope's keyRef records which key was used so
   * decrypt() works regardless of the operator's current CMEK status.
   */
  async encrypt(
    plaintext: string,
    context?: EncryptionContext,
  ): Promise<{ ciphertext: string; keyRef: string }> {
    const { keyId, platformOnly } = await this.resolveEncryptKey(context);
    const reusable = platformOnly && keyId === this.defaultKeyId;
    // The platform key's data key is wrapped under the account and purpose alone, so one key serves
    // every row of them; the row is still bound by the full context as AAD. Any other case keeps
    // the full context at the key service, as before.
    const kctx = reusable && context ? reducedContext(context) : undefined;
    const dataKey = reusable
      ? await this.reusableDataKey(
        keyId,
        kctx ? keyServiceContext(kctx) : context,
        kctx ? canonicalize(kctx) : context ? canonicalize(context) : '',
        context?.operator_id,
      )
      : await this.generateDataKey(keyId, context);

    let iv: Buffer;
    let encrypted: Buffer;
    let authTag: Buffer;
    try {
      iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', dataKey.plaintext, iv);
      if (context) {
        cipher.setAAD(Buffer.from(canonicalize(context), 'utf8'));
      }
      encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
      authTag = cipher.getAuthTag();
    } finally {
      // The reusable path hands out a private copy; a provider's own buffer is never touched.
      if (reusable) dataKey.plaintext.fill(0);
    }

    // Embed keyRef in the envelope only when the provider can route by it:
    // bare UUIDs (the platform default key id in prod today) have no region
    // to encode, and decrypt routes them to the default-region client.
    const keyRef = this.provider.routableKeyRef(keyId);
    const envelope: Envelope = {
      v: context ? (kctx ? 3 : 2) : 1,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      data: encrypted.toString('base64'),
      encryptedDataKey: dataKey.wrapped.toString('base64'),
      ...(context ? { ctx: context } : {}),
      ...(kctx ? { kctx } : {}),
      ...(keyRef ? { keyRef } : {}),
    };

    return {
      ciphertext: Buffer.from(JSON.stringify(envelope)).toString('base64'),
      keyRef: keyId,
    };
  }

  /**
   * Decrypt credential. If the envelope was encrypted with a context, the caller
   * MUST supply a matching expected context; mismatches throw. Legacy envelopes
   * without a context decrypt unchanged so existing rows keep working.
   *
   * If KMS returns AccessDeniedException the customer has revoked our IAM
   * grant on their CMK — throw CmekRevokedError so the caller fail-closes
   * with 503 and the operator gets surfaced a remediation path.
   *
   * `options.fresh` reads the data key from the key service instead of memory.
   */
  async decrypt(
    ciphertext: string,
    expectedContext?: EncryptionContext,
    options?: { fresh?: boolean },
  ): Promise<string> {
    const envelope = JSON.parse(Buffer.from(ciphertext, 'base64').toString('utf8')) as Envelope;

    const envelopeCtx = envelope.ctx;
    if (envelopeCtx) {
      if (!expectedContext) {
        throw new Error('KMS decrypt: envelope is context-bound but no expected context supplied');
      }
      if (!contextsMatch(envelopeCtx, expectedContext)) {
        throw new Error('KMS decrypt: envelope context does not match caller expectation');
      }
    }

    // The unwrap names no key: AWS KMS derives it from the ciphertext
    // metadata itself, so a service configured with `defaultKeyId=KEY_B` can
    // decrypt blobs that were encrypted under `KEY_A` as long as IAM allows
    // it. Passing this.defaultKeyId explicitly would fail when the envelope
    // was written under a different key (platform-key rotation, per-operator
    // CMEK keys, etc.). The envelope's keyRef is only a routing hint (the
    // region of the wrapping key), never a key choice.
    const wrapped = Buffer.from(envelope.encryptedDataKey, 'base64');
    const purpose = purposeOf(envelopeCtx);
    const canonicalContext = envelopeCtx ? canonicalize(envelopeCtx) : '';

    // Version 3 wraps the data key under the reduced context it records. The record is trusted only
    // when it is exactly what the full context reduces to, so it cannot be swapped for another.
    let wrapContext: EncryptionContext | undefined = envelopeCtx;
    let wrapCanonical = canonicalContext;
    if (envelope.v === 3) {
      if (!envelopeCtx || !envelope.kctx || !contextsMatch(envelope.kctx, reducedContext(envelopeCtx))) {
        throw new Error('KMS decrypt: envelope key context does not match its context');
      }
      wrapContext = keyServiceContext(envelope.kctx);
      wrapCanonical = canonicalize(envelope.kctx);
    }

    // Only the platform default key is remembered: an envelope under any other
    // key ref, or of an operator with a customer key in play, always goes to the provider.
    const cacheable = (!envelope.keyRef
      || envelope.keyRef === this.provider.routableKeyRef(this.defaultKeyId))
      && await this.operatorUsesPlatformKey(envelopeCtx?.operator_id);
    const cacheKey = cacheable
      ? this.decryptCacheKey(wrapped, wrapCanonical, envelope.keyRef)
      : '';

    let dataKey: Buffer | undefined;
    let ownCopy = false;
    // `fresh` skips the memory and asks the key service, to prove a wrapped key really unwraps.
    if (cacheable && !options?.fresh) {
      const hit = this.decryptCache.get(cacheKey);
      if (hit) {
        if (this.now() - hit.unwrappedAt < DECRYPT_KEY_MAX_AGE_MS) {
          dataKey = Buffer.from(hit.buffer);
          ownCopy = true;
          this.countHit(purpose);
        } else {
          this.decryptCache.delete(cacheKey);
        }
      }
    }
    if (!dataKey) {
      this.countCall(purpose);
      try {
        dataKey = await this.provider.unwrapDataKey({
          wrapped,
          ...(wrapContext ? { context: wrapContext } : {}),
          ...(envelope.keyRef ? { keyRef: envelope.keyRef } : {}),
        });
      } catch (err) {
        if (this.provider.classify(err) === 'access_denied' && envelopeCtx?.operator_id) {
          this.evictOperator(envelopeCtx.operator_id);
          throw new CmekRevokedError(envelopeCtx.operator_id);
        }
        throw err;
      }
      if (cacheable) this.rememberUnwrapped(cacheKey, dataKey, envelopeCtx?.operator_id);
    }

    try {
      const decipher = createDecipheriv(
        'aes-256-gcm',
        dataKey,
        Buffer.from(envelope.iv, 'base64'),
      );
      if (envelopeCtx) {
        decipher.setAAD(Buffer.from(canonicalContext, 'utf8'));
      }
      decipher.setAuthTag(Buffer.from(envelope.authTag, 'base64'));
      const decrypted = Buffer.concat([
        decipher.update(Buffer.from(envelope.data, 'base64')),
        decipher.final(),
      ]);

      return decrypted.toString('utf8');
    } finally {
      if (ownCopy) dataKey.fill(0);
    }
  }

  /**
   * Direct KMS encrypt for small data (e.g., signing key material, skill
   * invocation input/output buffers).
   *
   * If `operatorId` is supplied, the per-operator CMEK resolver routes the
   * outgoing Encrypt under the customer's key when CMEK is active. Omitting
   * it (the default) pins to the platform key — that's what STACK-scoped
   * material like passport signing-key wraps should use.
   *
   * The encryption context is honoured (same shape as the envelope path), so
   * AAD-bound direct-encrypts are possible for callers that want the
   * row-level tamper-evidence.
   */
  async encryptDirect(plaintext: Buffer, opts?: { operatorId?: string; context?: EncryptionContext }): Promise<Buffer> {
    let keyId = this.defaultKeyId;
    if (opts?.operatorId && this.resolveOperatorKey) {
      keyId = (await this.resolveEncryptKey({ operator_id: opts.operatorId, ...(opts.context ?? {}) })).keyId;
    }
    this.countCall(purposeOf(opts?.context));
    try {
      const rawBlob = await this.provider.wrap({
        keyId,
        plaintext,
        ...(opts?.context ? { context: opts.context } : {}),
      });
      // Wrap with the keyRef only when the provider can route by it: it gives
      // decryptDirect the region to route to. Bare-UUID platform keys emit raw
      // bytes, matching the pre-Path-B shape so existing rows continue to
      // round-trip unchanged.
      const keyRef = this.provider.routableKeyRef(keyId);
      return keyRef ? wrapDirectBlob(rawBlob, keyRef) : rawBlob;
    } catch (err) {
      if (
        this.provider.classify(err) === 'access_denied'
        && opts?.operatorId
        && keyId !== this.defaultKeyId
      ) {
        this.evictOperator(opts.operatorId);
        throw new CmekRevokedError(opts.operatorId, keyId);
      }
      throw err;
    }
  }

  /**
   * Decrypt a direct-encrypt blob (no envelope). The unwrap names no key: KMS
   * derives it from the ciphertext — safe under platform-key rotation
   * and per-operator CMEK.
   *
   * Unlike the envelope path, direct-encrypt does NOT embed its
   * EncryptionContext in the ciphertext. AWS KMS Decrypt is strict: pass
   * the same context that was used at encrypt time or it fails with
   * InvalidCiphertextException. Pre-CMEK rows were encryptDirect'd with
   * no context; post-CMEK rows are encryptDirect'd with operator_id +
   * store context. The caller cannot tell from the ciphertext bytes
   * which shape a given row is.
   *
   * So: try with `expectedContext` first; on context-mismatch failure,
   * retry without context (legacy shape). The dual-try is removable once
   * the migration worker has re-encrypted every legacy row.
   *
   * AccessDeniedException → CmekRevokedError when the caller identifies
   * the operator so the upstream handler can fail-close with 503.
   */
  async decryptDirect(ciphertext: Buffer, opts?: { operatorId?: string; expectedContext?: EncryptionContext }): Promise<Buffer> {
    // Path B wrapper: peel the keyRef out if present, leaving just the
    // raw blob for the unwrap. Wrapper absent → legacy shape, route to the
    // default (pre-Path-B writes were single-region).
    const { keyRef, rawBlob } = unwrapDirectBlob(ciphertext);
    const directPurpose = purposeOf(opts?.expectedContext);
    const tryDecrypt = (withContext: boolean): Promise<Buffer> => {
      this.countCall(directPurpose);
      return this.provider.unwrap({
        blob: rawBlob,
        ...(withContext && opts?.expectedContext ? { context: opts.expectedContext } : {}),
        ...(keyRef ? { keyRef } : {}),
      });
    };

    try {
      // Path A: try with expectedContext (new CMEK-aware rows).
      if (opts?.expectedContext) return await tryDecrypt(true);
      return await tryDecrypt(false);
    } catch (err) {
      const failure = this.provider.classify(err);
      if (failure === 'access_denied' && opts?.operatorId) {
        this.evictOperator(opts.operatorId);
        throw new CmekRevokedError(opts.operatorId);
      }
      // Path B fallback: the row was encryptDirect'd before CMEK landed
      // (no EncryptionContext at encrypt time). Retry without context.
      // A context-mismatch failure is what KMS throws when the context
      // shape mismatches; any other failure is not a signal to retry.
      if (opts?.expectedContext && failure === 'context_mismatch') {
        let result: Buffer;
        try {
          result = await tryDecrypt(false);
        } catch (fallbackErr) {
          if (this.provider.classify(fallbackErr) === 'access_denied' && opts?.operatorId) {
            this.evictOperator(opts.operatorId);
            throw new CmekRevokedError(opts.operatorId);
          }
          throw fallbackErr;
        }
        // Legacy row redeemed. Signal telemetry so we can watch the
        // redemption rate decay to zero as the worker drains old rows.
        // New (post-3.5) rows hitting this path is a bug signal.
        this.onLegacyFallback?.({
          operatorId: opts.operatorId,
          hasExpectedContext: !!opts.expectedContext,
        });
        return result;
      }
      throw err;
    }
  }

  /**
   * Whether a stored ciphertext (an envelope, or a direct-encrypt blob given base64) is already under the key an
   * operator's new writes go to, read from the key reference it carries. The CMEK migration worker's verification.
   *
   * A ciphertext with no key reference was sealed under a key the provider cannot route by (the platform default when it
   * is a bare id). It counts as under the target only when the target is that same non-routable platform default. A
   * target that is any other key with no routable reference cannot be told apart from the rest, so this throws rather
   * than answer either way. An operator whose key is revoked throws `CmekRevokedError`, as a write would. An unreadable
   * envelope is not under the target (re-encrypting it surfaces its own error).
   */
  async isUnderCurrentKey(operatorId: string, ciphertext: string, form: 'envelope' | 'direct'): Promise<boolean> {
    const { keyId } = await this.resolveEncryptKey({ operator_id: operatorId });
    const target = this.provider.routableKeyRef(keyId);
    if (!target && keyId !== this.defaultKeyId) {
      throw new Error('The key this operator writes under carries no key reference; a ciphertext under it cannot be verified.');
    }
    let carried: string | null;
    if (form === 'direct') {
      carried = unwrapDirectBlob(Buffer.from(ciphertext, 'base64')).keyRef;
    } else {
      try {
        const envelope = JSON.parse(Buffer.from(ciphertext, 'base64').toString('utf8')) as Envelope;
        carried = typeof envelope.keyRef === 'string' && envelope.keyRef.length > 0 ? envelope.keyRef : null;
      } catch {
        return false;
      }
    }
    return carried === target;
  }

  /**
   * Smoke-test a customer's CMK ARN by encrypting + decrypting a probe value
   * under it directly. Used by CmekService.enable() to prove the IAM grant
   * works BEFORE we flip the operator into the migrating status — the worst
   * shape is half-committing to a CMK we can't actually call.
   *
   * Returns nothing on success; throws CmekRevokedError on AccessDenied,
   * a generic Error otherwise. Caller should map to CmekConfigurationError.
   */
  async smokeTestCustomerKey(keyArn: string, operatorId: string): Promise<void> {
    try {
      await this.provider.smokeTestCustomerKey(keyArn, operatorId);
    } catch (err) {
      if (this.provider.classify(err) === 'access_denied') {
        // Smoke-test runs at enable time, before the cache holds anything
        // CMEK-shaped, but evict for symmetry: a `none` state cached just
        // before a failed enable would otherwise outlive the failure.
        this.evictOperator(operatorId);
        throw new CmekRevokedError(operatorId, keyArn);
      }
      throw err;
    }
  }
}

function canonicalize(ctx: EncryptionContext): string {
  return JSON.stringify(
    Object.keys(ctx)
      .sort()
      .reduce<Record<string, string>>((acc, k) => {
        acc[k] = ctx[k]!;
        return acc;
      }, {}),
  );
}
