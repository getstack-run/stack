import { randomBytes as cacheRandomBytes } from 'node:crypto';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  DECRYPT_KEY_MAX_AGE_MS,
  ENCRYPT_KEY_MAX_AGE_MS,
  ENCRYPT_KEY_MAX_USES,
  KEY_CACHE_MAX_ENTRIES,
  formatKeyServiceLine,
} from './kms.js';
import type { EncryptionContext as CacheContext, KeyProvider } from './key-provider.js';

// Mock the AWS KMS SDK at module level. We track every call against a shared
// in-memory store keyed by the data-key plaintext, so an envelope encrypted
// under one "key" round-trips correctly regardless of which KmsService instance
// performs the decrypt — including across different `keyId` configurations.
// That is what the platform-key-rotation regression test is verifying.

interface FakeKmsCall {
  command: string;
  KeyId?: string;
  EncryptionContext?: Record<string, string>;
  region: string;
}

const fakeCalls: FakeKmsCall[] = [];
const dataKeyStore = new Map<string, Buffer>(); // ciphertextBlob (base64) → plaintext key
const constructedRegions: string[] = [];

vi.mock('@aws-sdk/client-kms', () => {
  class FakeKMSClient {
    private region: string;
    constructor(config: { region: string }) {
      this.region = config.region;
      constructedRegions.push(config.region);
    }
    async send(command: { __type: string; input: Record<string, unknown> }) {
      const type = command.__type;
      const input = command.input;
      if (type === 'GenerateDataKey') {
        fakeCalls.push({
          command: 'GenerateDataKey',
          KeyId: input.KeyId as string,
          EncryptionContext: input.EncryptionContext as Record<string, string> | undefined,
          region: this.region,
        });
        const plaintext = Buffer.from(crypto.getRandomValues(new Uint8Array(32)));
        const blob = Buffer.from(crypto.getRandomValues(new Uint8Array(48)));
        const blobB64 = blob.toString('base64');
        dataKeyStore.set(blobB64, plaintext);
        return { Plaintext: plaintext, CiphertextBlob: blob };
      }
      if (type === 'Decrypt') {
        fakeCalls.push({
          command: 'Decrypt',
          KeyId: input.KeyId as string | undefined,
          EncryptionContext: input.EncryptionContext as Record<string, string> | undefined,
          region: this.region,
        });
        const blobBuf = input.CiphertextBlob as Buffer;
        const blobB64 = blobBuf.toString('base64');
        const plaintext = dataKeyStore.get(blobB64);
        if (!plaintext) throw new Error('FakeKMS: unknown ciphertext blob');
        return { Plaintext: plaintext };
      }
      if (type === 'Encrypt') {
        fakeCalls.push({ command: 'Encrypt', KeyId: input.KeyId as string, region: this.region });
        const plain = input.Plaintext as Buffer;
        const blob = Buffer.concat([Buffer.from([0xab]), Buffer.from(crypto.getRandomValues(new Uint8Array(16))), plain]);
        // Direct-encrypt blobs also live in the dataKeyStore so the matching
        // Decrypt path round-trips. The "plaintext" returned by Decrypt for a
        // direct-encrypt blob is the original plaintext (not a data key).
        dataKeyStore.set(blob.toString('base64'), Buffer.from(plain));
        return { CiphertextBlob: blob };
      }
      throw new Error(`FakeKMS: unknown command ${type}`);
    }
  }

  class GenerateDataKeyCommand {
    __type = 'GenerateDataKey';
    constructor(public input: Record<string, unknown>) {}
  }
  class DecryptCommand {
    __type = 'Decrypt';
    constructor(public input: Record<string, unknown>) {}
  }
  class EncryptCommand {
    __type = 'Encrypt';
    constructor(public input: Record<string, unknown>) {}
  }

  return {
    KMSClient: FakeKMSClient,
    GenerateDataKeyCommand,
    DecryptCommand,
    EncryptCommand,
  };
});

// Imported AFTER vi.mock so the mock is in place.
const { KmsService, parseKmsRegion } = await import('./kms.js');

beforeEach(() => {
  fakeCalls.length = 0;
  dataKeyStore.clear();
  constructedRegions.length = 0;
});

describe('KmsService — envelope keyRef rotation safety', () => {
  it('decrypts an envelope written under key A using a KmsService configured with key B', async () => {
    // This is the regression test for the platform-key rotation footgun.
    // Before the fix, decrypt() passed `this.keyId` to KMS Decrypt, which AWS
    // rejects when it does not match the key actually used at encrypt time.
    // After the fix, Decrypt omits KeyId entirely and KMS derives it from
    // the ciphertext.

    const oldKms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'arn:aws:kms:eu-north-1:111:key/OLD' });
    const newKms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'arn:aws:kms:eu-north-1:111:key/NEW' });

    const { ciphertext, keyRef } = await oldKms.encrypt('hello world');
    expect(keyRef).toBe('arn:aws:kms:eu-north-1:111:key/OLD');

    const plaintext = await newKms.decrypt(ciphertext);
    expect(plaintext).toBe('hello world');

    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(decryptCall).toBeDefined();
    // The fix: Decrypt MUST NOT pin to the KmsService's configured keyId.
    expect(decryptCall?.KeyId).toBeUndefined();
  });

  it('preserves EncryptionContext through the rotation case', async () => {
    const oldKms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'OLD' });
    const newKms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'NEW' });

    const ctx = { operator_id: 'op_abc', provider: 'slack' };
    const { ciphertext } = await oldKms.encrypt('secret-token', ctx);

    const plaintext = await newKms.decrypt(ciphertext, ctx);
    expect(plaintext).toBe('secret-token');

    // The key service sees the account and the purpose only (envelope version 3); the provider is bound by the full context as AAD.
    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(decryptCall?.EncryptionContext).toEqual({ operator_id: 'op_abc' });
  });

  it('decryptDirect also omits KeyId so direct-encrypt blobs survive rotation', async () => {
    const oldKms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'OLD' });
    const newKms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'NEW' });

    const blob = await oldKms.encryptDirect(Buffer.from('signing-key-material'));
    const recovered = await newKms.decryptDirect(blob);
    expect(recovered.toString('utf8')).toBe('signing-key-material');

    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(decryptCall?.KeyId).toBeUndefined();
  });

  it('encrypt still pins KeyId on GenerateDataKey (the encrypt path needs an explicit key)', async () => {
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    await kms.encrypt('payload');
    const gdkCall = fakeCalls.find((c) => c.command === 'GenerateDataKey');
    expect(gdkCall?.KeyId).toBe('PLATFORM');
  });

  it('context-bound envelope refuses to decrypt without expected context', async () => {
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'k' });
    const { ciphertext } = await kms.encrypt('secret', { operator_id: 'op_a' });
    await expect(kms.decrypt(ciphertext)).rejects.toThrow(/context-bound/);
  });

  it('context-bound envelope refuses to decrypt with mismatched context', async () => {
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'k' });
    const { ciphertext } = await kms.encrypt('secret', { operator_id: 'op_a' });
    await expect(kms.decrypt(ciphertext, { operator_id: 'op_b' })).rejects.toThrow(/does not match/);
  });
});

describe('KmsService — per-operator CMEK routing', () => {
  it('uses default key when status=none', async () => {
    const resolver = vi
      .fn<(operatorId: string) => Promise<{ keyArn: string | null; status: 'none' | 'active' | 'migrating' | 'revoking' | 'revoked' }>>()
      .mockResolvedValue({ keyArn: null, status: 'none' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p', { operator_id: 'op_a' });
    expect(keyRef).toBe('PLATFORM');
    expect(resolver).toHaveBeenCalledWith('op_a');
  });

  it('uses customer key when status=active', async () => {
    const resolver = vi.fn().mockResolvedValue({ keyArn: 'CUSTOMER_KEY', status: 'active' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p', { operator_id: 'op_a' });
    expect(keyRef).toBe('CUSTOMER_KEY');
  });

  it('uses customer key during migration (new writes go to customer key so backfill completes)', async () => {
    const resolver = vi.fn().mockResolvedValue({ keyArn: 'CUSTOMER_KEY', status: 'migrating' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p', { operator_id: 'op_a' });
    expect(keyRef).toBe('CUSTOMER_KEY');
  });

  it('uses default key during revoking (new writes go back to platform)', async () => {
    const resolver = vi.fn().mockResolvedValue({ keyArn: 'CUSTOMER_KEY', status: 'revoking' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p', { operator_id: 'op_a' });
    expect(keyRef).toBe('PLATFORM');
  });

  it('throws CmekRevokedError on encrypt when status=revoked', async () => {
    const resolver = vi.fn().mockResolvedValue({ keyArn: 'CUSTOMER_KEY', status: 'revoked' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: resolver,
    });
    await expect(kms.encrypt('p', { operator_id: 'op_a' })).rejects.toMatchObject({
      code: 'CMEK_REVOKED',
      statusCode: 503,
    });
  });

  it('ignores resolver when context has no operator_id (system-scoped ciphertext stays under default)', async () => {
    const resolver = vi.fn();
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p');
    expect(keyRef).toBe('PLATFORM');
    expect(resolver).not.toHaveBeenCalled();
  });

  it('maps KMS AccessDeniedException on encrypt to CmekRevokedError when a customer key was selected', async () => {
    // Hijack the fake's send() for one call to simulate AccessDenied.
    const resolver = vi.fn().mockResolvedValue({ keyArn: 'CUSTOMER_KEY', status: 'active' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: resolver,
    });

    // Patch the internal client.send to throw on next GenerateDataKey.
    // (Reach into the private via the JS escape hatch.)
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    const sendOrig = (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send;
    const sendSpy = vi.fn(async (cmd: { __type: string; input: Record<string, unknown> }) => {
      if (cmd.__type === 'GenerateDataKey') {
        const err = new Error('User not authorized to call kms:GenerateDataKey');
        (err as { name: string }).name = 'AccessDeniedException';
        throw err;
      }
      return (sendOrig as (c: unknown) => Promise<unknown>).call((kms as unknown as { provider: { clients: Map<string, object> } }).provider.clients.get('eu-north-1')!, cmd);
    });
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send = sendSpy;

    await expect(kms.encrypt('p', { operator_id: 'op_a' })).rejects.toMatchObject({
      code: 'CMEK_REVOKED',
      statusCode: 503,
    });
  });

  it('maps KMS AccessDeniedException on decrypt to CmekRevokedError when the envelope is operator-bound', async () => {
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    const { ciphertext } = await kms.encrypt('secret', { operator_id: 'op_a' });

    // Hijack send() to throw AccessDenied on Decrypt.
    const sendSpy = vi.fn(async (cmd: { __type: string }) => {
      if (cmd.__type === 'Decrypt') {
        const err = new Error('AccessDenied on Decrypt');
        (err as { name: string }).name = 'AccessDeniedException';
        throw err;
      }
      throw new Error('unexpected command');
    });
    kms.clearKeyCache(); // this process just wrote the envelope; force the read to reach the provider
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send = sendSpy;

    await expect(kms.decrypt(ciphertext, { operator_id: 'op_a' })).rejects.toMatchObject({
      code: 'CMEK_REVOKED',
      statusCode: 503,
    });
  });
});

describe('KmsService — dogfood short-circuit', () => {
  it('routes op_stack_system to the platform key without calling the resolver', async () => {
    // If anything ever reaches kms.encrypt for op_stack_system bypassing
    // CmekService.enable + worker.tick, the resolver MUST NOT decide a
    // customer key here. Construction-time `stackSystemOperatorId` makes
    // the short-circuit a property of the resolver itself.
    const resolver = vi.fn(async () => {
      throw new Error('resolver must not be called for dogfood operator');
    });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      stackSystemOperatorId: 'op_stack_system',
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p', { operator_id: 'op_stack_system' });
    expect(keyRef).toBe('PLATFORM');
    expect(resolver).not.toHaveBeenCalled();
  });

  it('does not short-circuit non-dogfood operators when stackSystemOperatorId is set', async () => {
    const resolver = vi.fn().mockResolvedValue({ keyArn: 'CUSTOMER_KEY', status: 'active' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      stackSystemOperatorId: 'op_stack_system',
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p', { operator_id: 'op_real_customer' });
    expect(keyRef).toBe('CUSTOMER_KEY');
    expect(resolver).toHaveBeenCalledWith('op_real_customer');
  });

  it('does not short-circuit anything when stackSystemOperatorId is unset', async () => {
    const resolver = vi.fn().mockResolvedValue({ keyArn: 'CUSTOMER_KEY', status: 'active' });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM',
      // stackSystemOperatorId omitted
      resolveOperatorKey: resolver,
    });
    const { keyRef } = await kms.encrypt('p', { operator_id: 'op_stack_system' });
    expect(keyRef).toBe('CUSTOMER_KEY');
    expect(resolver).toHaveBeenCalledWith('op_stack_system');
  });
});

describe('KmsService — setOperatorKeyHandlers (cache eviction + telemetry)', () => {
  function buildAccessDeniedSpy(command: 'GenerateDataKey' | 'Decrypt' | 'Encrypt', fakeSendOrig: unknown) {
    return vi.fn(async (cmd: { __type: string; input: Record<string, unknown> }) => {
      if (cmd.__type === command) {
        const err = new Error(`AccessDenied on ${command}`);
        (err as { name: string }).name = 'AccessDeniedException';
        throw err;
      }
      return (fakeSendOrig as (c: unknown) => Promise<unknown>)(cmd);
    });
  }

  it('evicts cache before throwing CmekRevokedError on encrypt access-denied', async () => {
    const evict = vi.fn();
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    kms.setOperatorKeyHandlers({
      resolve: async () => ({ keyArn: 'CUSTOMER_KEY', status: 'active' }),
      evict,
    });

    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    const sendOrig = (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send;
    const sendSpy = buildAccessDeniedSpy('GenerateDataKey', sendOrig);
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send = sendSpy.bind(
      (kms as unknown as { provider: { clients: Map<string, object> } }).provider.clients.get('eu-north-1')!,
    );

    await expect(kms.encrypt('p', { operator_id: 'op_a' })).rejects.toMatchObject({
      code: 'CMEK_REVOKED',
    });
    expect(evict).toHaveBeenCalledWith('op_a');
    expect(evict).toHaveBeenCalledTimes(1);
  });

  it('evicts cache before throwing CmekRevokedError on decrypt access-denied', async () => {
    const evict = vi.fn();
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    kms.setOperatorKeyHandlers({
      resolve: async () => ({ keyArn: null, status: 'none' }),
      evict,
    });
    const { ciphertext } = await kms.encrypt('secret', { operator_id: 'op_a' });

    const sendSpy = vi.fn(async (cmd: { __type: string }) => {
      if (cmd.__type === 'Decrypt') {
        const err = new Error('AccessDenied on Decrypt');
        (err as { name: string }).name = 'AccessDeniedException';
        throw err;
      }
      throw new Error('unexpected command');
    });
    kms.clearKeyCache(); // this process just wrote the envelope; force the read to reach the provider
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send = sendSpy;

    await expect(kms.decrypt(ciphertext, { operator_id: 'op_a' })).rejects.toMatchObject({
      code: 'CMEK_REVOKED',
    });
    expect(evict).toHaveBeenCalledWith('op_a');
  });

  it('evicts cache before throwing CmekRevokedError on encryptDirect access-denied', async () => {
    const evict = vi.fn();
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    kms.setOperatorKeyHandlers({
      resolve: async () => ({ keyArn: 'CUSTOMER_KEY', status: 'active' }),
      evict,
    });

    const sendSpy = vi.fn(async (cmd: { __type: string }) => {
      if (cmd.__type === 'Encrypt') {
        const err = new Error('AccessDenied on Encrypt');
        (err as { name: string }).name = 'AccessDeniedException';
        throw err;
      }
      throw new Error('unexpected command');
    });
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send = sendSpy;

    await expect(
      kms.encryptDirect(Buffer.from('material'), { operatorId: 'op_a' }),
    ).rejects.toMatchObject({ code: 'CMEK_REVOKED' });
    expect(evict).toHaveBeenCalledWith('op_a');
  });

  it('fires onLegacyFallback when decryptDirect succeeds via the no-context retry', async () => {
    const onLegacyFallback = vi.fn();
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    kms.setOperatorKeyHandlers({
      resolve: async () => ({ keyArn: null, status: 'none' }),
      onLegacyFallback,
    });

    // Encrypt a legacy-shape direct blob (no context) using the real path.
    const legacyBlob = await kms.encryptDirect(Buffer.from('legacy-material'));

    // Make the first Decrypt (with context) throw InvalidCiphertextException;
    // the second Decrypt (without context) should succeed via the real fake.
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    const sendOrig = (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send;
    let decryptCallNo = 0;
    const sendSpy = vi.fn(async (cmd: { __type: string; input: Record<string, unknown> }) => {
      if (cmd.__type === 'Decrypt') {
        decryptCallNo += 1;
        if (decryptCallNo === 1) {
          const err = new Error('AAD mismatch');
          (err as { name: string }).name = 'InvalidCiphertextException';
          throw err;
        }
      }
      return (sendOrig as (c: unknown) => Promise<unknown>).call(
        (kms as unknown as { provider: { clients: Map<string, object> } }).provider.clients.get('eu-north-1')!,
        cmd,
      );
    });
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send = sendSpy;

    const recovered = await kms.decryptDirect(legacyBlob, {
      operatorId: 'op_a',
      expectedContext: { operator_id: 'op_a', column: 'input' },
    });
    expect(recovered.toString('utf8')).toBe('legacy-material');

    expect(onLegacyFallback).toHaveBeenCalledTimes(1);
    expect(onLegacyFallback).toHaveBeenCalledWith({
      operatorId: 'op_a',
      hasExpectedContext: true,
    });
  });

  it('does not fire onLegacyFallback on first-try success', async () => {
    const onLegacyFallback = vi.fn();
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    kms.setOperatorKeyHandlers({
      resolve: async () => ({ keyArn: null, status: 'none' }),
      onLegacyFallback,
    });

    // The fake KMS doesn't enforce EncryptionContext, so the first try
    // succeeds regardless of context shape. This asserts we don't emit
    // the breadcrumb on the hot path — only when the fallback runs.
    const blob = await kms.encryptDirect(Buffer.from('post-3.5'), {
      operatorId: 'op_a',
      context: { operator_id: 'op_a' },
    });
    const recovered = await kms.decryptDirect(blob, {
      operatorId: 'op_a',
      expectedContext: { operator_id: 'op_a' },
    });
    expect(recovered.toString('utf8')).toBe('post-3.5');
    expect(onLegacyFallback).not.toHaveBeenCalled();
  });
});

describe('KmsService — smokeTestCustomerKey', () => {
  it('succeeds when GenerateDataKey + Decrypt round-trip works', async () => {
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    await expect(kms.smokeTestCustomerKey('CUSTOMER_KEY', 'op_a')).resolves.toBeUndefined();
  });

  it('throws CmekRevokedError on AccessDenied', async () => {
    const kms = new KmsService({ region: 'eu-north-1', defaultKeyId: 'PLATFORM' });
    const sendSpy = vi.fn(async () => {
      const err = new Error('denied');
      (err as { name: string }).name = 'AccessDeniedException';
      throw err;
    });
    await (kms as unknown as { provider: { ready(): Promise<void> } }).provider.ready();
    (kms as unknown as { provider: { clients: Map<string, { send: unknown }> } }).provider.clients.get('eu-north-1')!.send = sendSpy;

    await expect(kms.smokeTestCustomerKey('CUSTOMER_KEY', 'op_a')).rejects.toMatchObject({
      code: 'CMEK_REVOKED',
    });
  });
});

describe('parseKmsRegion', () => {
  it('parses region from a full key ARN', () => {
    expect(parseKmsRegion('arn:aws:kms:us-east-1:123456789012:key/abcd-1234')).toBe('us-east-1');
  });

  it('parses region from an alias ARN', () => {
    expect(parseKmsRegion('arn:aws:kms:eu-north-1:123456789012:alias/stack-test')).toBe('eu-north-1');
  });

  it('lower-cases mixed-case regions', () => {
    expect(parseKmsRegion('arn:aws:kms:EU-NORTH-1:111:key/x')).toBe('eu-north-1');
  });

  it('returns null for a bare UUID', () => {
    expect(parseKmsRegion('1234abcd-12ab-34cd-56ef-1234567890ab')).toBeNull();
  });

  it('returns null for a placeholder string', () => {
    expect(parseKmsRegion('PLATFORM')).toBeNull();
  });

  it('returns null for an empty string', () => {
    expect(parseKmsRegion('')).toBeNull();
  });

  it('returns null for a malformed ARN', () => {
    expect(parseKmsRegion('arn:aws:s3:::my-bucket')).toBeNull();
    expect(parseKmsRegion('arn:aws:kms:')).toBeNull();
  });
});

describe('KmsService — per-region client routing (Path B / chunk 8)', () => {
  it('routes GenerateDataKey to the region embedded in the resolved key ARN', async () => {
    const resolver = vi.fn().mockResolvedValue({
      keyArn: 'arn:aws:kms:us-east-1:123456789012:key/aaa-bbb',
      status: 'active',
    });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
      resolveOperatorKey: resolver,
    });
    await kms.encrypt('secret', { operator_id: 'op_a' });

    const gdkCall = fakeCalls.find((c) => c.command === 'GenerateDataKey');
    expect(gdkCall?.region).toBe('us-east-1');
  });

  it('falls back to default region when the key id is a bare UUID', async () => {
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: '1234abcd-12ab-34cd-56ef-1234567890ab',
    });
    await kms.encrypt('secret');

    const gdkCall = fakeCalls.find((c) => c.command === 'GenerateDataKey');
    expect(gdkCall?.region).toBe('eu-north-1');
  });

  it('embeds keyRef in the envelope when the resolved key is a full ARN', async () => {
    const resolver = vi.fn().mockResolvedValue({
      keyArn: 'arn:aws:kms:us-east-1:123456789012:key/aaa',
      status: 'active',
    });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
      resolveOperatorKey: resolver,
    });
    const { ciphertext } = await kms.encrypt('secret', { operator_id: 'op_a' });
    const envelope = JSON.parse(Buffer.from(ciphertext, 'base64').toString('utf8'));
    expect(envelope.keyRef).toBe('arn:aws:kms:us-east-1:123456789012:key/aaa');
  });

  it('omits keyRef in the envelope when the resolved key is a bare UUID', async () => {
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: '1234abcd-12ab-34cd-56ef-1234567890ab',
    });
    const { ciphertext } = await kms.encrypt('secret');
    const envelope = JSON.parse(Buffer.from(ciphertext, 'base64').toString('utf8'));
    expect(envelope.keyRef).toBeUndefined();
  });

  it('routes Decrypt to the envelope keyRef region — proves cross-region round-trip', async () => {
    const resolver = vi.fn().mockResolvedValue({
      keyArn: 'arn:aws:kms:us-east-1:123456789012:key/aaa',
      status: 'active',
    });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
      resolveOperatorKey: resolver,
    });
    const { ciphertext } = await kms.encrypt('secret', { operator_id: 'op_a' });
    const plaintext = await kms.decrypt(ciphertext, { operator_id: 'op_a' });
    expect(plaintext).toBe('secret');

    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(decryptCall?.region).toBe('us-east-1');
  });

  it('routes Decrypt to default region for legacy envelopes without keyRef', async () => {
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
    });
    // Encrypt with no resolver + bare-UUID key → no keyRef in envelope.
    const { ciphertext } = await kms.encrypt('secret');
    kms.clearKeyCache(); // this process just wrote the envelope; force the read to reach the provider
    fakeCalls.length = 0;
    await kms.decrypt(ciphertext);

    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(decryptCall?.region).toBe('eu-north-1');
  });

  it('caches per-region clients — repeated calls to the same region reuse one client', async () => {
    const resolver = vi.fn().mockResolvedValue({
      keyArn: 'arn:aws:kms:us-east-1:123456789012:key/aaa',
      status: 'active',
    });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
      resolveOperatorKey: resolver,
    });
    await kms.encrypt('s1', { operator_id: 'op_a' });
    await kms.encrypt('s2', { operator_id: 'op_a' });
    await kms.encrypt('s3', { operator_id: 'op_a' });

    // One default-region client (from the constructor) plus one us-east-1
    // client (lazy on first encrypt). Three encrypts must not construct
    // three clients.
    expect(constructedRegions).toEqual(['eu-north-1', 'us-east-1']);
  });

  it('constructs separate clients for different regions', async () => {
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
    });
    // Two smoke-tests against two different regions — each gets its own client.
    await kms.smokeTestCustomerKey('arn:aws:kms:us-east-1:111:key/a', 'op_a');
    await kms.smokeTestCustomerKey('arn:aws:kms:ap-south-1:222:key/b', 'op_b');

    expect(constructedRegions).toEqual(['eu-north-1', 'us-east-1', 'ap-south-1']);
  });

  it('routes smokeTestCustomerKey to the ARN region (both GenerateDataKey + Decrypt)', async () => {
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
    });
    await kms.smokeTestCustomerKey('arn:aws:kms:us-east-1:123456789012:key/aaa', 'op_a');

    const gdkCall = fakeCalls.find((c) => c.command === 'GenerateDataKey');
    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(gdkCall?.region).toBe('us-east-1');
    expect(decryptCall?.region).toBe('us-east-1');
  });
});

describe('KmsService — direct-encrypt wrapper (Path B / chunk 8)', () => {
  it('wraps direct-encrypt bytes when the resolved key is a full ARN', async () => {
    const resolver = vi.fn().mockResolvedValue({
      keyArn: 'arn:aws:kms:us-east-1:123456789012:key/aaa',
      status: 'active',
    });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
      resolveOperatorKey: resolver,
    });
    const blob = await kms.encryptDirect(Buffer.from('signing-material'), {
      operatorId: 'op_a',
      context: { operator_id: 'op_a' },
    });
    // Magic prefix is 0xDC 0xCE 0x4B 0x4D
    expect(blob[0]).toBe(0xdc);
    expect(blob[1]).toBe(0xce);
    expect(blob[2]).toBe(0x4b);
    expect(blob[3]).toBe(0x4d);
  });

  it('does NOT wrap direct-encrypt bytes when the key is a bare UUID — legacy shape preserved', async () => {
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: '1234abcd-12ab-34cd-56ef-1234567890ab',
    });
    const blob = await kms.encryptDirect(Buffer.from('material'));
    // Fake KMS direct-encrypt prefix is 0xab — not the wrapper magic.
    expect(blob[0]).toBe(0xab);
  });

  it('round-trips wrapped direct-encrypt across regions', async () => {
    const resolver = vi.fn().mockResolvedValue({
      keyArn: 'arn:aws:kms:us-east-1:123456789012:key/aaa',
      status: 'active',
    });
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: 'PLATFORM_UUID',
      resolveOperatorKey: resolver,
    });
    const blob = await kms.encryptDirect(Buffer.from('cross-region-payload'), {
      operatorId: 'op_a',
      context: { operator_id: 'op_a' },
    });
    fakeCalls.length = 0;
    const recovered = await kms.decryptDirect(blob, {
      operatorId: 'op_a',
      expectedContext: { operator_id: 'op_a' },
    });
    expect(recovered.toString('utf8')).toBe('cross-region-payload');

    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(decryptCall?.region).toBe('us-east-1');
  });

  it('decryptDirect routes legacy raw bytes to the default region', async () => {
    const kms = new KmsService({
      region: 'eu-north-1',
      defaultKeyId: '1234abcd-12ab-34cd-56ef-1234567890ab',
    });
    const blob = await kms.encryptDirect(Buffer.from('legacy-material'));
    fakeCalls.length = 0;
    const recovered = await kms.decryptDirect(blob);
    expect(recovered.toString('utf8')).toBe('legacy-material');

    const decryptCall = fakeCalls.find((c) => c.command === 'Decrypt');
    expect(decryptCall?.region).toBe('eu-north-1');
  });
});

// -- Data-key cache ---------------------------------------------------------

/** A provider that counts every call and wraps with a random handle. */
class CountingProvider implements KeyProvider {
  readonly kind = 'local' as const;
  readonly supportsCustomerKeys = true;
  generated = 0;
  unwrapped = 0;
  keyRefs: Array<string | undefined> = [];
  private readonly store = new Map<string, Buffer>();

  async generateDataKey(): Promise<{ plaintext: Buffer; wrapped: Buffer }> {
    this.generated += 1;
    const plaintext = cacheRandomBytes(32);
    const wrapped = cacheRandomBytes(48);
    this.store.set(wrapped.toString('base64'), plaintext);
    return { plaintext: Buffer.from(plaintext), wrapped };
  }
  async unwrapDataKey(input: { wrapped: Buffer; keyRef?: string }): Promise<Buffer> {
    this.unwrapped += 1;
    this.keyRefs.push(input.keyRef);
    const key = this.store.get(input.wrapped.toString('base64'));
    if (!key) throw new Error('unknown wrapped key');
    return Buffer.from(key);
  }
  async wrap(input: { plaintext: Buffer }): Promise<Buffer> {
    return input.plaintext;
  }
  async unwrap(input: { blob: Buffer }): Promise<Buffer> {
    return input.blob;
  }
  routableKeyRef(keyId: string): string | null {
    return keyId.startsWith('arn:') ? keyId : null;
  }
  classify(): 'other' {
    return 'other';
  }
  async smokeTestCustomerKey(): Promise<void> {}
}

function envelopeOf(ciphertext: string): { v?: number; kctx?: CacheContext; encryptedDataKey: string; keyRef?: string; ctx?: CacheContext } {
  return JSON.parse(Buffer.from(ciphertext, 'base64').toString('utf8'));
}

function reencode(env: object): string {
  return Buffer.from(JSON.stringify(env)).toString('base64');
}

type CacheView = { size: number; entries(): IterableIterator<[string, { buffer: Buffer }]> };

describe('KmsService data-key cache', () => {
  let clock = 1_000_000;
  let provider: CountingProvider;
  const ctxA: CacheContext = { operator_id: 'op_a', connection_id: 'c1', purpose: 'work_state' };
  const ctxB: CacheContext = { operator_id: 'op_a', connection_id: 'c2', purpose: 'work_state' };

  function build(extra: Partial<ConstructorParameters<typeof KmsService>[0]> = {}) {
    return new KmsService({ provider, defaultKeyId: 'PLATFORM', now: () => clock, ...extra });
  }

  beforeEach(() => {
    clock = 1_000_000;
    provider = new CountingProvider();
  });

  it('answers 1,000 decrypts of one envelope with one unwrap', async () => {
    const { ciphertext } = await build().encrypt('secret', ctxA);
    const reader = build();
    for (let i = 0; i < 1000; i++) {
      expect(await reader.decrypt(ciphertext, ctxA)).toBe('secret');
    }
    expect(provider.unwrapped).toBe(1);
  });

  it('makes one key for 1,000 encrypts of one context and reads them all back with no unwrap', async () => {
    const kms = build();
    const sealed: string[] = [];
    for (let i = 0; i < 1000; i++) sealed.push((await kms.encrypt(`v${i}`, ctxA)).ciphertext);
    expect(provider.generated).toBe(1);
    for (let i = 0; i < 1000; i++) expect(await kms.decrypt(sealed[i]!, ctxA)).toBe(`v${i}`);
    expect(provider.unwrapped).toBe(0);
    const ivs = new Set(sealed.map((c) => (JSON.parse(Buffer.from(c, 'base64').toString()) as { iv: string }).iv));
    expect(ivs.size).toBe(1000);
  });

  it('makes a new key after 24 hours', async () => {
    const kms = build();
    await kms.encrypt('a', ctxA);
    clock += ENCRYPT_KEY_MAX_AGE_MS - 1;
    await kms.encrypt('b', ctxA);
    expect(provider.generated).toBe(1);
    clock += 1;
    await kms.encrypt('c', ctxA);
    expect(provider.generated).toBe(2);
  });

  it('makes a new key after 2^24 uses', async () => {
    const kms = build();
    await kms.encrypt('x', ctxA);
    // Sixteen million real encrypts is too slow for a test: put the key one use short of its limit.
    const keys = (kms as unknown as { encryptKeys: { entries(): IterableIterator<[string, { uses: number }]> } }).encryptKeys;
    const [, entry] = keys.entries().next().value!;
    entry.uses = ENCRYPT_KEY_MAX_USES - 1;
    await kms.encrypt('x', ctxA);
    expect(provider.generated).toBe(1);
    await kms.encrypt('x', ctxA);
    expect(provider.generated).toBe(2);
  });

  it('unwraps again 24 hours after the unwrap, however often it was read in between', async () => {
    const { ciphertext } = await build().encrypt('secret', ctxA);
    const reader = build();
    await reader.decrypt(ciphertext, ctxA);
    clock += DECRYPT_KEY_MAX_AGE_MS - 1000;
    await reader.decrypt(ciphertext, ctxA);
    expect(provider.unwrapped).toBe(1);
    clock += 1000;
    await reader.decrypt(ciphertext, ctxA);
    expect(provider.unwrapped).toBe(2);
  });

  it('never shares a key between contexts, and still refuses another row context', async () => {
    const kms = build();
    const a = await kms.encrypt('one', ctxA);
    const b = await kms.encrypt('two', { ...ctxB, purpose: 'other_purpose' });
    expect(provider.generated).toBe(2);
    expect(envelopeOf(a.ciphertext).encryptedDataKey).not.toBe(envelopeOf(b.ciphertext).encryptedDataKey);
    await expect(kms.decrypt(a.ciphertext, ctxB)).rejects.toThrow(/does not match/);
    const forged = reencode({ ...envelopeOf(a.ciphertext), ctx: { ...ctxB, purpose: 'other_purpose' } });
    await expect(kms.decrypt(forged, ctxA)).rejects.toThrow();
    await expect(kms.decrypt(forged, { ...ctxB, purpose: 'other_purpose' })).rejects.toThrow();
    await expect(kms.decrypt(a.ciphertext)).rejects.toThrow(/no expected context/);
  });

  describe('customer-managed keys', () => {
    for (const status of ['active', 'migrating', 'revoking'] as const) {
      it(`never remembers a key while the operator is ${status}`, async () => {
        const keyArn = status === 'revoking' ? null : 'arn:aws:kms:eu-north-1:1:key/CMK';
        const kms = build({ resolveOperatorKey: async () => ({ status, keyArn }) });
        const sealed: string[] = [];
        for (let i = 0; i < 5; i++) sealed.push((await kms.encrypt('s', ctxA)).ciphertext);
        expect(provider.generated).toBe(5);
        for (const c of sealed) await kms.decrypt(c, ctxA);
        for (const c of sealed) await kms.decrypt(c, ctxA);
        expect(provider.unwrapped).toBe(10);
      });
    }

    it('does not remember when the resolver fails', async () => {
      const { ciphertext } = await build().encrypt('s', ctxA);
      const kms = build({
        resolveOperatorKey: async () => {
          throw new Error('db down');
        },
      });
      await kms.decrypt(ciphertext, ctxA);
      await kms.decrypt(ciphertext, ctxA);
      expect(provider.unwrapped).toBe(2);
    });

    it('remembers for an operator with no customer key and for the stack system operator', async () => {
      const kms = build({
        stackSystemOperatorId: 'op_stack',
        resolveOperatorKey: async (id) => {
          if (id === 'op_stack') throw new Error('never asked');
          return { status: 'none', keyArn: null };
        },
      });
      await kms.encrypt('s', ctxA);
      await kms.encrypt('s', ctxA);
      await kms.encrypt('s', { operator_id: 'op_stack', purpose: 'x' });
      await kms.encrypt('s', { operator_id: 'op_stack', purpose: 'x' });
      expect(provider.generated).toBe(2);
    });

    it('forgetOperator drops that operator keys and no one else', async () => {
      const kms = build();
      const other: CacheContext = { operator_id: 'op_other', purpose: 'work_state' };
      const mine = await kms.encrypt('s', ctxA);
      const theirs = await kms.encrypt('s', other);
      kms.forgetOperator('op_a');
      await kms.decrypt(mine.ciphertext, ctxA);
      expect(provider.unwrapped).toBe(1);
      await kms.decrypt(theirs.ciphertext, other);
      expect(provider.unwrapped).toBe(1);
      await kms.encrypt('s', ctxA);
      expect(provider.generated).toBe(3);
    });

    it('never remembers an envelope under a non-default key ref', async () => {
      const { ciphertext } = await build().encrypt('s', ctxA);
      const foreign = reencode({ ...envelopeOf(ciphertext), keyRef: 'arn:aws:kms:eu-north-1:2:key/OTHER' });
      const kms = build();
      await kms.decrypt(foreign, ctxA);
      await kms.decrypt(foreign, ctxA);
      expect(provider.unwrapped).toBe(2);
      expect(provider.keyRefs).toEqual(['arn:aws:kms:eu-north-1:2:key/OTHER', 'arn:aws:kms:eu-north-1:2:key/OTHER']);
    });
  });

  it('evicts the least recently used entry at the cap and zeroes its buffer', async () => {
    const kms = build();
    const firstCtx = { operator_id: 'op_0', row: 'r' };
    const first = await kms.encrypt('s', firstCtx);
    const cache = (kms as unknown as { decryptCache: CacheView }).decryptCache;
    const oldest = cache.entries().next().value![1].buffer;
    expect(oldest.some((b: number) => b !== 0)).toBe(true);
    for (let i = 1; i < KEY_CACHE_MAX_ENTRIES; i++) await kms.encrypt('s', { operator_id: `op_${i}`, row: 'r' });
    expect(cache.size).toBe(KEY_CACHE_MAX_ENTRIES);
    expect(oldest.some((b: number) => b !== 0)).toBe(true);
    await kms.encrypt('s', { operator_id: 'op_overflow', row: 'r' });
    expect(cache.size).toBe(KEY_CACHE_MAX_ENTRIES);
    expect(oldest.every((b: number) => b === 0)).toBe(true);
    expect(await kms.decrypt(first.ciphertext, firstCtx)).toBe('s');
    expect(provider.unwrapped).toBe(1);
  }, 30_000);

  it('logs one line with purposes and counts and nothing else', async () => {
    const kms = build();
    const ctx: CacheContext = { operator_id: 'op_SECRET_OPERATOR', row_id: 'row_SECRET_ROW', purpose: 'work_state' };
    const sealed = (await kms.encrypt('s', ctx)).ciphertext;
    for (let i = 0; i < 5; i++) await kms.decrypt(sealed, ctx);
    await kms.encrypt('s', { operator_id: 'op_SECRET_OPERATOR', purpose: 'row_SECRET_ROW with spaces' });
    const stats = kms.keyServiceStats();
    expect(stats.totalCalls).toBe(2);
    expect(stats.totalHits).toBe(5);
    const line = formatKeyServiceLine(stats);
    expect(line).toBe('[kms] last hour: 2 key-service calls (other 1, work_state 1), 5 answered from memory');
    expect(line).not.toContain('SECRET');
    const view = (kms as unknown as { decryptCache: CacheView }).decryptCache;
    for (const [, e] of view.entries()) {
      expect(line).not.toContain(e.buffer.toString('base64'));
      expect(line).not.toContain(e.buffer.toString('hex'));
    }
  });

  it('reports every interval through an unref timer and starts the count again', async () => {
    vi.useFakeTimers();
    try {
      const kms = build();
      const lines: string[] = [];
      const stop = kms.startKeyServiceReport((l) => lines.push(l), 1000);
      await kms.encrypt('s', ctxA);
      vi.advanceTimersByTime(1000);
      expect(lines).toHaveLength(1);
      expect(lines[0]).toMatch(/1 key-service calls \(work_state 1\), 0 answered from memory/);
      vi.advanceTimersByTime(1000);
      expect(lines[1]).toMatch(/0 key-service calls, 0 answered/);
      stop();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('KmsService envelope v3 (one data key per account and purpose)', () => {
  let clock = 5_000_000;
  let provider: CountingProvider;
  const rowCtx = (operator: string, purpose: string, row: string): CacheContext => ({
    operator_id: operator,
    purpose,
    file_id: row,
  });

  function build(extra: Partial<ConstructorParameters<typeof KmsService>[0]> = {}) {
    return new KmsService({ provider, defaultKeyId: 'PLATFORM', now: () => clock, ...extra });
  }

  beforeEach(() => {
    clock = 5_000_000;
    provider = new CountingProvider();
  });

  it('makes one key for 10,000 encrypts across 1,000 rows, and one unwrap reads them all in a fresh service', async () => {
    const writer = build();
    const sealed: Array<{ ciphertext: string; ctx: CacheContext }> = [];
    for (let i = 0; i < 10_000; i++) {
      const ctx = rowCtx('op_a', 'drive_file', `file_${i % 1000}`);
      sealed.push({ ciphertext: (await writer.encrypt(`v${i}`, ctx)).ciphertext, ctx });
    }
    expect(provider.generated).toBe(1);
    const reader = build();
    for (let i = 0; i < sealed.length; i++) {
      expect(await reader.decrypt(sealed[i]!.ciphertext, sealed[i]!.ctx)).toBe(`v${i}`);
    }
    expect(provider.unwrapped).toBe(1);
  }, 60_000);

  it('records the reduced context and keeps the full one', async () => {
    const ctx = rowCtx('op_a', 'drive_file', 'file_1');
    const env = envelopeOf((await build().encrypt('s', ctx)).ciphertext) as { v: number; kctx: CacheContext; ctx: CacheContext };
    expect(env.v).toBe(3);
    expect(env.kctx).toEqual({ operator_id: 'op_a', purpose: 'drive_file' });
    expect(env.ctx).toEqual(ctx);
    const bare = envelopeOf((await build().encrypt('s', { row: 'x' })).ciphertext) as { v: number; kctx: CacheContext };
    expect(bare.v).toBe(3);
    expect(bare.kctx).toEqual({});
  });

  it('gives another operator or another purpose its own key', async () => {
    const kms = build();
    const a = await kms.encrypt('s', rowCtx('op_a', 'drive_file', 'f'));
    const b = await kms.encrypt('s', rowCtx('op_b', 'drive_file', 'f'));
    const c = await kms.encrypt('s', rowCtx('op_a', 'work_state', 'f'));
    expect(provider.generated).toBe(3);
    const keys = new Set([a, b, c].map((x) => envelopeOf(x.ciphertext).encryptedDataKey));
    expect(keys.size).toBe(3);
  });

  it('still binds the row by AAD: an envelope moved to another row fails', async () => {
    const kms = build();
    const one = rowCtx('op_a', 'drive_file', 'file_1');
    const two = rowCtx('op_a', 'drive_file', 'file_2');
    const sealed = (await kms.encrypt('s', one)).ciphertext;
    await expect(kms.decrypt(sealed, two)).rejects.toThrow(/does not match/);
    // Moved and relabelled: the context says row two, but the payload was sealed for row one.
    const moved = reencode({ ...envelopeOf(sealed), ctx: two });
    await expect(kms.decrypt(moved, two)).rejects.toThrow();
  });

  it('refuses an envelope whose recorded key context is not the account and purpose of its context', async () => {
    const kms = build();
    const ctx = rowCtx('op_a', 'drive_file', 'file_1');
    const sealed = envelopeOf((await kms.encrypt('s', ctx)).ciphertext);
    for (const kctx of [
      { operator_id: 'op_a' },
      { operator_id: 'op_a', purpose: 'drive_file', file_id: 'file_1' },
      { operator_id: 'op_b', purpose: 'drive_file' },
      {},
    ]) {
      await expect(kms.decrypt(reencode({ ...sealed, kctx }), ctx)).rejects.toThrow(/key context/);
    }
    const withoutKctx: Record<string, unknown> = { ...sealed };
    delete withoutKctx['kctx'];
    await expect(kms.decrypt(reencode(withoutKctx), ctx)).rejects.toThrow(/key context/);
    expect(provider.unwrapped).toBe(0);
  });

  it('still decrypts a version 2 envelope, with the full context at the key service', async () => {
    const ctx = rowCtx('op_a', 'drive_file', 'file_1');
    // A version 2 envelope is what an active customer key still writes: build one through that path.
    const writer = build({ resolveOperatorKey: async () => ({ status: 'active', keyArn: 'arn:aws:kms:eu-north-1:1:key/CMK' }) });
    const sealed = (await writer.encrypt('old', ctx)).ciphertext;
    const env = envelopeOf(sealed) as { v: number; kctx?: unknown };
    expect(env.v).toBe(2);
    expect(env.kctx).toBeUndefined();
    const reader = build({ resolveOperatorKey: async () => ({ status: 'active', keyArn: 'arn:aws:kms:eu-north-1:1:key/CMK' }) });
    expect(await reader.decrypt(sealed, ctx)).toBe('old');
  });

  it('keeps every customer-key status at the provider on every call, in version 2', async () => {
    const ctx = rowCtx('op_a', 'drive_file', 'file_1');
    for (const status of ['active', 'migrating', 'revoking'] as const) {
      provider = new CountingProvider();
      const kms = build({
        resolveOperatorKey: async () => ({ status, keyArn: status === 'revoking' ? null : 'arn:aws:kms:eu-north-1:1:key/CMK' }),
      });
      const sealed: string[] = [];
      for (let i = 0; i < 3; i++) sealed.push((await kms.encrypt('s', ctx)).ciphertext);
      expect(provider.generated, status).toBe(3);
      expect((envelopeOf(sealed[0]!) as { v: number }).v, status).toBe(2);
      for (const c of sealed) await kms.decrypt(c, ctx);
      expect(provider.unwrapped, status).toBe(3);
    }
  });

  it('rolls the key after 24 hours and after 2^24 values', async () => {
    const ctx = rowCtx('op_a', 'drive_file', 'file_1');
    const kms = build();
    await kms.encrypt('s', ctx);
    clock += ENCRYPT_KEY_MAX_AGE_MS - 1;
    await kms.encrypt('s', ctx);
    expect(provider.generated).toBe(1);
    clock += 1;
    await kms.encrypt('s', ctx);
    expect(provider.generated).toBe(2);

    const keys = (kms as unknown as { encryptKeys: { entries(): IterableIterator<[string, { uses: number }]> } }).encryptKeys;
    const [, entry] = keys.entries().next().value!;
    entry.uses = ENCRYPT_KEY_MAX_USES;
    await kms.encrypt('s', ctx);
    expect(provider.generated).toBe(3);
  });
});

describe('KmsService.isUnderCurrentKey (the CMEK migration\'s verification)', () => {
  const CUSTOMER = 'arn:aws:kms:eu-north-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab';
  let status: 'none' | 'migrating' | 'active' | 'revoking' | 'revoked';
  function build(defaultKeyId = 'PLATFORM') {
    return new KmsService({
      provider: new CountingProvider(),
      defaultKeyId,
      resolveOperatorKey: async () => ({ keyArn: CUSTOMER, status }),
    });
  }
  const ctx = { operator_id: 'op_a', purpose: 'probe' };

  it('reads an envelope or a direct blob under the platform key as not yet under a customer key, and one under it as done', async () => {
    const kms = build();
    status = 'none';
    const platformEnvelope = (await kms.encrypt('x', ctx)).ciphertext;
    const platformDirect = (await kms.encryptDirect(Buffer.from('x'), { operatorId: 'op_a', context: ctx })).toString('base64');
    status = 'migrating';
    const customerEnvelope = (await kms.encrypt('x', ctx)).ciphertext;
    const customerDirect = (await kms.encryptDirect(Buffer.from('x'), { operatorId: 'op_a', context: ctx })).toString('base64');
    expect(await kms.isUnderCurrentKey('op_a', platformEnvelope, 'envelope')).toBe(false);
    expect(await kms.isUnderCurrentKey('op_a', platformDirect, 'direct')).toBe(false);
    expect(await kms.isUnderCurrentKey('op_a', customerEnvelope, 'envelope')).toBe(true);
    expect(await kms.isUnderCurrentKey('op_a', customerDirect, 'direct')).toBe(true);

    // Going back: the customer's ciphertext is not under the platform key, the platform's is.
    status = 'revoking';
    expect(await kms.isUnderCurrentKey('op_a', customerEnvelope, 'envelope')).toBe(false);
    expect(await kms.isUnderCurrentKey('op_a', customerDirect, 'direct')).toBe(false);
    expect(await kms.isUnderCurrentKey('op_a', platformEnvelope, 'envelope')).toBe(true);
    expect(await kms.isUnderCurrentKey('op_a', platformDirect, 'direct')).toBe(true);
  });

  it('answers an unreadable envelope as not under the key, and a revoked key as CMEK_REVOKED', async () => {
    const kms = build();
    status = 'migrating';
    expect(await kms.isUnderCurrentKey('op_a', 'not-an-envelope', 'envelope')).toBe(false);
    status = 'revoked';
    await expect(kms.isUnderCurrentKey('op_a', 'anything', 'envelope')).rejects.toMatchObject({ code: 'CMEK_REVOKED' });
  });

  it('refuses to answer for a customer key that carries no key reference', async () => {
    const kms = new KmsService({
      provider: new CountingProvider(),
      defaultKeyId: 'PLATFORM',
      resolveOperatorKey: async () => ({ keyArn: 'bare-customer-key', status: 'migrating' }),
    });
    await expect(kms.isUnderCurrentKey('op_a', 'anything', 'envelope')).rejects.toThrow(/cannot be verified/);
  });
});
