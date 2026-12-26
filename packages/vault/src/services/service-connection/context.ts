import type { Redis } from 'ioredis';
import { ForbiddenError, isHostAllowed } from '@stack/shared';

/** A credential the deployment reserved for one reader (ServiceConnectionHooks.reservedProvider) was asked for by another. */
export class ReservedCredentialError extends ForbiddenError {
  constructor() {
    super('This credential is not released through this path');
    this.name = 'ReservedCredentialError';
  }
}
/**
 * A credential held to a spend cap (ServiceConnectionHooks.spendCapped) was asked for by any reader but the model gateway: the proxy, a
 * raw read, an operation. Only the gateway counts what a call on it costs, so it is the only way the key is used.
 */
export class SpendCappedCredentialError extends ForbiddenError {
  constructor(provider: string) {
    super(
      `This ${provider} connection is held to a spend cap, so its key is used only through STACK's model gateway (/v1/llm/${provider}), which counts what each call costs. It is never sent through the proxy or handed out.`,
      { reason: 'spend_capped', provider },
    );
    this.name = 'SpendCappedCredentialError';
  }
}
import type { ServiceRepository } from '../../repositories/service-repo.js';
import type { AgentRepository } from '../../repositories/agent-repo.js';
import type { KmsService } from '../../crypto/kms.js';
import type { ServiceConnectionHooks } from './hooks.js';

const SANDBOX_DECRYPT_CACHE_TTL_MS = 60 * 60 * 1000;

/** The state every connection operation reads. Built once by ServiceConnectionService. */
export interface ServiceConnectionContext {
  readonly serviceRepo: ServiceRepository;
  readonly agentRepo: AgentRepository;
  readonly kms: KmsService;
  readonly redis: Redis | undefined;
  readonly hooks: ServiceConnectionHooks;
  decryptCredential(
    operatorId: string,
    connectionId: string,
    encrypted: string,
    provider: string,
  ): Promise<string>;
}

/**
 * KMS decryption with a sandbox-only cache. The public landing-page demo runner
 * decrypts the same sentinel credentials thousands of times per day; each call
 * hit AWS KMS (~9.2k calls/day, a free-tier overrun). Sentinel values never
 * change, so caching the decrypted output is safe and removes 99% of the KMS
 * pressure. Real operator credentials are NEVER cached: caching plaintext
 * credentials in process memory is a security regression for any non-sandbox
 * tenant. Operator id is the sole gate.
 */
export function createCredentialDecryptor(
  kms: KmsService,
  cachedOperatorIds: readonly string[] = [],
  reservedProvider: (provider: string) => boolean = () => false,
): ServiceConnectionContext['decryptCredential'] {
  const sandboxCache = new Map<string, { decrypted: string; expiresAt: number }>();
  return async (operatorId, connectionId, encrypted, provider) => {
    // Checked before the KMS is asked: a reserved credential is never decrypted on an ordinary path.
    if (reservedProvider(provider)) throw new ReservedCredentialError();
    if (!cachedOperatorIds.includes(operatorId)) {
      return kms.decrypt(encrypted, { operator_id: operatorId, provider });
    }
    const key = `${operatorId}::${connectionId}`;
    const cached = sandboxCache.get(key);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.decrypted;
    }
    const decrypted = await kms.decrypt(encrypted, {
      operator_id: operatorId,
      provider,
    });
    sandboxCache.set(key, {
      decrypted,
      expiresAt: Date.now() + SANDBOX_DECRYPT_CACHE_TTL_MS,
    });
    return decrypted;
  };
}

/**
 * The API hosts of a provider whose key may be held to a spend cap. A connection of any other service (a custom one) that
 * may send its key to one of them is held as that provider's own for an operator whose key with it is capped: the same
 * key, pasted again under another name, goes no further than the original.
 */
export const SPEND_CAPPED_HOSTS: Readonly<Record<string, string>> = Object.freeze({ 'api.anthropic.com': 'anthropic' });

/** Whether a connection (its own operator, provider and hosts) is held to a spend cap. From memory. */
export function connectionSpendCapped(
  ctx: Pick<ServiceConnectionContext, 'hooks'>,
  conn: { operator_id: string; provider: string; allowed_hosts?: readonly string[] | null },
): string | null {
  const capped = ctx.hooks.spendCapped;
  if (!capped) return null;
  if (capped(conn.operator_id, conn.provider)) return conn.provider;
  // Read by the proxy's own matcher, so a domain suffix (`.anthropic.com`) that admits the host is held as the host is.
  for (const [host, provider] of Object.entries(SPEND_CAPPED_HOSTS)) {
    if (isHostAllowed(host, conn.allowed_hosts ?? []) && capped(conn.operator_id, provider)) return provider;
  }
  return null;
}

/** Refuses, before anything is decrypted, a connection whose key is held to a spend cap. Decided by the row itself, never a caller's word. */
export function assertNotSpendCapped(
  ctx: ServiceConnectionContext,
  conn: { operator_id: string; provider: string; allowed_hosts?: readonly string[] | null },
): void {
  const provider = connectionSpendCapped(ctx, conn);
  if (provider !== null) throw new SpendCappedCredentialError(provider);
}

/** Undefined means owner-wide access; a present list is an exact connection ceiling. */
export function assertConnectionAccess(
  allowedConnections: readonly string[] | undefined,
  connectionId?: string,
): void {
  if (allowedConnections === undefined) return;
  if (!connectionId || !allowedConnections.includes(connectionId)) {
    throw new ForbiddenError('Service connection is outside this member access grant');
  }
}
