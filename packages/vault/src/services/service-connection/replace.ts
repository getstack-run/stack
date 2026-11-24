import { ConflictError, InvalidRequestError, NotFoundError } from '@stack/shared';
import type { ServiceRepositoryTransaction } from '../../repositories/service-repo.js';
import { parseCredentialObject } from '../credential-fields.js';
import { assertConnectionAccess, type ServiceConnectionContext } from './context.js';

/** What a check of a credential at its provider answers. `unknown`: the provider has no check STACK can make. */
interface CredentialCheck {
  status: 'healthy' | 'unhealthy' | 'unknown';
  message?: string;
}

export interface ReplaceCredentialOptions {
  allowedConnections?: string[] | undefined;
  /** Checks the new credential at the connection's provider before it is stored. */
  check: (connection: { id: string; operator_id: string; provider: string; scopes: string[] }, credential: string) => Promise<CredentialCheck>;
  /** Runs in the transaction that stores the credential (the audit row): a failure undoes the replacement. */
  inTransaction?: (tx: ServiceRepositoryTransaction) => Promise<void>;
}

/**
 * Replace the credential of an active connection that holds a key or token the owner entered, keeping its id, name,
 * scopes, hosts and every grant on it. The new credential is checked at the provider first and a failing one is
 * refused with the old left as it was; a provider STACK has no check for (`unknown`) is accepted, as it is when a
 * connection is made. The version moves in the same lock and transaction as the credential, and a connection that
 * changed while the check ran is refused rather than overwritten.
 *
 * A connection made through an OAuth sign-in renews and reconnects through OAuth: it is refused here.
 */
export async function replaceConnectionCredential(
  ctx: ServiceConnectionContext,
  operatorId: string,
  connectionId: string,
  credential: Record<string, string>,
  options: ReplaceCredentialOptions,
) {
  assertConnectionAccess(options.allowedConnections, connectionId);
  const conn = await ctx.serviceRepo.findConnectionById(connectionId);
  if (!conn || conn.operator_id !== operatorId || conn.status !== 'active') {
    throw new NotFoundError('ServiceConnection', connectionId);
  }
  if (conn.oauth_managed) {
    throw new ConflictError('This connection signs in through the provider: reconnect it instead of replacing its key.');
  }

  // The credential keeps the shape it was stored in: a connection made from a bare token stays a bare token (one field
  // given), and a structured one stays structured, so everything that reads it (header injection, the check) still can.
  const existing = await ctx.decryptCredential(conn.operator_id, conn.id, conn.credential_encrypted, conn.provider);
  const fields = Object.values(credential);
  const plaintext = parseCredentialObject(existing) === null && fields.length === 1 ? fields[0]! : JSON.stringify(credential);
  const verdict = await options.check(
    { id: conn.id, operator_id: conn.operator_id, provider: conn.provider, scopes: conn.scopes },
    plaintext,
  );
  if (verdict.status === 'unhealthy') {
    throw new InvalidRequestError(
      `The new key did not pass the provider's check${verdict.message ? ` (${verdict.message})` : ''}. The old key is unchanged.`,
    );
  }
  const { ciphertext, keyRef } = await ctx.kms.encrypt(plaintext, { operator_id: conn.operator_id, provider: conn.provider });

  return ctx.serviceRepo.withCredentialLock(conn.id, conn.operator_id, async (current, tx) => {
    if (!current || current.status !== 'active' || current.credential_version !== conn.credential_version) {
      throw new ConflictError('The connection changed while the new key was being checked: try again.');
    }
    const replaced = await ctx.serviceRepo.replaceCredential(
      current.id,
      current.operator_id,
      current.credential_version,
      { credential_encrypted: ciphertext, credential_ref: keyRef },
      tx,
    );
    if (!replaced) throw new ConflictError('The connection changed while the new key was being checked: try again.');
    const updated = await ctx.serviceRepo.updateConnection(
      current.id,
      { verification_status: verdict.status, verified_at: new Date() },
      tx,
    );
    await options.inTransaction?.(tx);
    return updated ?? replaced;
  });
}
