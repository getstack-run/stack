import type { ConnectionVerifierService, ServiceConnectionService } from '@stack/vault';

type ReplaceOptions = Parameters<ServiceConnectionService['replaceCredential']>[3];

/**
 * Replace the key of a connection, checked at the provider first. The one place the connection service and the
 * verifier meet for it, so the REST route and the connect page do the same thing: a key that fails the provider's
 * check is refused and the old one stays.
 */
export function replaceConnectionKey(
  parts: { serviceConnection: ServiceConnectionService; connectionVerifier: ConnectionVerifierService },
  operatorId: string,
  connectionId: string,
  credential: Record<string, string>,
  options: Pick<ReplaceOptions, 'allowedConnections' | 'inTransaction'> = {},
) {
  return parts.serviceConnection.replaceCredential(operatorId, connectionId, credential, {
    ...options,
    check: (connection, candidate) => parts.connectionVerifier.checkCandidate(connection, candidate),
  });
}
