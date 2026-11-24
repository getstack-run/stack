import { ForbiddenError, NotFoundError } from '@stack/shared';
import type { ServiceRepositoryTransaction } from '../../repositories/service-repo.js';
import { assertConnectionAccess, type ServiceConnectionContext } from './context.js';
import { releaseGrant } from './grant-release.js';

export async function listConnectedServices(
  ctx: ServiceConnectionContext,
  operatorId: string,
  allowedConnections?: string[],
) {
  const rows = await ctx.serviceRepo.findConnectionsByOperator(operatorId);
  if (allowedConnections === undefined) return rows;
  const allowed = new Set(allowedConnections);
  return rows.filter((row) => allowed.has(row.id));
}

/**
 * Operator-scoped connection lookup for the route-layer provenance guards.
 * Returns undefined for foreign/missing ids so the caller can 404 without an
 * enumeration signal.
 */
export async function getConnectionScoped(
  ctx: ServiceConnectionContext,
  connectionId: string,
  operatorId: string,
  allowedConnections?: string[],
) {
  assertConnectionAccess(allowedConnections, connectionId);
  const conn = await ctx.serviceRepo.findConnectionById(connectionId);
  if (!conn || conn.operator_id !== operatorId) return undefined;
  return conn;
}

/** An agent that held a grant on a connection when it was disconnected. */
export interface AgentLosingAccess {
  agent_id: string;
  agent_name: string | null;
}

/** The agents that hold a live grant on a connection, each once, with its name. */
export async function agentsHoldingGrants(ctx: ServiceConnectionContext, connectionId: string): Promise<AgentLosingAccess[]> {
  const held = await ctx.serviceRepo.findGrantsByConnection(connectionId);
  const agents: AgentLosingAccess[] = [];
  for (const agentId of new Set(held.map((grant) => grant.agent_id))) {
    agents.push({ agent_id: agentId, agent_name: (await ctx.agentRepo.findById(agentId))?.name ?? null });
  }
  return agents;
}

/**
 * Disconnect a connection. Every live grant on it is ended in the same transaction as the connection (a grant on a
 * closed connection can never work again, and the agent would otherwise lose access with nothing to say so), and the
 * agents that held one are returned for the answer. `inTransaction` runs in that transaction too: the audit row.
 */
export async function disconnectConnection(
  ctx: ServiceConnectionContext,
  connectionId: string,
  operatorId: string,
  allowedConnections?: string[],
  inTransaction?: (tx: ServiceRepositoryTransaction, agents: AgentLosingAccess[]) => Promise<void>,
) {
  assertConnectionAccess(allowedConnections, connectionId);
  const conn = await ctx.serviceRepo.findConnectionById(connectionId);
  if (!conn) throw new NotFoundError('ServiceConnection', connectionId);
  if (conn.operator_id !== operatorId) throw new ForbiddenError();

  // What the deployment set up at the provider is ended first; if it cannot be, the connection stays.
  if (conn.status === 'active' && ctx.hooks.connectionClosing) {
    await ctx.hooks.connectionClosing({
      operatorId,
      connection: { id: conn.id, provider: conn.provider, service_id: conn.service_id },
      credential: () => ctx.decryptCredential(conn.operator_id, conn.id, conn.credential_encrypted, conn.provider),
    });
  }
  // Names are read before the transaction: they are for the answer, and an agent row is never changed here.
  const agents = await agentsHoldingGrants(ctx, connectionId);
  const { connection: revoked } = await ctx.serviceRepo.revokeConnectionEndingGrants(
    connectionId,
    async (tx, endedAgentIds) => {
      // A grant made between the read and the transaction still ends with the connection: name it too.
      for (const agentId of endedAgentIds) {
        if (!agents.some((agent) => agent.agent_id === agentId)) agents.push({ agent_id: agentId, agent_name: null });
      }
      await inTransaction?.(tx, agents);
    },
  );
  // The credential row is kept, so a grant the deployment ends at the provider is read from it. Only a connection
  // made through an OAuth app has one, so any other disconnect never touches the KMS here.
  if (conn.oauth_managed) await releaseGrant(ctx, conn);
  return { ...revoked, agents_losing_access: agents };
}

/**
 * The connection's name as an approval shows it: the name its owner gave it, but only while the account holds
 * two or more active connections of that service. With one, the service alone says which connection is meant.
 */
export async function connectionNameWhenSeveral(
  ctx: ServiceConnectionContext,
  connection: { operator_id: string; provider: string; name: string },
): Promise<string | null> {
  const active = await ctx.serviceRepo.findActiveConnectionsByOperatorAndProvider(connection.operator_id, connection.provider);
  return active.length >= 2 ? connection.name : null;
}
