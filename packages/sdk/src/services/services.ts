import type { HttpClient } from '../client.js';
import type {
  Service,
  ServiceConnection,
  ConnectServiceInput,
  ConnectCustomServiceInput,
  GrantAgentAccessInput,
  ConnectLink,
  CreateConnectLinkInput,
  CreatedConnectLink,
  AgentLosingAccess,
  DisconnectedConnection,
  ReplacementCredential,
  ServiceListQuery,
  ServiceListPage,
} from '../types.js';
import type { GrantAgentAccessResult } from './control-policies.js';

export class ServiceService {
  constructor(private client: HttpClient) {}

  async listAvailable(): Promise<Service[]> {
    return this.client.get<Service[]>('/v1/services');
  }

  async listConnected(): Promise<ServiceConnection[]> {
    return this.client.get<ServiceConnection[]>('/v1/services/connected');
  }

  /**
   * One page of the service catalogue, as summaries (`id`, `provider`, `name`, a short `description`) or, with
   * `view: 'full'`, every field. `q` keeps the services whose provider, name or description contains the text. Pass the
   * `next_cursor` of a page as `after` for the next; `total` counts the matches whatever the page. `listAvailable()` is
   * the whole catalogue, unchanged.
   */
  async listAvailablePage(query: ServiceListQuery = {}): Promise<ServiceListPage> {
    return this.client.get<ServiceListPage>('/v1/services', {
      limit: query.limit !== undefined ? String(query.limit) : undefined,
      after: query.after,
      view: query.view,
      q: query.q,
    });
  }

  /** The API reads the credential from `oauth_token`; `provider` is not sent. */
  async connect(input: ConnectServiceInput): Promise<ServiceConnection> {
    const { service_id, scopes, credential, mcp_url, connection_name } = input;
    return this.client.post<ServiceConnection>('/v1/services/connect', {
      service_id,
      scopes,
      oauth_token: credential,
      ...(mcp_url !== undefined ? { mcp_url } : {}),
      ...(connection_name !== undefined ? { connection_name } : {}),
    });
  }

  /** Rename a connection (owner or admin). Calls name it by the new name from then on; the id never changes. */
  async rename(connectionId: string, connectionName: string): Promise<ServiceConnection> {
    return this.client.patch<ServiceConnection>(`/v1/services/${encodeURIComponent(connectionId)}`, { connection_name: connectionName });
  }

  /**
   * Put a new key on a connection the account already holds, keeping its id, name and every agent's grant. `credential` is
   * the field names and values a connect takes (a key service has one field, `api_key`). The key is sent in the request
   * body only, never in the URL; the API checks it at the provider before it replaces the old one, and neither the key nor
   * any hint of it is in the answer or the audit record. Owner or admin; an agent context is refused. Read the key from stdin
   * or a vault, never a literal. To have the person type the key themselves, use `createConnectLink({ connection_id })`.
   */
  async replaceCredential(connectionId: string, credential: ReplacementCredential): Promise<ServiceConnection> {
    return this.client.post<ServiceConnection>(`/v1/services/${encodeURIComponent(connectionId)}/replace-credential`, { credential });
  }

  /**
   * Connect a service without the credential passing through this program or
   * a chat: create a one-time link the person opens in their own browser,
   * signed in to STACK. It is bound to this account and member, works once,
   * expires after 10 minutes, and any number can be open at once. The returned `url` is the only copy; read the
   * outcome with {@link ServiceService.getConnectLink}. Pass `custom` instead
   * of `service_id` for the customer's own API that takes a key or token: its
   * name and the hosts the key may be sent to, which the page shows and the
   * owner may correct there. Pass `connect` for a key of one of the customer's own supplier accounts (a print-on-demand
   * supplier, an agent's Telegram bot, the street address's mailbox.bot key): the owner or an admin enters it on the page,
   * so it never passes through this program or a chat. Pass `connection_id` for a connection the account already holds: the
   * link then replaces that connection's key, which keeps its id, name and grants (the `ConnectLink` reads back
   * `replaces_connection_id`). An agent context is refused: an agent never adds credentials.
   */
  async createConnectLink(input: CreateConnectLinkInput): Promise<CreatedConnectLink> {
    // The API takes the name at the top level for a catalog link, inside `custom` for a custom one, and not at all for a key link.
    if ('custom' in input) {
      return this.client.post<CreatedConnectLink>('/v1/services/connect-links', { custom: input.custom });
    }
    if ('connect' in input) {
      return this.client.post<CreatedConnectLink>('/v1/services/connect-links', { connect: input.connect });
    }
    if ('connection_id' in input) {
      return this.client.post<CreatedConnectLink>('/v1/services/connect-links', { connection_id: input.connection_id });
    }
    const { service_id, scopes, connection_name } = input;
    return this.client.post<CreatedConnectLink>('/v1/services/connect-links', {
      service_id,
      ...(scopes ? { scopes } : {}),
      ...(connection_name !== undefined ? { connection_name } : {}),
    });
  }

  /** The state of a connect link: pending, connected (with the connection id) or expired. Never the URL. */
  async getConnectLink(linkId: string): Promise<ConnectLink> {
    return this.client.get<ConnectLink>(`/v1/services/connect-links/${encodeURIComponent(linkId)}`);
  }

  /** The connect links still waiting for the person: pending and not yet expired, newest first, at most 50. Never a URL or a token. */
  async listConnectLinks(): Promise<ConnectLink[]> {
    const answer = await this.client.get<{ links: ConnectLink[] }>('/v1/services/connect-links');
    return answer.links;
  }

  async connectCustom(input: ConnectCustomServiceInput): Promise<ServiceConnection> {
    return this.client.post<ServiceConnection>('/v1/services/custom', input);
  }

  /**
   * Close a connection. Every agent's grant on it ends with it: the answer is the connection and `agents_losing_access`,
   * the agents that held a grant (their Passports are revoked). Read the same list before disconnecting with
   * {@link ServiceService.agentsHoldingGrants}.
   */
  async disconnect(connectionId: string): Promise<DisconnectedConnection> {
    return this.client.delete(`/v1/services/${encodeURIComponent(connectionId)}/disconnect`);
  }

  /** The agents that hold a grant on a connection: who would lose access if it were disconnected. Owner or admin; an agent is refused. */
  async agentsHoldingGrants(connectionId: string): Promise<AgentLosingAccess[]> {
    const answer = await this.client.get<{ agents: AgentLosingAccess[] }>(`/v1/services/${encodeURIComponent(connectionId)}/agents`);
    return answer.agents;
  }

  /**
   * Create or replace an agent's grant on a connection. With hosted controls on
   * and a policy that lists connections, the answer carries `control_policy`:
   * the connection is not callable until a revision of that policy lists it,
   * a loosening a person approves in a browser (`controlPolicies.set`).
   */
  async grantAgentAccess(input: GrantAgentAccessInput): Promise<GrantAgentAccessResult> {
    return this.client.post<GrantAgentAccessResult>('/v1/services/grant', input);
  }

  async revokeAgentAccess(agentId: string): Promise<{ success: boolean }> {
    return this.client.delete(`/v1/services/agents/${agentId}/revoke`);
  }

  async verify(connectionId: string): Promise<{ status: string }> {
    return this.client.post(`/v1/services/${connectionId}/verify`);
  }

  async listTemplates(): Promise<{ templates: unknown[] }> {
    return this.client.get('/v1/services/templates');
  }
}
