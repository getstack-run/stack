import type { HttpClient } from '../client.js';
import type { SecurityEvent, ListView } from '../types.js';

export class SecurityEventService {
  constructor(private client: HttpClient) {}

  /**
   * The account's unresolved events. `view: 'summary'` answers each event as a summary (`id`, `agent_id`, `signal_type`,
   * `severity`, a short `message`, `created_at`); without a view, or with `full`, every field. `get` reads one in full.
   */
  async list(options?: { agentId?: string; page?: string; limit?: string; view?: ListView }): Promise<{
    events: SecurityEvent[];
    unresolved_count: number;
    page: number;
    limit: number;
  }> {
    return this.client.get('/v1/security-events', {
      agent_id: options?.agentId,
      page: options?.page,
      limit: options?.limit,
      view: options?.view,
    });
  }

  async get(id: string): Promise<SecurityEvent> {
    return this.client.get<SecurityEvent>(`/v1/security-events/${id}`);
  }

  async resolve(id: string): Promise<{ resolved: boolean; id: string }> {
    return this.client.post(`/v1/security-events/${id}/resolve`);
  }
}
