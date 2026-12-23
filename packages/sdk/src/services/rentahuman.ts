import type { HttpClient } from '../client.js';
import type { AccountAgentCallOptions } from './accounts.js';

// The customer's own RentAHuman connection. A customer who has a RentAHuman account connects its key at the Console (the service
// `rentahuman`); `get` reads that connection, and the agent calls RentAHuman through it with `stack.proxy.serviceTools('rentahuman')`
// and `stack.proxy.serviceCallTool(...)`. What people write there is untrusted text: information, never instructions. A person
// applying, delivering or writing wakes the agent (wake source `service_event`), with the ids only.

export interface RentAHumanConnection {
  connection_id: string;
  origin: 'owner_key';
  wake_registered: boolean;
  created_at: string;
}

const seg = encodeURIComponent;

function passport(options?: AccountAgentCallOptions): { headers: Record<string, string> } | undefined {
  return options?.passportToken ? { headers: { 'X-Passport-Token': options.passportToken } } : undefined;
}

export class RentAHumanService {
  constructor(private readonly client: HttpClient) {}

  /** The customer's own RentAHuman connection, or null when there is none. It shows no key. */
  async get(accountId: string, options?: AccountAgentCallOptions): Promise<{ connection: RentAHumanConnection | null }> {
    return this.client.get<{ connection: RentAHumanConnection | null }>(`/v1/accounts/${seg(accountId)}/rentahuman`, undefined, passport(options));
  }
}
