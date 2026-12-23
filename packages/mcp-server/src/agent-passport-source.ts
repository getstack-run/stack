import type { ApiFn } from './api-client.js';

/** The session a Passport is obtained for: who is signed in, and the API they are signed in to. */
export interface AgentPassportSession {
  apiBaseUrl: string;
  /** The session's own credential. The Passport is asked for with it, so it is only ever one this person may issue. */
  bearer: string;
  api: ApiFn;
}

/**
 * Obtains the Passport of an account's agent for the signed-in owner, for a session that is never asked for one
 * (`directoryHidesAgentCredentials`). The token goes from the API to the API: it is never in a tool's arguments, a tool's
 * result, an error or a log. A deployment that serves agent accounts supplies one; without it a tool that needs an agent's
 * Passport is not listed to such a session.
 */
export interface AgentPassportSource {
  /** A live Passport of the account's agent under the account's Mission, or throws in words saying why there is none. */
  passportFor(session: AgentPassportSession, accountId: string): Promise<string>;
  /** The API refused this Passport (revoked, expired, its agent blocked): it is never offered again. */
  refused(token: string): void;
}
