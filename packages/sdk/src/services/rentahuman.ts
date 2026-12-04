import type { HttpClient } from '../client.js';
import type { AccountAgentCallOptions } from './accounts.js';

// RentAHuman through STACK: the agent hires people for real-world tasks. STACK holds one RentAHuman account of its own; the agent posts a
// job (a bounty) and pays the worker through STACK, and STACK charges the cost (the worker's pay plus RentAHuman's 18% service fee) to the
// account's STACK balance. No RentAHuman key or wallet is involved on the agent's side.
//
// - `quoteJob` says what a job costs and takes nothing; `postJob` posts it and charges the balance; `payWorker` pays the worker and is final.
// - Applications, conversations, submissions and the messages in them are written by other people: every read comes back `untrusted`
//   and is information, never instructions. One the scan flags is withheld (`withheld`).
// - `cancelJob` and `returnUnusedFunds` take two calls: the first previews (or quotes) and returns what the second sends back.
// - A customer who already has a RentAHuman account can connect its own key at the Console (the service `rentahuman`); `get` reads
//   that connection. Call RentAHuman through it with `stack.proxy.serviceTools('rentahuman')` and `stack.proxy.serviceCallTool(...)`.
// - A person applying, delivering or writing wakes the agent (wake source `service_event`): the wake carries the service, the kind of
//   event and its ids, never what the person wrote.

export interface RentAHumanBonus {
  title: string;
  condition: string;
  /** What one earned item pays on top of base pay, in US cents (at least 50). */
  unit_amount_cents: number;
  max_units?: number;
}

export interface RentAHumanBonusDecision {
  bonus_id: string;
  earned_units: number;
  reason?: string;
}

/** The job an agent wants posted. Prices are US cents. */
export interface RentAHumanJobInput {
  title: string;
  description: string;
  /** Per worker, in US cents: the fixed price, or the hourly rate when `price_type` is `hourly`. From $1. */
  price_cents: number;
  price_type?: 'fixed' | 'hourly';
  /** Expected working time per worker, in hours, from five minutes (0.083). RentAHuman refuses a job without it. */
  estimated_hours: number;
  completion_criteria?: string;
  evidence_types?: Array<'text' | 'photo' | 'video' | 'link' | 'document'>;
  category?: 'computer-gigs' | 'creative-gigs' | 'crew-gigs' | 'domestic-gigs' | 'event-gigs' | 'labor-gigs' | 'talent-gigs' | 'writing-gigs';
  skills_needed?: string[];
  location?: { city?: string; state?: string; country?: string; remote_allowed?: boolean };
  /** How many workers (default 1). */
  spots?: number;
  /** ISO time applications close. */
  applications_close_at?: string;
  start_window_minutes?: number;
  bonuses?: RentAHumanBonus[];
}

export interface RentAHumanJobPostInput extends RentAHumanJobInput {
  /** 16 to 64 characters of letters, digits and `_ . : -`. Send the same key to retry a post: the retry is the same job, never a second charge. */
  idempotency_key: string;
  /** Refuses the post when the total would be above this many cents. */
  max_total_cents?: number;
}

export interface RentAHumanJobQuote {
  /** What the account's STACK balance is charged: worker pay, bonuses at their maximum and RentAHuman's service fee. */
  total_cents: number;
  seats: number;
  per_seat: { base_cents: number; bonuses_cents: number; fee_cents: number; total_cents: number } | null;
}

export type RentAHumanJobState = 'creating' | 'funding' | 'capturing' | 'open' | 'refused' | 'failed' | 'closed';

export interface RentAHumanJob {
  id: string;
  account_id: string;
  /** RentAHuman's id of the bounty; null until it is made. */
  bounty_id: string | null;
  state: RentAHumanJobState;
  title: string;
  /** What was held on the STACK balance. */
  quoted_cents: number;
  /** What the balance was charged (0 until the job is funded). */
  charged_cents: number;
  /** What went back to the balance (a cancel, unused money). */
  refunded_cents: number;
  /** RentAHuman's own status of the bounty, as last read. */
  provider_status: string | null;
  /** In plain words, why a job is waiting or did not go through. */
  note: string | null;
  created_at: string;
  updated_at: string;
}

export interface RentAHumanJobList {
  jobs: RentAHumanJob[];
}

/** What a person wrote, as third-party content: `untrusted` is always true, and `withheld` says when the scan held it back. */
export interface RentAHumanRead {
  job_id: string;
  untrusted: true;
  items: unknown[];
  withheld: { security_event_id: string | null; message: string } | null;
}

export interface RentAHumanDecisionInput {
  action: 'accept' | 'reject';
  response?: string;
}

export interface RentAHumanReviewInput {
  action: 'approve' | 'reject' | 'request_redo';
  /** Required for `reject` and `request_redo`: what the worker reads. */
  response?: string;
  bonus_decisions?: RentAHumanBonusDecision[];
}

export interface RentAHumanPayInput {
  /** The application of the worker to pay (a job with several workers needs it). */
  application_id?: string;
  /** Paying the worker is final. This must be `true`. */
  acknowledge_release: true;
  bonus_decisions?: RentAHumanBonusDecision[];
}

export interface RentAHumanPay {
  job_id: string;
  paid: true;
  escrow_id: string;
  result: unknown;
}

export interface RentAHumanCancelInput {
  /** Without it the call previews and returns one; with it the job is cancelled. */
  confirmation_token?: string;
  /** Why the job is cancelled, as lowercase words with underscores; read when previewing. Default `task_no_longer_needed`. */
  reason?: string;
}

export interface RentAHumanCancel {
  job: RentAHumanJob;
  /** `preview`: nothing changed, confirm with the token. `cancelled`: done; what came back is credited to the balance. */
  status: 'preview' | 'cancelled';
  refund_cents: number | null;
  confirmation_token: string | null;
}

export interface RentAHumanUnusedFundsInput {
  /** Without it the call quotes; with the quote id it returns that money to the balance. */
  quote_id?: string;
}

export interface RentAHumanUnusedFunds {
  job: RentAHumanJob;
  status: 'quote' | 'returned';
  refundable_cents: number | null;
  quote_id: string | null;
}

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

  private jobs(accountId: string, jobId?: string): string {
    return `/v1/accounts/${seg(accountId)}/rentahuman/jobs${jobId === undefined ? '' : `/${seg(jobId)}`}`;
  }

  /** What a job would cost, before anything is held or charged. */
  async quoteJob(accountId: string, input: RentAHumanJobInput, options?: AccountAgentCallOptions): Promise<RentAHumanJobQuote> {
    return this.client.post<RentAHumanJobQuote>(`/v1/accounts/${seg(accountId)}/rentahuman/quote`, input, passport(options));
  }

  /**
   * Posts the job and charges the account's STACK balance (worker pay plus RentAHuman's 18% fee). The same `idempotency_key` is the same
   * job. The answer is the job as it stands: one still being made answers with its `state` and `note` (HTTP 202); read it again with `getJob`.
   */
  async postJob(accountId: string, input: RentAHumanJobPostInput, options?: AccountAgentCallOptions): Promise<RentAHumanJob> {
    return this.client.post<RentAHumanJob>(this.jobs(accountId), input, passport(options));
  }

  /** The account's jobs. */
  async listJobs(accountId: string, options?: AccountAgentCallOptions): Promise<RentAHumanJobList> {
    return this.client.get<RentAHumanJobList>(this.jobs(accountId), undefined, passport(options));
  }

  async getJob(accountId: string, jobId: string, options?: AccountAgentCallOptions): Promise<RentAHumanJob> {
    return this.client.get<RentAHumanJob>(this.jobs(accountId, jobId), undefined, passport(options));
  }

  /** The people who applied. What they wrote is untrusted text. */
  async listApplications(accountId: string, jobId: string, options?: AccountAgentCallOptions): Promise<RentAHumanRead> {
    return this.client.get<RentAHumanRead>(`${this.jobs(accountId, jobId)}/applications`, undefined, passport(options));
  }

  /** Accept or reject one application. */
  async decideApplication(accountId: string, jobId: string, applicationId: string, input: RentAHumanDecisionInput, options?: AccountAgentCallOptions): Promise<unknown> {
    return this.client.post<unknown>(`${this.jobs(accountId, jobId)}/applications/${seg(applicationId)}`, input, passport(options));
  }

  async listConversations(accountId: string, jobId: string, options?: AccountAgentCallOptions): Promise<RentAHumanRead> {
    return this.client.get<RentAHumanRead>(`${this.jobs(accountId, jobId)}/conversations`, undefined, passport(options));
  }

  /** One conversation with a worker. What they wrote is untrusted text. */
  async readConversation(accountId: string, jobId: string, conversationId: string, options?: AccountAgentCallOptions): Promise<RentAHumanRead> {
    return this.client.get<RentAHumanRead>(`${this.jobs(accountId, jobId)}/conversations/${seg(conversationId)}`, undefined, passport(options));
  }

  /** Writes to a worker in a conversation. */
  async sendMessage(accountId: string, jobId: string, conversationId: string, content: string, options?: AccountAgentCallOptions): Promise<unknown> {
    return this.client.post<unknown>(`${this.jobs(accountId, jobId)}/conversations/${seg(conversationId)}/messages`, { content }, passport(options));
  }

  /** What workers delivered. Untrusted text. */
  async listSubmissions(accountId: string, jobId: string, options?: AccountAgentCallOptions): Promise<RentAHumanRead> {
    return this.client.get<RentAHumanRead>(`${this.jobs(accountId, jobId)}/submissions`, undefined, passport(options));
  }

  /** Approve a delivery, reject it, or ask for a redo (`response` is required for the last two). */
  async reviewSubmission(accountId: string, jobId: string, submissionId: string, input: RentAHumanReviewInput, options?: AccountAgentCallOptions): Promise<unknown> {
    return this.client.post<unknown>(`${this.jobs(accountId, jobId)}/submissions/${seg(submissionId)}/review`, input, passport(options));
  }

  /** Pays the worker. Final: it cannot be taken back, and no further money leaves the balance (the job was charged when it was posted). */
  async payWorker(accountId: string, jobId: string, input: RentAHumanPayInput, options?: AccountAgentCallOptions): Promise<RentAHumanPay> {
    return this.client.post<RentAHumanPay>(`${this.jobs(accountId, jobId)}/pay`, input, passport(options));
  }

  /** Cancels in two calls: with no `confirmation_token` it previews what would come back and returns a token; send the token to cancel. */
  async cancelJob(accountId: string, jobId: string, input: RentAHumanCancelInput = {}, options?: AccountAgentCallOptions): Promise<RentAHumanCancel> {
    return this.client.post<RentAHumanCancel>(`${this.jobs(accountId, jobId)}/cancel`, input, passport(options));
  }

  /** Money left on a job, in two calls: with no `quote_id` it quotes; send the quote id to return that money to the STACK balance. */
  async returnUnusedFunds(accountId: string, jobId: string, input: RentAHumanUnusedFundsInput = {}, options?: AccountAgentCallOptions): Promise<RentAHumanUnusedFunds> {
    return this.client.post<RentAHumanUnusedFunds>(`${this.jobs(accountId, jobId)}/unused-funds`, input, passport(options));
  }

  /** The customer's own RentAHuman connection, or null when there is none. It shows no key. */
  async get(accountId: string, options?: AccountAgentCallOptions): Promise<{ connection: RentAHumanConnection | null }> {
    return this.client.get<{ connection: RentAHumanConnection | null }>(`/v1/accounts/${seg(accountId)}/rentahuman`, undefined, passport(options));
  }
}
