/**
 * The HTTP client every tool handler uses to reach the STACK API. It sends the
 * caller's Bearer token and turns the response into either a parsed value or a
 * thrown Error. It never lets a body that is empty or not JSON surface as a
 * parse exception.
 */

import { MCP_SURFACE_HEADER } from '@stack/shared';
import { FETCH_WAIT_CEILING_MS, longRequest } from './long-request.js';
import { currentCallScope } from './tool-deadlines.js';

const nativeFetch = globalThis.fetch;

/** How the response body decoded: valid JSON, no body at all, or something else. */
type ApiBodyFormat = 'json' | 'empty' | 'text';

export interface ApiResponse {
  status: number;
  ok: boolean;
  format: ApiBodyFormat;
  /** The parsed JSON value when format is 'json', otherwise undefined. */
  body: unknown;
  /** The body as UTF-8 text, exactly as sent, when there is one. Set for a JSON body too, for a handler that needs the exact bytes. */
  text?: string;
  /** The body's bytes when it is not JSON (a CSV, NDJSON or COSE download), otherwise undefined. */
  bytes?: Uint8Array;
  contentType: string | null;
  /** The raw `Retry-After` header, when the response carried one. */
  retryAfter: string | null;
}

/** The wait, in seconds, a 503 names when neither the header nor the body gives one. */
const UNAVAILABLE_RETRY_DEFAULT_SECONDS = 5;
const UNAVAILABLE_RETRY_MIN_SECONDS = 1;
const UNAVAILABLE_RETRY_MAX_SECONDS = 300;

const clampWait = (seconds: number): number =>
  Math.min(UNAVAILABLE_RETRY_MAX_SECONDS, Math.max(UNAVAILABLE_RETRY_MIN_SECONDS, seconds));

/**
 * How long to wait after a 503, in whole seconds from 1 to 300: the
 * `Retry-After` header (a number of seconds or an HTTP date), else the body's
 * `error.details.retry_after_seconds`, else 5. A value that is neither is
 * ignored rather than trusted.
 */
export function retryAfterSeconds(header: string | null | undefined, body?: unknown, now: number = Date.now()): number {
  const raw = header?.trim() ?? '';
  if (/^\d+$/.test(raw)) return clampWait(Number(raw));
  if (raw !== '' && !/^-?\d/.test(raw)) {
    const date = Date.parse(raw);
    if (Number.isFinite(date)) return clampWait(Math.ceil((date - now) / 1000));
  }
  const details = body !== null && typeof body === 'object'
    ? ((body as { error?: { details?: { retry_after_seconds?: unknown } } }).error?.details)
    : undefined;
  const wait = details?.retry_after_seconds;
  if (typeof wait === 'number' && Number.isSafeInteger(wait)) return clampWait(wait);
  return UNAVAILABLE_RETRY_DEFAULT_SECONDS;
}

/**
 * What a model reads for an upstream 503. It names the cause and the wait and
 * nothing else: a 503 never says anything about the caller's credential, so
 * the text must not suggest it is invalid or needs rotating or re-authorizing.
 */
export function temporarilyUnavailableMessage(seconds: number): string {
  return `STACK is temporarily unavailable, retry in ${seconds} ${seconds === 1 ? 'second' : 'seconds'}. It is a temporary condition on the STACK side.`;
}

export type ApiFn = (
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
) => Promise<unknown>;

export type ApiRawFn = (
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
) => Promise<ApiResponse>;

/** The `error` object of the API's error envelope, `{ error: { code, message, details } }`. */
export interface ApiErrorObject {
  message?: string;
  code?: string;
  details?: { approval_id?: string; approval_url?: string } & Record<string, unknown>;
}

interface ApiErrorBody {
  error?: ApiErrorObject;
}

/** The envelope's `error` object, or undefined when the body is not JSON or carries none. */
export function errorBodyOf(response: ApiResponse): ApiErrorObject | undefined {
  if (response.format !== 'json' || response.body === null || typeof response.body !== 'object') return undefined;
  const error = (response.body as ApiErrorBody).error;
  return error !== null && typeof error === 'object' ? error : undefined;
}

/**
 * The 503 codes that mean STACK, or something it depends on, is briefly
 * unavailable. Any other code on a 503 (a revoked customer key) is not cured by
 * waiting, so its own message is kept.
 */
const RETRIABLE_503_CODES: ReadonlySet<string> = new Set([
  'SERVICE_UNAVAILABLE',
  'CONTROL_UNAVAILABLE',
  'PROVIDER_CAPACITY_UNAVAILABLE',
  'TOOLS_UNAVAILABLE',
]);

/**
 * The message for a non-2xx response: for a 503 that names no code or a
 * temporary-unavailability code (a bare proxy 503 included), the
 * temporary-outage text, otherwise the API's own error message when the body
 * carries one, otherwise the status code.
 */
export function apiErrorMessage(response: ApiResponse, call?: string): string {
  if (response.status === 503) {
    const code = errorBodyOf(response)?.code;
    if (code === undefined || RETRIABLE_503_CODES.has(code)) {
      return temporarilyUnavailableMessage(retryAfterSeconds(response.retryAfter, response.body));
    }
  }
  const error = errorBodyOf(response);
  // A message that is empty or only blank says nothing: `??` would keep it and the model would read an empty error.
  if (typeof error?.message === 'string' && error.message.trim() !== '') {
    return response.status === 404 && call !== undefined ? namingWhatWasNotFound(error.message, call) : error.message;
  }
  const flat = flatOAuthErrorMessage(response);
  if (flat !== undefined) return flat;
  // A refusal that says nothing at least names what was refused, so the model can tell the person.
  if (response.status === 403 && call !== undefined) return `API error: 403. STACK refused ${call} and gave no reason: the signed-in account or its permissions do not allow it.`;
  return error?.code ? `API error: ${response.status} ${error.code}` : `API error: ${response.status}`;
}

/** The id of a thing STACK makes: a short prefix, an underscore and the identifier (agt_..., acct_..., drv_...). */
const PREFIXED_ID = /^[a-z]{2,8}_[A-Za-z0-9_-]{6,}$/;

/**
 * A not-found answer names what was not found. When the API's message does not carry the id the call asked for (it says
 * "Approval not found"), the ids in the call's path are added, so the caller can tell which one it got wrong.
 */
function namingWhatWasNotFound(message: string, call: string): string {
  const path = call.split(' ')[1]?.split('?')[0] ?? '';
  const ids = path.split('/').map((segment) => {
    try { return decodeURIComponent(segment); } catch { return segment; }
  }).filter((segment) => PREFIXED_ID.test(segment));
  const missing = ids.filter((id) => !message.includes(id));
  if (missing.length === 0 || ids.length === 0) return message;
  return `${message.replace(/[.\s]+$/, '')} (id sent: ${missing.join(', ')}).`;
}

/**
 * The words of an answer in the flat OAuth shape (`{ error, error_description, scope }`), which the scope ceiling answers
 * with and which carries no envelope message: without this a refusal for a missing scope read as a bare `API error: 403`.
 */
function flatOAuthErrorMessage(response: ApiResponse): string | undefined {
  if (response.format !== 'json' || response.body === null || typeof response.body !== 'object') return undefined;
  const { error, error_description: description, scope } = response.body as { error?: unknown; error_description?: unknown; scope?: unknown };
  if (typeof description !== 'string' || description === '') return typeof error === 'string' && error !== '' ? `${error} (HTTP ${response.status})` : undefined;
  const missing = typeof scope === 'string' && scope !== '' ? ` Sign in again and grant the ${scope} scope, or use a credential that has it.` : '';
  return `${description}${missing}`;
}

/**
 * What the model does next for a governance answer. The API's own message names an HTTP header, which a tool call has no way
 * to send: through a tool the approval goes in the call's governance_approval_id argument.
 */
function approvalNextStep(code: string, approvalId: string | undefined, askedInChat = false): string {
  const id = approvalId ?? 'the approval id';
  switch (code) {
    case 'GOVERNANCE_APPROVAL_REQUIRED':
      return `${askedInChat ? 'It was not approved in the chat, so nothing was applied; the approval is still open. ' : ''}A person has to approve this change. Give them approval_url to open and approve it. When they say they have, call this same tool again with the same arguments and governance_approval_id set to ${id}. Do not retry before then.${askedInChat ? ' The person can also reject it on that page.' : ''}`;
    case 'GOVERNANCE_APPROVAL_PENDING':
      return `The person has not decided ${id} yet. Ask them to open the approval link and decide, then call this tool again with the same arguments and governance_approval_id ${id}.`;
    case 'GOVERNANCE_APPROVAL_REJECTED':
      return 'The person declined this change. Do not retry it unless they ask you to; calling again without governance_approval_id asks for a new approval.';
    default:
      return `The approval ${id} ran out. Call this tool again without governance_approval_id to ask for a new approval, and give the person its link.`;
  }
}

/**
 * The control link of a refused password, read field by field: a web address, when it ends and its mode, and nothing else
 * the API's details might carry. Anything that is not that shape is no link.
 */
function controlLinkOf(value: unknown): { url: string; expires_at: string; mode: string } | undefined {
  if (value === null || typeof value !== 'object') return undefined;
  const { url, expires_at: expiresAt, mode } = value as { url?: unknown; expires_at?: unknown; mode?: unknown };
  if (typeof url !== 'string' || typeof expiresAt !== 'string' || typeof mode !== 'string') return undefined;
  try {
    const { protocol } = new URL(url);
    if (protocol !== 'https:' && protocol !== 'http:') return undefined;
  } catch {
    return undefined;
  }
  return { url, expires_at: expiresAt, mode };
}

/** Throws the Error a handler surfaces for a response that is not 2xx. */
export function throwApiError(response: ApiResponse, call?: string, askedInChat = false): never {
  const err = errorBodyOf(response);
  if (err?.code === 'GOVERNANCE_APPROVAL_REQUIRED') {
    throw new Error(JSON.stringify({
      code: err.code,
      message: err.message,
      approval_id: err.details?.approval_id,
      approval_url: err.details?.approval_url,
      next_step: approvalNextStep(err.code, err.details?.approval_id, askedInChat),
    }));
  }
  // An approval a retry named that cannot be used: pending (wait for the person), rejected or expired (ask again).
  if (err?.code === 'GOVERNANCE_APPROVAL_PENDING' || err?.code === 'GOVERNANCE_APPROVAL_REJECTED' || err?.code === 'GOVERNANCE_APPROVAL_EXPIRED') {
    throw new Error(JSON.stringify({
      code: err.code,
      message: err.message,
      approval_id: err.details?.approval_id,
      next_step: approvalNextStep(err.code, err.details?.approval_id),
    }));
  }
  // An action the customer's controls hold for a person: the refusal carries the ref the same call is asked again with once
  // the owner approved it, and the words of the refusal alone would drop it.
  if (err?.code === 'CONTROL_DENIED') {
    const retry = err.details?.['retry'];
    const ref = retry !== null && typeof retry === 'object' ? (retry as { ref?: unknown }).ref : undefined;
    if (typeof ref === 'string' && ref !== '') {
      const rawUrl = err.details?.['approval_url'];
      const approvalUrl = typeof rawUrl === 'string' && rawUrl !== '' ? rawUrl : undefined;
      throw new Error(JSON.stringify({
        code: err.code,
        message: err.message,
        reason_code: err.details?.['reason_code'],
        decision_id: err.details?.['decision_id'],
        retry,
        ...(approvalUrl ? { approval_id: err.details?.['approval_id'], approval_url: approvalUrl } : {}),
        next_step: `A person has to approve this action: ${approvalUrl ? 'give them approval_url to open and decide it (the owner also finds it among the pending approvals in the Console)' : 'the owner decides it on its approval page in the Console, where it is listed among the pending approvals'}. Once they have, ask again with the same input and control_ref set to ${ref}.`,
      }));
    }
  }
  // A password is never typed through a tool on a connector session: the owner types it on the browser's computer through the control
  // link the refusal carries. The message points at that link, so the link has to reach the chat; the words alone would drop it.
  if (err?.code === 'BROWSER_PASSWORD_REFUSED') {
    const control = controlLinkOf(err.details?.['control']);
    throw new Error(JSON.stringify({
      code: err.code,
      message: err.message,
      ...(control ? { control } : {}),
      next_step: control
        ? 'Give the person control.url to open now: only the signed-in owner can open it, and it stops working at control.expires_at. They type the password there themselves. When they say they have, carry on with the next step. Never type it yourself.'
        : 'There is no control link to give. Tell the person that the password has to be typed by the owner on the browser\'s computer, and that STACK could not make a link for it just now. Never type it yourself.',
    }));
  }
  // A provider that refused the request and said why (the toll-free verification's form): its own explanation is in the details of
  // the refusal, and the words alone would drop it. It goes to the caller who sent the request and nowhere else.
  if (err?.code === 'ACCOUNT_SEND_FAILED') {
    const providerMessage = err.details?.['provider_message'];
    if (typeof providerMessage === 'string' && providerMessage !== '') {
      const moreInfo = err.details?.['provider_more_info'];
      throw new Error(JSON.stringify({
        code: err.code,
        message: err.message,
        provider_message: providerMessage,
        ...(typeof moreInfo === 'string' && moreInfo !== '' ? { provider_more_info: moreInfo } : {}),
      }));
    }
  }
  // A service with several connections and a call that named none: the names the caller may pass as `connection`.
  if (err?.code === 'CONNECTION_AMBIGUOUS') {
    throw new Error(JSON.stringify({
      code: err.code,
      message: err.message,
      connections: Array.isArray(err.details?.['connections']) ? err.details['connections'] : [],
    }));
  }
  throw new Error(apiErrorMessage(response, call));
}

/** What a refused call was, for a refusal that gives no reason: the method and the path without its query. */
function callLabel(method: string, path: string): string {
  return `${method} ${path.split('?')[0]}`;
}

/**
 * The value a handler returns for a 2xx response. An empty body (204, or a
 * 200 with nothing in it) is a success with nothing to say, so it becomes
 * `{ ok: true, status }`. A body that is present but is not JSON is an error
 * the caller can act on, never a SyntaxError from JSON.parse.
 */
export function apiSuccessValue(response: ApiResponse): unknown {
  if (response.format === 'json') return response.body;
  if (response.format === 'empty') return { ok: true, status: response.status };
  throw new Error(JSON.stringify({
    code: 'API_RESPONSE_NOT_JSON',
    message: `The STACK API answered HTTP ${response.status} with a body that is not JSON${response.contentType ? ` (${response.contentType})` : ''}.`,
    status: response.status,
  }));
}

async function readResponse(res: Response): Promise<ApiResponse> {
  const contentType = res.headers.get('content-type');
  const retryAfter = res.headers.get('retry-after');
  const bytes = new Uint8Array(await res.arrayBuffer());
  const text = new TextDecoder().decode(bytes);
  if (text.trim() === '') return { status: res.status, ok: res.ok, format: 'empty', body: undefined, contentType, retryAfter };
  try {
    return { status: res.status, ok: res.ok, format: 'json', body: JSON.parse(text) as unknown, text, contentType, retryAfter };
  } catch {
    return { status: res.status, ok: res.ok, format: 'text', body: undefined, text, bytes, contentType, retryAfter };
  }
}

/**
 * Asks the person, in the chat, to decide a pending approval. It receives a
 * client without this hook, so a confirmation never asks for a confirmation.
 * 'approved' means the person approved this exact change and the call is
 * retried with the approval; 'rejected' (the person's own Reject) stops the call;
 * 'unanswered' (the prompt got no yes and no Reject) and 'unavailable' return the
 * approval link to the caller, 'unanswered' saying it was not approved in the chat. The approval itself is never decided here
 * by the model: only the person's answer, relayed with the MCP server's
 * attestation, can approve.
 */
export type ConfirmApproval = (
  approvalId: string,
  approvalUrl: string | undefined,
  api: ApiFn,
) => Promise<'approved' | 'rejected' | 'unanswered' | 'unavailable'>;

/**
 * The value of the `x-stack-forwarded-client` header for the call being made now, or undefined to send none. It is asked
 * for on every call, so each one is signed with the current time.
 */
export type ForwardedClientHeader = () => string | undefined;

/** The header that tells the API which end client a call is made for, so its request allowance counts that client alone. */
export const FORWARDED_CLIENT_HEADER = 'x-stack-forwarded-client';

/** Whether a refusal is about the credential or the agent behind it, so the same Passport would be refused again. */
function refusesPassport(response: ApiResponse): boolean {
  if (response.ok) return false;
  const code = errorBodyOf(response)?.code ?? '';
  return response.status === 401 || code.startsWith('PASSPORT_') || code === 'AGENT_NOT_ACTIVE';
}

export function createApiClient(
  apiBaseUrl: string,
  apiKey: string | (() => string),
  hooks: { confirmApproval?: ConfirmApproval; forwardedClient?: ForwardedClientHeader; surface?: string; passportRefused?: (token: string) => void } = {},
): { api: ApiFn; apiRaw: ApiRawFn } {
  // The session's bearer, read on every call: a transport that moves a session to a renewed Passport passes a getter.
  const bearerOf = typeof apiKey === 'function' ? apiKey : () => apiKey;
  const apiRaw: ApiRawFn = async (method, path, body, extraHeaders) => {
    // Inside a tool call the request stops when the call's deadline passes, and one that may run past what `fetch` waits
    // for a response (a long workspace command) goes by a request that has no wait of its own.
    const scope = currentCallScope();
    // An `Authorization` in extraHeaders replaces the session credential for this one call: a call that must be made as
    // an agent (`agentCallHeaders` in control-ref.ts) sends the agent's Passport as the bearer.
    const forwardedClient = hooks.forwardedClient?.();
    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${bearerOf()}`,
      ...(forwardedClient ? { [FORWARDED_CLIENT_HEADER]: forwardedClient } : {}),
      // Which surface the session is on, so the API can hold a money action for a person on the directory's. It is set
      // before the tool's own headers and a tool never sets it, and the API only ever reads it to ask for more.
      ...(hooks.surface ? { [MCP_SURFACE_HEADER]: hooks.surface } : {}),
      ...extraHeaders,
    };
    const payload = body ? JSON.stringify(body) : undefined;
    // A `fetch` that was replaced (a test, an instrumented host) is always the one used.
    const res = scope && scope.deadlineMs > FETCH_WAIT_CEILING_MS && globalThis.fetch === nativeFetch
      ? await longRequest(`${apiBaseUrl}${path}`, { method, headers, ...(payload !== undefined ? { body: payload } : {}), signal: scope.signal })
      : await fetch(`${apiBaseUrl}${path}`, { method, headers, body: payload, ...(scope ? { signal: scope.signal } : {}) });
    const response = await readResponse(res);
    // The agent's Passport of this call was not accepted: whoever obtained it must not offer it again.
    const passport = extraHeaders?.['X-Passport-Token'];
    if (hooks.passportRefused && passport && refusesPassport(response)) hooks.passportRefused(passport);
    return response;
  };

  // The client confirmations use: no confirmation hook.
  const apiPlain: ApiFn = async (method, path, body, extraHeaders) => {
    const response = await apiRaw(method, path, body, extraHeaders);
    if (!response.ok) throwApiError(response, callLabel(method, path));
    return apiSuccessValue(response);
  };

  const api: ApiFn = async (method, path, body, extraHeaders) => {
    const response = await apiRaw(method, path, body, extraHeaders);
    if (!response.ok) {
      const err = errorBodyOf(response);
      const approvalId = err?.details?.approval_id;
      let askedInChat = false;
      if (hooks.confirmApproval && err?.code === 'GOVERNANCE_APPROVAL_REQUIRED' && approvalId) {
        const outcome = await hooks.confirmApproval(approvalId, err.details?.approval_url, apiPlain);
        if (outcome === 'approved') {
          // The person approved this exact payload. Apply it with the
          // approval, and never ask a second time.
          const retried = await apiRaw(method, path, body, { ...extraHeaders, 'X-Governance-Approval': approvalId });
          if (!retried.ok) throwApiError(retried, callLabel(method, path));
          return apiSuccessValue(retried);
        }
        askedInChat = outcome === 'unanswered';
        if (outcome === 'rejected') {
          throw new Error('The change was rejected in the chat, so STACK did not apply it.');
        }
      }
      throwApiError(response, callLabel(method, path), askedInChat);
    }
    return apiSuccessValue(response);
  };

  return { api, apiRaw };
}
