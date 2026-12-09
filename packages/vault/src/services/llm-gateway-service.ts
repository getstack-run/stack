// LlmGatewayService.
//
// Substrate for the /v1/llm/<provider>/* route family. Parallel to
// ProxyService in proxy-service.ts (which forwards HTTP requests for
// the generic /v1/proxy route). Handles:
//   - Provider URL resolution (anthropic → api.anthropic.com, etc.)
//   - Provider-specific header injection (x-api-key + anthropic-version
//     for Anthropic; Authorization: Bearer for OpenAI + OpenRouter)
//   - Non-streaming upstream call + JSON response parsing
//   - Streaming (SSE) upstream call with usage extraction from the
//     terminal event
//
// An earlier change added: redactUserMessages (provider-specific PII scrub on
// user/tool roles before forward) + assistant-text extraction on
// forwardStreaming, so the route handler could run scanOutput on a
// streamed response.
//
// An earlier change changed WHEN that text is available. 5.2.3 tee'd the upstream and
// resolved the text at end-of-stream, which is too late to refuse anything.
// forwardStreaming now walks the stream once and yields complete SSE event
// blocks paired with their text, so the caller decides per block whether the
// bytes leave.
//
// Out of scope for 5.2.3:
//   - Cost rollup + recordUsage (5.2.4 — adds recordUsage method)
//
// Stateless service (no deps): forward methods take the API key as an
// argument, provider URLs are in the LLM_PROVIDERS constant. Caller
// (route handler) owns credential retrieval + audit + claim emission.

import { StackError, readAnthropicUsage, type LlmProviderId } from '@stack/shared';

export type LlmProvider = LlmProviderId;

export interface LlmProviderConfig {
  /** Absolute URL for the provider's completions endpoint. */
  url: string;
  /** Header name carrying the API key. */
  authHeader: string;
  /** Optional auth-header value formatter. Default: identity. */
  formatAuth: (apiKey: string) => string;
  /** Additional headers required by the provider (e.g. anthropic-version). */
  extraHeaders: Record<string, string>;
  /**
   * Extracts a normalised usage object from the provider's non-streaming
   * response body. Returns null when the provider hasn't included usage
   * (e.g. error responses). Both Anthropic and OpenAI surface usage on
   * successful completions; OpenRouter passes OpenAI's shape through.
   */
  extractUsage: (body: unknown) => LlmUsage | null;
}

export interface LlmUsage {
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  /**
   * what the provider says it actually charged, in USD, when it says
   * so. OpenRouter returns this on every response and it is the billed amount:
   * cache discounts, provider routing and promo rates already applied. We were
   * throwing it away and recomputing from list price, which recorded several
   * times the real bill. Absent for providers that do not report cost.
   */
  provider_cost_usd?: number;
  /**
   * Prompt tokens served from the provider's cache, when reported. Cache reads
   * bill at a fraction of the input rate, so a cost estimated without them is
   * an over-estimate — badly so for an agent that re-sends its context every
   * turn, which is the normal shape.
   */
  cached_prompt_tokens?: number;
  /**
   * Prompt tokens written to the provider's 5-minute cache (Anthropic: `cache_creation_input_tokens`), counted inside
   * `prompt_tokens`. A write bills above the input rate (1.25x for Anthropic), so pricing needs them apart.
   */
  cache_write_prompt_tokens?: number;
  /** Prompt tokens written to the 1-hour cache, counted inside `prompt_tokens`. */
  cache_write_1h_prompt_tokens?: number;
}

export interface LlmGatewayResult {
  status: number;
  /** Provider's JSON response body. Pass-through, no shape conversion. */
  body: unknown;
  /** Normalised usage if extractable; null otherwise. */
  usage: LlmUsage | null;
  /** Echoed model from the response if present. */
  model: string | null;
  /**
   * OpenRouter's generation id (`X-Generation-Id`, else a `gen-` body id), or
   * null. A STACK-key call that ends without reported usage is settled later
   * from the generation record under this id.
   */
  generationId: string | null;
}

/** OpenRouter generation ids, as its generation endpoint accepts them. */
const GENERATION_ID = /^gen-[0-9A-Za-z-]{1,124}$/;

function generationIdFrom(value: unknown): string | null {
  return typeof value === 'string' && GENERATION_ID.test(value) ? value : null;
}

/**
 * An Anthropic `usage` object as the gateway records it: every input token counted in `prompt_tokens` (Anthropic's own
 * `input_tokens` leaves out what it read from or wrote to the cache), with the cache reads and writes kept apart for pricing.
 */
function anthropicLlmUsage(usage: unknown): LlmUsage | null {
  const tokens = readAnthropicUsage(usage);
  if (!tokens) return null;
  return {
    prompt_tokens: tokens.prompt_tokens,
    completion_tokens: tokens.completion_tokens,
    total_tokens: tokens.prompt_tokens + tokens.completion_tokens,
    ...(tokens.cached_prompt_tokens !== undefined ? { cached_prompt_tokens: tokens.cached_prompt_tokens } : {}),
    ...(tokens.cache_write_prompt_tokens !== undefined ? { cache_write_prompt_tokens: tokens.cache_write_prompt_tokens } : {}),
    ...(tokens.cache_write_1h_prompt_tokens !== undefined ? { cache_write_1h_prompt_tokens: tokens.cache_write_1h_prompt_tokens } : {}),
  };
}

export const LLM_PROVIDERS: Record<LlmProvider, LlmProviderConfig> = {
  anthropic: {
    url: 'https://api.anthropic.com/v1/messages',
    authHeader: 'x-api-key',
    formatAuth: (key) => key,
    extraHeaders: { 'anthropic-version': '2023-06-01' },
    extractUsage: (body) => anthropicLlmUsage((body as { usage?: unknown }).usage),
  },
  openai: {
    url: 'https://api.openai.com/v1/chat/completions',
    authHeader: 'authorization',
    formatAuth: (key) => `Bearer ${key}`,
    extraHeaders: {},
    extractUsage: (body) => {
      const b = body as {
        usage?: {
          prompt_tokens?: number;
          completion_tokens?: number;
          total_tokens?: number;
          prompt_tokens_details?: { cached_tokens?: number };
        };
      };
      if (!b.usage || typeof b.usage.prompt_tokens !== 'number' || typeof b.usage.completion_tokens !== 'number') {
        return null;
      }
      return {
        prompt_tokens: b.usage.prompt_tokens,
        completion_tokens: b.usage.completion_tokens,
        total_tokens: b.usage.total_tokens ?? b.usage.prompt_tokens + b.usage.completion_tokens,
        ...(typeof b.usage.prompt_tokens_details?.cached_tokens === 'number'
          ? { cached_prompt_tokens: b.usage.prompt_tokens_details.cached_tokens }
          : {}),
      };
    },
  },
  openrouter: {
    url: 'https://openrouter.ai/api/v1/chat/completions',
    authHeader: 'authorization',
    formatAuth: (key) => `Bearer ${key}`,
    extraHeaders: {},
    extractUsage: (body) => {
      // OpenRouter passes OpenAI's shape through and adds `cost` — the amount
      // it actually billed, which is the only figure worth recording.
      const b = body as {
        usage?: {
          prompt_tokens?: number;
          completion_tokens?: number;
          total_tokens?: number;
          cost?: number;
          prompt_tokens_details?: { cached_tokens?: number };
        };
      };
      if (!b.usage || typeof b.usage.prompt_tokens !== 'number' || typeof b.usage.completion_tokens !== 'number') {
        return null;
      }
      return {
        prompt_tokens: b.usage.prompt_tokens,
        completion_tokens: b.usage.completion_tokens,
        total_tokens: b.usage.total_tokens ?? b.usage.prompt_tokens + b.usage.completion_tokens,
        ...(typeof b.usage.cost === 'number' ? { provider_cost_usd: b.usage.cost } : {}),
        ...(typeof b.usage.prompt_tokens_details?.cached_tokens === 'number'
          ? { cached_prompt_tokens: b.usage.prompt_tokens_details.cached_tokens }
          : {}),
      };
    },
  },
};

/** The images endpoints, which are constants for the same reason the chat endpoints are: no caller names where a key goes. */
export const LLM_IMAGE_ENDPOINTS: Record<LlmImageProvider, { url: string }> = {
  openai: { url: 'https://api.openai.com/v1/images/generations' },
};

/** A generation can take as long as the model; this is the most STACK waits. */
const IMAGE_TIMEOUT_MS = 150_000;
/** Images come back as base64: this is the most of one answer STACK reads. */
const IMAGE_RESPONSE_MAX_BYTES = 40 * 1024 * 1024;

/**
 * A call that is not streamed, headers and the whole body: ten minutes, the default of the providers' own SDKs (a
 * non-streamed Anthropic call that would take longer is refused by Anthropic itself).
 */
export const LLM_FORWARD_TIMEOUT_MS = 10 * 60 * 1000;
/** A streamed call, from the request to its first bytes of body (the headers included). */
export const LLM_STREAM_FIRST_BYTE_TIMEOUT_MS = 5 * 60 * 1000;
/**
 * A streamed call, the longest time without a byte between two chunks. The providers' keep-alives (Anthropic's `ping`,
 * OpenRouter's comments) come far more often; a reasoning model can be silent for minutes. The same figure as the
 * OpenRouter route's `OPENROUTER_IDLE_TIMEOUT_MS`.
 */
export const LLM_STREAM_IDLE_TIMEOUT_MS = 5 * 60 * 1000;
/** A streamed call, the whole of it. The same figure as the OpenRouter route's `OPENROUTER_CALL_TIMEOUT_MS`. */
export const LLM_STREAM_TOTAL_TIMEOUT_MS = 30 * 60 * 1000;

/** Which clock ran out on a model call. */
export type LlmUpstreamTimeoutPhase = 'response' | 'first_byte' | 'idle' | 'total';

const TIMEOUT_WORDS: Record<LlmUpstreamTimeoutPhase, string> = {
  response: 'The model provider did not answer in time.',
  first_byte: 'The model provider did not start its answer in time.',
  idle: 'The model provider sent nothing for too long.',
  total: 'The model provider\'s answer took longer than STACK waits.',
};

/** The error a model call that ran out of time ends with: 504, retriable, the clock that ran out in `details.phase`. */
export function llmUpstreamTimeout(phase: LlmUpstreamTimeoutPhase): StackError {
  return new StackError(TIMEOUT_WORDS[phase], 'UPSTREAM_TIMEOUT', 504, { phase });
}

/**
 * The clocks of one streamed call: a total time, a time to the first chunk, then a time between chunks. When one runs
 * out the call's signal aborts (which a real fetch turns into the end of the request and its body) and `expired` rejects
 * with the timeout error, so a read that is raced against it ends whatever the stream does.
 */
class StreamClocks {
  private readonly controller = new AbortController();
  private phaseTimer: ReturnType<typeof setTimeout> | undefined;
  private readonly totalTimer: ReturnType<typeof setTimeout>;
  private ended = false;
  error: StackError | null = null;
  readonly expired: Promise<never>;
  private reject!: (error: StackError) => void;
  /** Run when a clock runs out, after the signal aborted (closes a body nobody started reading). */
  onExpire: (() => void) | null = null;

  constructor() {
    this.expired = new Promise<never>((_, reject) => {
      this.reject = reject;
    });
    // Nobody may be racing it when a clock runs out.
    this.expired.catch(() => undefined);
    this.totalTimer = setTimeout(() => this.expire('total'), LLM_STREAM_TOTAL_TIMEOUT_MS);
    this.arm('first_byte', LLM_STREAM_FIRST_BYTE_TIMEOUT_MS);
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  /** The next read starts: the time without a byte starts again. */
  chunk(): void {
    if (!this.ended) this.arm('idle', LLM_STREAM_IDLE_TIMEOUT_MS);
  }

  /** The call is over, however it ended: no clock runs any more. */
  stop(): void {
    this.ended = true;
    clearTimeout(this.phaseTimer);
    clearTimeout(this.totalTimer);
  }

  private arm(phase: LlmUpstreamTimeoutPhase, ms: number): void {
    clearTimeout(this.phaseTimer);
    this.phaseTimer = setTimeout(() => this.expire(phase), ms);
  }

  private expire(phase: LlmUpstreamTimeoutPhase): void {
    if (this.ended) return;
    this.stop();
    this.error = llmUpstreamTimeout(phase);
    this.controller.abort(this.error);
    this.reject(this.error);
    try {
      this.onExpire?.();
    } catch {
      // Closing what nobody read is best effort.
    }
  }
}

export interface LlmImageResult {
  status: number;
  /** The provider's JSON, as it came. */
  body: unknown;
}

/** The body of a response up to `max` bytes, or null when it is longer. */
async function readCapped(response: Response, max: number): Promise<string | null> {
  const declared = Number(response.headers.get('content-length') ?? '0');
  if (declared > max) return null;
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export interface LlmGatewayForwardArgs {
  provider: LlmProvider;
  apiKey: string;
  /** Request body already validated against the provider's Zod schema. */
  body: unknown;
}

export interface LlmGatewayStreamingResult {
  /**
   * complete SSE event blocks, in upstream order, each paired
   * with the assistant text it carries. Nothing is yielded until a block
   * is WHOLE, which is what lets the caller scan the text before it
   * forwards a single byte of that block. Replaces the tee'd
   * forward-branch + accumulatedTextPromise pair: with a tee, the bytes
   * had already left by the time the text was known, so an output scan on
   * a streamed response could only ever be a post-hoc notice.
   */
  events: AsyncGenerator<LlmStreamEvent>;
  /**
   * Parsed usage. Call AFTER the generator is exhausted — it returns null
   * until the terminal usage event has been walked (Anthropic's
   * `message_delta` carries it; OpenAI's penultimate chunk before [DONE]
   * carries it when stream_options.include_usage=true), and null forever
   * if the stream ends without one.
   */
  usage(): LlmUsage | null;
  /** Upstream HTTP status. 200 for happy path; 4xx/5xx for errors. */
  status: number;
  /**
   * OpenRouter's generation id: the `X-Generation-Id` header when sent,
   * otherwise the first `gen-` chunk id walked so far. Null for providers
   * without one, or when nothing identified the generation.
   */
  generationId(): string | null;
}

import type { LlmImageProvider, PiiScanOptions } from '@stack/shared';

/** One complete SSE event block plus the assistant text it carries. */
interface LlmStreamEvent {
  /** Exact bytes to forward, separator included. */
  bytes: Uint8Array;
  /** Assistant text in this block; '' for usage/control/tool-only blocks. */
  text: string;
}

/**
 * Structural, not `PiiRedactor` itself: this package must not depend on the
 * concrete class to redact, and the tests inject a stub. Kept in sync with
 * PiiRedactor.redact by the compiler at the call site in apps/api.
 */
export interface PiiRedactorLike {
  redact(
    text: string,
    options?: PiiScanOptions,
  ): {
    redactedText: string;
    hits: number;
    categories: readonly string[];
    nearMisses: number;
    nearMissCategories: readonly string[];
  };
}

/** Running totals across every message in one request body. */
interface RedactionTally {
  hits: number;
  nearMisses: number;
  nearMissCategories: Set<string>;
}

export class LlmGatewayService {
  /**
   * walk user-role messages in the body and redact PII
   * via the injected PiiRedactor. Provider-specific (Anthropic has
   * `system` as a top-level field so user content is always role:user
   * in messages[]; OpenAI may include role:tool messages that carry
   * tool-output text we should also redact). System + assistant
   * messages are NEVER touched.
   *
   * Returns a deep clone — the caller's `body` reference stays
   * unchanged.
   *
   * `scanOptions` carries the operator's PII config (threshold + country
   * scope) down to the scanner. Omitted means built-in defaults, which is
   * what every caller did before per-operator config existed.
   */
  redactUserMessages(args: {
    provider: LlmProvider;
    body: unknown;
    redactor: PiiRedactorLike;
    scanOptions?: PiiScanOptions;
  }): { body: unknown; totalHits: number; nearMisses: number; nearMissCategories: string[] } {
    const body = JSON.parse(JSON.stringify(args.body)) as Record<string, unknown>;
    const acc: RedactionTally = { hits: 0, nearMisses: 0, nearMissCategories: new Set<string>() };
    if (args.provider === 'anthropic') {
      this.redactAnthropicUserMessages(body, args.redactor, acc, args.scanOptions);
    } else {
      // openai + openrouter share the messages-array shape
      this.redactOpenAIUserMessages(body, args.redactor, acc, args.scanOptions);
    }
    return {
      body,
      totalHits: acc.hits,
      nearMisses: acc.nearMisses,
      nearMissCategories: Array.from(acc.nearMissCategories),
    };
  }

  /** Fold one redact() result into the running tally and return the text to
   *  write back, or null when nothing changed. Near-misses accumulate even
   *  when there were no hits — a message can be all near-miss. */
  private tally(
    r: { redactedText: string; hits: number; nearMisses: number; nearMissCategories: readonly string[] },
    acc: RedactionTally,
  ): string | null {
    acc.nearMisses += r.nearMisses;
    for (const c of r.nearMissCategories) acc.nearMissCategories.add(c);
    if (r.hits === 0) return null;
    acc.hits += r.hits;
    return r.redactedText;
  }

  private redactAnthropicUserMessages(
    body: Record<string, unknown>,
    redactor: PiiRedactorLike,
    acc: RedactionTally,
    scanOptions?: PiiScanOptions,
  ): void {
    const messages = body.messages;
    if (!Array.isArray(messages)) return;
    for (const msg of messages as Array<Record<string, unknown>>) {
      if (msg.role !== 'user') continue;
      if (typeof msg.content === 'string') {
        const next = this.tally(redactor.redact(msg.content, scanOptions), acc);
        if (next !== null) msg.content = next;
      } else if (Array.isArray(msg.content)) {
        for (const block of msg.content as Array<Record<string, unknown>>) {
          if (block.type === 'text' && typeof block.text === 'string') {
            const next = this.tally(redactor.redact(block.text, scanOptions), acc);
            if (next !== null) block.text = next;
          }
        }
      }
    }
  }

  private redactOpenAIUserMessages(
    body: Record<string, unknown>,
    redactor: PiiRedactorLike,
    acc: RedactionTally,
    scanOptions?: PiiScanOptions,
  ): void {
    const messages = body.messages;
    if (!Array.isArray(messages)) return;
    for (const msg of messages as Array<Record<string, unknown>>) {
      // Only user + tool messages carry user-supplied text. System +
      // assistant are STACK-injected or prior model output.
      if (msg.role !== 'user' && msg.role !== 'tool') continue;
      if (typeof msg.content === 'string') {
        const next = this.tally(redactor.redact(msg.content, scanOptions), acc);
        if (next !== null) msg.content = next;
      } else if (Array.isArray(msg.content)) {
        for (const part of msg.content as Array<Record<string, unknown>>) {
          if (part.type === 'text' && typeof part.text === 'string') {
            const next = this.tally(redactor.redact(part.text, scanOptions), acc);
            if (next !== null) part.text = next;
          }
        }
      }
    }
  }

  /**
   * Extract the tool output of the new turn for the inbound injection scan.
   *
   * Only tool output is read: `role: 'tool'` messages (OpenAI, OpenRouter), the
   * legacy `role: 'function'` messages a Chat Completions body may still carry,
   * the `tool_result` blocks inside an Anthropic `user` message (that provider
   * has no tool role, so tool output arrives there), and the tool output items of
   * a Responses API `input` list (every `*_call_output` item: `function_call_output`,
   * `custom_tool_call_output`, `computer_call_output`, `local_shell_call_output`,
   * `shell_call_output`, `apply_patch_call_output`; and the server-side tools' results
   * carried on the call item itself: an `mcp_call`'s `output`, a `file_search_call`'s
   * `results`, a `code_interpreter_call`'s logs). Tool output is how
   * outside text (a fetched page, a mail, a search result) reaches the model. A
   * Responses `message` item is a user, assistant, system or developer turn, read
   * as the same roles of a chat are: not at all.
   *
   * Plain text in a `user` message is not read, whether a string or a `text`
   * block: it is the owner's or the harness's own words, and the gateway does
   * not judge them. System and assistant messages are not read either: the
   * system prompt is the agent runtime's own and assistant messages are prior
   * model output. Scanning them made L3 flag an agent's own OpenClaw system
   * prompt as injection (5x critical@92 on FamilyBot's normal traffic).
   *
   * Only the NEW turn is read: the messages after the last assistant message.
   * A chat client resends its whole history on every call, so reading all of
   * it re-judged the same old text on every turn and repeated one finding per
   * call. What came before was either already scanned on the call that
   * carried it, or is the agent's own earlier output. With no assistant
   * message yet, every message is new. In a Responses `input` list the new turn
   * is everything after the last user message: a client that runs several
   * tools before it calls again sends [call1, out1, call2, out2], and out1 is
   * as new as out2.
   *
   * Returns the tool output (newline-joined) for the detector, the count of
   * messages that carried tool output (0: the caller skips the scan), and
   * `scannedRoles`: `tool` when tool output was read, empty otherwise, so a
   * finding says what was scanned.
   */
  extractUntrustedText(args: { provider: LlmProvider; body: unknown }): {
    text: string;
    untrustedCount: number;
    scannedRoles: string;
  } {
    const body = args.body as Record<string, unknown> | null;
    const messages = body?.messages;
    const input = body?.input;
    const parts: string[] = [];
    let untrustedCount = 0;
    if (Array.isArray(input)) untrustedCount += collectResponsesToolOutput(input as Array<Record<string, unknown>>, parts);
    if (!Array.isArray(messages)) {
      return { text: parts.join('\n'), untrustedCount, scannedRoles: untrustedCount > 0 ? 'tool' : '' };
    }
    const all = messages as Array<Record<string, unknown>>;
    let firstNew = 0;
    for (let i = all.length - 1; i >= 0; i--) {
      if (all[i]?.role === 'assistant') {
        firstNew = i + 1;
        break;
      }
    }
    for (const msg of all.slice(firstNew)) {
      if (msg?.role === 'tool' || msg?.role === 'function') {
        untrustedCount++;
        collectText(msg.content, parts);
      } else if (msg?.role === 'user' && Array.isArray(msg.content)) {
        // Anthropic: only the tool_result blocks. The user's own text blocks are not read.
        let carried = false;
        for (const block of msg.content as Array<Record<string, unknown>>) {
          if (block?.type !== 'tool_result') continue;
          carried = true;
          collectText(block.content, parts);
        }
        if (carried) untrustedCount++;
      }
    }
    return { text: parts.join('\n'), untrustedCount, scannedRoles: untrustedCount > 0 ? 'tool' : '' };
  }

  /**
   * Everything the request puts in front of the model that is not the model's own output, each text on its own: the system
   * prompt (Anthropic's `system`, the Responses `instructions`), every user, system, developer and tool turn (a user turn
   * often carries someone else's words: a pasted mail, a forwarded page), and the tool output of every turn, read as
   * `extractUntrustedText` reads it. Only the assistant's own turns are left out. The output scan compares a key in the
   * model's answer with it, so a key the answer repeats from anything it was given is told apart from a key it made up or
   * pieced together (`DetectorService.scanOutput`'s `readContent`).
   */
  extractReadText(args: { provider: LlmProvider; body: unknown }): string[] {
    const body = args.body as Record<string, unknown> | null;
    const parts: string[] = [];
    collectText(body?.system, parts);
    if (typeof body?.instructions === 'string' && body.instructions !== '') parts.push(body.instructions);
    if (typeof body?.input === 'string' && body.input !== '') parts.push(body.input);
    if (Array.isArray(body?.input)) {
      for (const item of body.input as Array<Record<string, unknown>>) {
        if (!item || typeof item !== 'object') continue;
        if ((item.type === 'message' || item.type === undefined) && item.role !== 'assistant') collectText(item.content, parts);
        else collectResponsesItemOutput(item, parts);
      }
    }
    if (Array.isArray(body?.messages)) {
      for (const msg of body.messages as Array<Record<string, unknown>>) {
        if (msg && typeof msg === 'object' && msg.role !== 'assistant') collectText(msg.content, parts);
      }
    }
    return parts;
  }

  /**
   * Forward a non-streaming LLM call to the provider. The body must be
   * pre-validated against the provider's Zod schema; this method makes
   * no assumptions about shape beyond what extractUsage expects.
   *
   * Returns { status, body, usage, model }. Error responses from the
   * provider propagate as-is (status + body); the caller decides how
   * to surface them. Network/parse errors throw.
   */
  async forward(args: LlmGatewayForwardArgs): Promise<LlmGatewayResult> {
    const config = LLM_PROVIDERS[args.provider];
    const headers: Record<string, string> = {
      [config.authHeader]: config.formatAuth(args.apiKey),
      'content-type': 'application/json',
      ...config.extraHeaders,
    };
    // One clock over the headers and the whole body. A body cut off by it is a timeout, never an unreadable answer.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(llmUpstreamTimeout('response')), LLM_FORWARD_TIMEOUT_MS);
    let response: Response | undefined;
    let body: unknown;
    try {
      response = await fetch(config.url, {
        method: 'POST',
        headers,
        body: JSON.stringify(args.body),
        signal: controller.signal,
      });
      body = await Promise.race([
        response.json().catch(() => {
          if (controller.signal.aborted) throw llmUpstreamTimeout('response');
          return { error: 'invalid_json_response' };
        }),
        new Promise<never>((_, reject) => {
          if (controller.signal.aborted) reject(llmUpstreamTimeout('response'));
          controller.signal.addEventListener('abort', () => reject(llmUpstreamTimeout('response')), { once: true });
        }),
      ]);
    } catch (error) {
      if (controller.signal.aborted) {
        // Stop reading whatever is still coming.
        await response?.body?.cancel().catch(() => undefined);
        throw llmUpstreamTimeout('response');
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
    // Usage is read on error responses too: a provider that billed a failed
    // call reports what it charged, and a STACK-key call must pass that on.
    // The customer-key path records usage only on success, as before.
    const usage = config.extractUsage(body);
    const model = (body as { model?: string }).model ?? null;
    const generationId = generationIdFrom(response.headers.get('x-generation-id'))
      ?? generationIdFrom((body as { id?: unknown } | null)?.id);
    return {
      status: response.status,
      body,
      usage,
      model,
      generationId,
    };
  }

  /**
   * Forward an image request to the provider's images endpoint with the customer's own key (never STACK's:
   * the account's STACK-key images are made by the image client of the tools). The host is a constant, the body is
   * what the route built from the fields it accepts, the key goes in the provider's own header and nowhere else, and
   * the answer is read whole, capped, and handed back as it came: the route decides what the caller sees of it.
   * A request that never leaves (no network) throws; a provider's refusal comes back as its status and body.
   */
  async forwardImages(args: { provider: LlmImageProvider; apiKey: string; body: Record<string, unknown>; fetch?: typeof fetch }): Promise<LlmImageResult> {
    const target = LLM_IMAGE_ENDPOINTS[args.provider];
    const auth = LLM_PROVIDERS[args.provider];
    const response = await (args.fetch ?? fetch)(target.url, {
      method: 'POST',
      headers: {
        [auth.authHeader]: auth.formatAuth(args.apiKey),
        'content-type': 'application/json',
        ...auth.extraHeaders,
      },
      body: JSON.stringify(args.body),
      redirect: 'error',
      signal: AbortSignal.timeout(IMAGE_TIMEOUT_MS),
    });
    const text = await readCapped(response, IMAGE_RESPONSE_MAX_BYTES);
    let body: unknown;
    try {
      body = text === null ? { error: 'response_too_large' } : JSON.parse(text);
    } catch {
      body = { error: 'invalid_json_response' };
    }
    return { status: text === null ? 502 : response.status, body };
  }

  /**
   * Forward a streaming LLM call to the provider. Returns a generator of
   * complete SSE event blocks, each carrying both the bytes to forward and
   * the assistant text inside them, so the caller decides per block whether
   * those bytes leave.
   *
   * An earlier change replaced a `tee` here. The old shape handed the caller one
   * branch to pipe verbatim and parsed the other in parallel, which meant
   * the text was only known once every byte of it had already been written
   * to the client. An output scan on that shape cannot refuse anything; it
   * can only describe what already happened. One pass, blocks held until
   * whole, and the decision moves in front of the write.
   *
   * Usage still comes from the terminal event (Anthropic's `message_delta`;
   * OpenAI's penultimate chunk before `[DONE]` when
   * stream_options.include_usage=true) and is readable via `usage()` once
   * the generator is exhausted.
   */
  async forwardStreaming(args: LlmGatewayForwardArgs): Promise<LlmGatewayStreamingResult> {
    const config = LLM_PROVIDERS[args.provider];
    const headers: Record<string, string> = {
      [config.authHeader]: config.formatAuth(args.apiKey),
      'content-type': 'application/json',
      accept: 'text/event-stream',
      ...config.extraHeaders,
    };
    // Three clocks: to the first chunk, between chunks, and the whole call. One that runs out cancels the upstream
    // read and ends the call with `UPSTREAM_TIMEOUT` (504): before the headers, from here; after them, from the
    // generator, which the caller consumes inside its own settlement (the hold is settled on what usage was seen, or
    // released when none was).
    const clocks = new StreamClocks();
    let response: Response;
    try {
      response = await Promise.race([
        fetch(config.url, {
          method: 'POST',
          headers,
          body: JSON.stringify(args.body),
          signal: clocks.signal,
        }),
        clocks.expired,
      ]);
    } catch (error) {
      clocks.stop();
      if (clocks.error) throw clocks.error;
      throw error;
    }

    if (!response.body) {
      clocks.stop();
      throw new Error(`[LlmGatewayService] upstream returned no body (status ${response.status})`);
    }
    const upstreamBody = response.body;
    clocks.onExpire = () => {
      if (!upstreamBody.locked) upstreamBody.cancel(clocks.error).catch(() => undefined);
    };

    const state: StreamState = {
      usage: null,
      generationId: generationIdFrom(response.headers.get('x-generation-id')),
    };
    return {
      events: streamSseEvents(upstreamBody, args.provider, state, clocks),
      usage: () => state.usage,
      status: response.status,
      generationId: () => state.generationId,
    };
  }
}

/**
 * Walk an SSE stream once, yielding one complete event block at a time with
 * the assistant text it carries. Provider-specific event shapes:
 *
 *   Anthropic:
 *     - `event: content_block_delta\ndata: {"delta":{"type":"text_delta","text":"..."}}` — text chunks
 *     - `event: message_delta\ndata: {"usage":{...}}` — final usage
 *   OpenAI / OpenRouter:
 *     - `data: {"choices":[{"delta":{"content":"..."}}]}` — text chunks
 *     - penultimate `data: {...,"usage":{...}}` before `data: [DONE]` — usage
 *       (requires stream_options.include_usage=true; null otherwise)
 *
 * A block is held until its separator arrives, because a caller cannot decide
 * whether to forward bytes whose text it has not seen. The separator is
 * whichever of `\n\n` or `\r\n\r\n` appears first: the old parser looked only
 * for `\n\n`, so a CRLF provider silently accumulated its whole response into
 * one final flush and never extracted a single text delta.
 *
 * `usage` is written through the shared state object rather than returned, so
 * the caller can read it after exhausting the generator without a second
 * promise to await.
 */
interface StreamState {
  usage: LlmUsage | null;
  /** Anthropic's usage across the stream: `message_start` carries the input and cache tokens, `message_delta` the output. */
  anthropicUsage?: Record<string, unknown>;
  generationId: string | null;
}

type ChunkRead = Awaited<ReturnType<ReadableStreamDefaultReader<Uint8Array>['read']>>;

async function* streamSseEvents(
  stream: ReadableStream<Uint8Array>,
  provider: LlmProvider,
  state: StreamState,
  clocks: StreamClocks | null = null,
): AsyncGenerator<LlmStreamEvent> {
  const reader = stream.getReader();
  let finished = false;
  let firstRead = true;
  /**
   * The next chunk, or the timeout error when a clock runs out first. The time without a byte starts when a read
   * starts, so the time the caller spends on a block (its scan, its write) is never counted as the provider's silence;
   * the first read runs on the first-byte clock.
   */
  async function nextChunk(): Promise<ChunkRead> {
    if (!clocks) return reader.read();
    if (clocks.error) throw clocks.error;
    if (!firstRead) clocks.chunk();
    firstRead = false;
    return Promise.race([reader.read(), clocks.expired]);
  }
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  const config = LLM_PROVIDERS[provider];
  let buffer = '';

  /** Earliest event separator in `buffer`, or null when none is complete yet. */
  function nextSeparator(): { at: number; len: number } | null {
    const lf = buffer.indexOf('\n\n');
    const crlf = buffer.indexOf('\r\n\r\n');
    if (lf === -1 && crlf === -1) return null;
    if (crlf !== -1 && (lf === -1 || crlf < lf)) return { at: crlf, len: 4 };
    return { at: lf, len: 2 };
  }

  /** Assistant text carried by one event block; also harvests usage. */
  function textOf(block: string): string {
    let text = '';
    for (const line of block.split('\n')) {
      const trimmed = line.endsWith('\r') ? line.slice(0, -1) : line;
      if (!trimmed.startsWith('data: ')) continue;
      const payload = trimmed.slice(6).trim();
      if (payload === '[DONE]' || payload === '') continue;
      try {
        const parsed = JSON.parse(payload) as Record<string, unknown>;
        if (state.generationId === null) state.generationId = generationIdFrom(parsed.id);
        if (provider === 'anthropic') {
          // The input and cache tokens arrive in `message_start` (under `message`), the output in `message_delta`: the two are
          // read together, the later figure of a field winning (the counts are cumulative).
          const seen = [(parsed.message as { usage?: unknown } | undefined)?.usage, parsed.usage];
          for (const part of seen) {
            if (part && typeof part === 'object') state.anthropicUsage = { ...state.anthropicUsage, ...(part as Record<string, unknown>) };
          }
          if (state.anthropicUsage) state.usage = anthropicLlmUsage(state.anthropicUsage) ?? state.usage;
        } else if (parsed.usage) {
          const candidate = config.extractUsage(parsed);
          if (candidate) state.usage = candidate;
        }
        if (provider === 'anthropic') {
          const delta = (parsed as { delta?: { type?: string; text?: string } }).delta;
          if (delta?.type === 'text_delta' && typeof delta.text === 'string') text += delta.text;
        } else {
          // openai + openrouter share the chat-completion shape
          const choices = (parsed as { choices?: Array<{ delta?: { content?: unknown } }> }).choices;
          if (Array.isArray(choices)) {
            for (const ch of choices) {
              const content = ch.delta?.content;
              if (typeof content === 'string') text += content;
            }
          }
        }
      } catch {
        // ignore non-JSON data lines (e.g. partial chunks at boundaries)
      }
    }
    return text;
  }

  try {
    while (true) {
      let read: ChunkRead;
      try {
        read = await nextChunk();
      } catch (error) {
        // A clock that ran out may reach the read as the fetch's own abort first: the caller gets the timeout.
        throw clocks?.error ?? error;
      }
      const { done, value } = read;
      if (done) {
        finished = true;
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      let sep = nextSeparator();
      while (sep) {
        const block = buffer.slice(0, sep.at + sep.len);
        buffer = buffer.slice(sep.at + sep.len);
        yield { bytes: encoder.encode(block), text: textOf(block) };
        sep = nextSeparator();
      }
    }
    // Trailing bytes with no separator: a provider that ends without a final
    // blank line, or an error body that is not SSE at all. Forward it, having
    // read it, rather than dropping it.
    buffer += decoder.decode();
    if (buffer.length > 0) {
      yield { bytes: encoder.encode(buffer), text: textOf(buffer) };
    }
  } finally {
    clocks?.stop();
    // A caller that stopped early (it broke out, or a clock ran out) leaves the provider still sending: the upstream
    // read is cancelled, so the connection closes and the provider stops generating.
    if (!finished) await reader.cancel(clocks?.error ?? undefined).catch(() => undefined);
    try {
      reader.releaseLock();
    } catch {
      // A read still pending when the call was cut off settles by itself.
    }
  }
}

/**
 * The text of one message's content: a string, or the text blocks of a block
 * list. An Anthropic `tool_result` block carries its output as a string or as
 * nested blocks; both are followed. Images and other blocks carry no text.
 */
/** Whether a Responses `input` item is a user's turn: a message (typed or not) whose role is `user`. */
function isUserMessage(item: Record<string, unknown>): boolean {
  return (item?.type === 'message' || item?.type === undefined) && item?.role === 'user';
}

/**
 * The text a Responses item carries back from a tool, into `into`: any `*_call_output` item's `output` (a string, content
 * parts, or a shell call's list of `{ stdout, stderr }`), an `mcp_call`'s `output`, a `file_search_call`'s `results[].text`
 * and a `code_interpreter_call`'s `outputs[].logs`. A computer call's screenshot carries no text.
 */
function collectResponsesItemOutput(item: Record<string, unknown>, into: string[]): void {
  const type = typeof item.type === 'string' ? item.type : '';
  if (type.endsWith('_call_output')) {
    collectToolOutput(item.output, into);
    return;
  }
  if (type === 'mcp_call') {
    if (typeof item.output === 'string' && item.output !== '') into.push(item.output);
    return;
  }
  if (type === 'file_search_call' && Array.isArray(item.results)) {
    for (const result of item.results as Array<Record<string, unknown>>) if (typeof result?.text === 'string' && result.text !== '') into.push(result.text);
    return;
  }
  if (type === 'code_interpreter_call' && Array.isArray(item.outputs)) {
    for (const output of item.outputs as Array<Record<string, unknown>>) if (typeof output?.logs === 'string' && output.logs !== '') into.push(output.logs);
  }
}

/** A tool's output: what `collectText` reads, and a shell call's `{ stdout, stderr }` entries. */
function collectToolOutput(output: unknown, into: string[]): void {
  if (Array.isArray(output)) {
    for (const entry of output as Array<Record<string, unknown>>) {
      for (const field of ['stdout', 'stderr'] as const) if (typeof entry?.[field] === 'string' && entry[field] !== '') into.push(entry[field] as string);
    }
  }
  collectText(output, into);
}

/**
 * The tool output of the new turn of a Responses `input` list, into `into`: every item after the last user message that
 * carries a tool's output back (`collectResponsesItemOutput`). With no user message, the whole list. Answers how many items
 * carried tool output.
 */
function collectResponsesToolOutput(items: Array<Record<string, unknown>>, into: string[]): number {
  let lastUser = -1;
  for (let i = items.length - 1; i >= 0; i--) {
    if (items[i] && typeof items[i] === 'object' && isUserMessage(items[i]!)) {
      lastUser = i;
      break;
    }
  }
  let count = 0;
  for (let i = lastUser + 1; i < items.length; i++) {
    const item = items[i];
    if (!item || typeof item !== 'object') continue;
    const before = into.length;
    collectResponsesItemOutput(item, into);
    if (into.length > before) count++;
  }
  return count;
}

function collectText(content: unknown, into: string[], depth = 0): void {
  if (typeof content === 'string') {
    into.push(content);
    return;
  }
  if (!Array.isArray(content) || depth > 4) return;
  for (const block of content as Array<Record<string, unknown>>) {
    if ((block?.type === 'text' || block?.type === 'input_text' || block?.type === 'output_text') && typeof block.text === 'string') into.push(block.text);
    else if (block?.type === 'tool_result') collectText(block.content, into, depth + 1);
  }
}
