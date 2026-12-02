import { createHash } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { directoryClientKindOf, type DirectoryClientKind } from '@stack/mcp-server';

/**
 * One structured line per request on the connector directory path (`/directory`), so a directory's failing tool scan can be read
 * from the process log: what was asked, by which kind of client, how it ended and how big and slow it was.
 *
 * What a line holds, and never more: the time, the HTTP method and status, the JSON-RPC methods of the body and the name of a
 * called tool, the kind of directory client and the host of its OAuth client id, a short hash of the session id, the JSON-RPC
 * error code when the answer is one, the bytes written, the duration, the number of tools a `tools/list` answered, and, for a 401,
 * the first characters of the user agent. It never holds a tool's arguments, a body, a token, an address or any header but the
 * user agent of a refused request. Nothing here waits: the line is built when the response has ended, off the answer's path, and
 * only a `tools/list` answer is kept in memory to count its tools.
 */

/** The user agent of a refused request is cut to this many characters. */
export const USER_AGENT_CHARS = 80;
/** The longest head of an answer kept to read a JSON-RPC error code from it. */
const ERROR_HEAD_BYTES = 8 * 1024;
/** The longest `tools/list` answer kept to count its tools; a longer one is counted as unknown. */
const LIST_ANSWER_BYTES = 4 * 1024 * 1024;
/** Lines of refused requests allowed per window; scanners and probes cannot flood the log. */
const REFUSED_LINES_PER_WINDOW = 30;
const REFUSED_WINDOW_MS = 10_000;
const MAX_METHODS = 5;
const METHOD_SHAPE = /^[A-Za-z0-9_./-]{1,64}$/;
const TOOL_SHAPE = /^[A-Za-z0-9_-]{1,64}$/;

export interface RequestLogSink {
  info?: (line: string) => void;
  warn?: (line: string) => void;
  error: (line: string) => void;
}

/** The fields of one line, in the order they are written. */
export interface RequestLogLine {
  time: string;
  http: string;
  status: number;
  rpc: string[] | null;
  tool: string | null;
  client: DirectoryClientKind | 'none';
  client_host: string | null;
  session: string | null;
  rpc_error: number | null;
  bytes: number;
  ms: number;
  tools?: number | null;
  user_agent?: string;
  suppressed?: number;
}

/** The first characters of a user agent, with anything that is not printable ASCII dropped, so one line stays one line. */
export function cleanUserAgent(value: unknown): string {
  const first = Array.isArray(value) ? value[0] : value;
  if (typeof first !== 'string') return '';
  return first.replace(/[^\x20-\x7e]/g, '').slice(0, USER_AGENT_CHARS);
}

/** The host of an OAuth client id that is an https URL (a client metadata document), else null: a registered id names no host. */
export function clientHostOf(clientId: string | undefined): string | null {
  if (!clientId) return null;
  try {
    const url = new URL(clientId);
    return url.protocol === 'https:' ? url.host.slice(0, 120) : null;
  } catch {
    return null;
  }
}

/** A short digest of a session id: enough to follow one session across lines, never the id a request could be sent with. */
export function sessionHashOf(sessionId: string | undefined): string | null {
  if (!sessionId) return null;
  return createHash('sha256').update(sessionId).digest('hex').slice(0, 12);
}

/** The JSON-RPC methods of a body and the tool a `tools/call` names. Parameters and arguments are never read beyond the tool's name. */
export function rpcSummaryOf(body: unknown): { methods: string[] | null; tool: string | null } {
  const messages = Array.isArray(body) ? body : [body];
  const methods: string[] = [];
  let tool: string | null = null;
  for (const message of messages) {
    if (!message || typeof message !== 'object') continue;
    const { method, params } = message as { method?: unknown; params?: { name?: unknown } };
    if (typeof method !== 'string') continue;
    const shown = METHOD_SHAPE.test(method) ? method : 'invalid';
    if (!methods.includes(shown) && methods.length < MAX_METHODS) methods.push(shown);
    if (method === 'tools/call' && tool === null) {
      const name = params && typeof params === 'object' ? params.name : undefined;
      tool = typeof name === 'string' && TOOL_SHAPE.test(name) ? name : 'invalid';
    }
  }
  return { methods: methods.length > 0 ? methods : null, tool };
}

/** The JSON-RPC messages an answer holds, read from a JSON body or from the `data:` lines of an event stream. */
function messagesOfAnswer(text: string): unknown[] {
  const trimmed = text.trimStart();
  const parse = (value: string): unknown[] => {
    try {
      const parsed: unknown = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      return [];
    }
  };
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return parse(trimmed);
  return trimmed.split(/\r?\n/).filter((line) => line.startsWith('data:')).flatMap((line) => parse(line.slice(5).trim()));
}

/** The JSON-RPC error code of an answer that is one, else null. */
export function rpcErrorCodeOf(text: string): number | null {
  for (const message of messagesOfAnswer(text)) {
    const error = message && typeof message === 'object' ? (message as { error?: { code?: unknown } }).error : undefined;
    if (error && typeof error.code === 'number') return error.code;
  }
  return null;
}

/** The number of tools a `tools/list` answer lists, else null. */
export function listedToolCountOf(text: string): number | null {
  for (const message of messagesOfAnswer(text)) {
    const tools = message && typeof message === 'object' ? (message as { result?: { tools?: unknown } }).result?.tools : undefined;
    if (Array.isArray(tools)) return tools.length;
  }
  return null;
}

export interface DirectoryRequestLog {
  /** The body of the request, once it is read. */
  body(parsed: unknown): void;
  /** The session the request is on (the header's, or the one an `initialize` was given). */
  session(sessionId: string | undefined): void;
  /** The OAuth client id of the bearer, once the API has answered for it. */
  client(oauthClientId: string | undefined): void;
}

/** A log that writes nothing, for a request that is not on the directory path. */
export const NO_REQUEST_LOG: DirectoryRequestLog = { body: () => undefined, session: () => undefined, client: () => undefined };

export function createDirectoryRequestLogger(settings: { logger: RequestLogSink; now: () => number }): (req: IncomingMessage, res: ServerResponse) => DirectoryRequestLog {
  const { logger, now } = settings;
  let windowStart = 0;
  let refusedInWindow = 0;
  let suppressed = 0;

  /** Whether a refused request's line is written now; the count of those dropped goes on the next line that is. */
  const admitRefused = (): number | null => {
    const at = now();
    if (at - windowStart >= REFUSED_WINDOW_MS) {
      windowStart = at;
      refusedInWindow = 0;
    }
    if (refusedInWindow >= REFUSED_LINES_PER_WINDOW) {
      suppressed += 1;
      return null;
    }
    refusedInWindow += 1;
    const dropped = suppressed;
    suppressed = 0;
    return dropped;
  };

  return (req, res) => {
    const startedAt = now();
    let methods: string[] | null = null;
    let tool: string | null = null;
    let listing = false;
    let clientId: string | undefined;
    let identified = false;
    let sessionId: string | undefined;
    let bytes = 0;
    const head: Buffer[] = [];
    let headBytes = 0;
    const listed: Buffer[] = [];
    let listedBytes = 0;
    let listedTooLong = false;

    const take = (chunk: unknown, encoding: unknown): void => {
      if (chunk === undefined || chunk === null || typeof chunk === 'function') return;
      // Counted without copying; a copy is made only of the small head kept for an error code and of a `tools/list` answer.
      const piece = typeof chunk === 'string'
        ? Buffer.from(chunk, typeof encoding === 'string' ? encoding as BufferEncoding : 'utf8')
        : Buffer.isBuffer(chunk) ? chunk : Buffer.from((chunk as Uint8Array).buffer, (chunk as Uint8Array).byteOffset, (chunk as Uint8Array).byteLength);
      bytes += piece.length;
      if (headBytes < ERROR_HEAD_BYTES) {
        const part = Buffer.from(piece.subarray(0, ERROR_HEAD_BYTES - headBytes));
        head.push(part);
        headBytes += part.length;
      }
      if (listing && !listedTooLong) {
        listedBytes += piece.length;
        if (listedBytes > LIST_ANSWER_BYTES) {
          listedTooLong = true;
          listed.length = 0;
        } else {
          listed.push(Buffer.from(piece));
        }
      }
    };

    // Count what is written, on the way past. Installed before the response limits wrap these, so it sees what they let through.
    const write = res.write.bind(res) as (...args: unknown[]) => boolean;
    const end = res.end.bind(res) as (...args: unknown[]) => ServerResponse;
    res.write = ((chunk: unknown, encoding?: unknown, callback?: unknown) => {
      take(chunk, encoding);
      return write(chunk, encoding, callback);
    }) as typeof res.write;
    res.end = ((chunk?: unknown, encoding?: unknown, callback?: unknown) => {
      take(chunk, encoding);
      return end(chunk, encoding, callback);
    }) as typeof res.end;

    let written = false;
    const emit = (): void => {
      if (written) return;
      written = true;
      const status = res.statusCode;
      const refused = status === 401;
      let dropped: number | null = 0;
      if (refused) dropped = admitRefused();
      if (dropped === null) return;
      let rpcError: number | null = null;
      if (headBytes > 0 && status < 600) {
        const text = Buffer.concat(head).toString('utf8');
        // A whole answer within the head is parsed; a longer one is a result, never a protocol error.
        if (headBytes === bytes) rpcError = rpcErrorCodeOf(text);
      }
      const line: RequestLogLine = {
        time: new Date(now()).toISOString(),
        http: req.method ?? 'UNKNOWN',
        status,
        rpc: methods,
        tool,
        client: identified ? directoryClientKindOf(clientId) : 'none',
        client_host: clientHostOf(clientId),
        session: sessionHashOf(sessionId),
        rpc_error: rpcError,
        bytes,
        ms: Math.max(0, now() - startedAt),
        ...(listing ? { tools: listedTooLong ? null : listedToolCountOf(Buffer.concat(listed).toString('utf8')) } : {}),
        ...(refused ? { user_agent: cleanUserAgent(req.headers['user-agent']) } : {}),
        ...(dropped > 0 ? { suppressed: dropped } : {}),
      };
      const text = `MCP directory request ${JSON.stringify(line)}`;
      if (logger.info) logger.info(text);
      else if (logger.warn) logger.warn(text);
      else logger.error(text);
    };
    res.once('finish', emit);
    res.once('close', emit);

    return {
      body(parsed) {
        const summary = rpcSummaryOf(parsed);
        methods = summary.methods;
        tool = summary.tool;
        listing = summary.methods?.includes('tools/list') ?? false;
      },
      session(id) {
        if (id) sessionId = id;
      },
      client(oauthClientId) {
        identified = true;
        clientId = oauthClientId;
      },
    };
  };
}
