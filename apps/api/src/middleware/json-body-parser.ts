import type { FastifyRequest } from 'fastify';
import { InvalidJsonError } from '@stack/shared';

/** A `\u` escape of a surrogate half, or of NUL: the only ways a JSON text carries text that cannot be stored as it is. */
const ODD_ESCAPE = /\\u(?:d[89a-f][0-9a-f]{2}|0000)/i;

/** A high surrogate with no low one after it, or a low one with no high one before it. */
const UNPAIRED_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

interface Unstorable { kind: 'unpaired_surrogate' | 'nul'; field: string }

/** The first string in a parsed value (a key included) that is not well-formed text, or holds a NUL, and the field it is in; else null. */
function unstorableText(value: unknown, field = 'the body'): Unstorable | null {
  if (typeof value === 'string') {
    if (UNPAIRED_SURROGATE.test(value)) return { kind: 'unpaired_surrogate', field };
    return value.includes('\u0000') ? { kind: 'nul', field } : null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = unstorableText(item, field);
      if (found) return found;
    }
    return null;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      const found = unstorableText(key, '(a field name)') ?? unstorableText(item, key.slice(0, 40).replace(/[^\x20-\x7e]/g, '?'));
      if (found) return found;
    }
  }
  return null;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true });

/**
 * The routes that hand the client's body on to a provider: the credential proxy and the model gateway (OpenRouter,
 * Anthropic, OpenAI). They store no text of their own from it, so a surrogate or NUL escape in it is the client's to
 * send and the provider's to judge: the escape text is forwarded exactly as it came (`request.rawBody` is the sent text
 * and is what the OpenRouter route sends), never refused here. Bytes that are not UTF-8 are refused on every route.
 */
function forwardsBodyToProvider(request: FastifyRequest): boolean {
  const path = (request.url ?? '').split('?')[0] ?? '';
  return path === '/v1/proxy' || path.startsWith('/v1/llm/');
}

/**
 * The parser of every `application/json` body. It keeps the exact text beside the parsed value (`request.rawBody`):
 * webhook providers sign the bytes they sent, so the signature is checked over the text and never over a
 * re-serialisation. An empty body is `{}`. A body that is not JSON is the API's own 400 `INVALID_JSON`, in the error
 * envelope, never the 500 an unclassified parser error would be.
 *
 * Text is stored as it was sent or refused, never changed: a body that is not well-formed UTF-8, a string with an
 * unpaired surrogate (`\ud800`) and a string with a NUL (`\u0000`, which no text column can hold) are a 400 that says so,
 * where they were stored as U+FFFD or failed later as a 500.
 */
export function jsonBodyParser(
  request: FastifyRequest,
  body: string | Buffer,
  done: (error: Error | null, value?: unknown) => void,
): void {
  let text: string;
  if (typeof body === 'string') {
    text = body;
  } else {
    try {
      text = UTF8.decode(body);
    } catch {
      done(new InvalidJsonError('Request body is not well-formed UTF-8. Send the text as UTF-8.'), undefined);
      return;
    }
  }
  (request as unknown as { rawBody?: string }).rawBody = text;
  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : {};
  } catch {
    done(new InvalidJsonError(), undefined);
    return;
  }
  // Only a text that carries such an escape (or a raw surrogate replaced earlier) can hold one: the common body is not walked.
  if (ODD_ESCAPE.test(text) && !forwardsBodyToProvider(request)) {
    const found = unstorableText(parsed);
    if (found?.kind === 'unpaired_surrogate') {
      done(new InvalidJsonError(`The field ${found.field} has text with an unpaired surrogate (a lone \\ud800 to \\udfff escape). Send well-formed Unicode.`), undefined);
      return;
    }
    if (found?.kind === 'nul') {
      done(new InvalidJsonError(`The field ${found.field} has a NUL character (\\u0000), which cannot be stored. Remove it.`), undefined);
      return;
    }
  }
  done(null, parsed);
}
