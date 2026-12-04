import { ZodError } from 'zod';
import { StackError } from '@stack/shared';

/**
 * Whether an error is one the API raises on purpose and answers with its own status: a refusal in STACK's own words
 * (every `StackError`, a 503 for STACK's own capacity included), a validation failure, a rate limit, or a Fastify
 * parser error. None of them is a bug to page anyone about: the response is the signal.
 *
 * The error handler (`middleware/error-handler.ts`) and Sentry's `beforeSend` (`start.ts`) both ask this one question, so
 * an error the handler does not report is not reported by the SDK's own capture either.
 */
export function isExpectedApiError(error: unknown): boolean {
  if (error instanceof StackError || error instanceof ZodError) return true;
  if (!error || typeof error !== 'object') return false;
  const candidate = error as { statusCode?: unknown; validation?: unknown; code?: unknown };
  return candidate.statusCode === 429
    || Boolean(candidate.validation)
    || (typeof candidate.code === 'string' && candidate.code.startsWith('FST_ERR_'));
}
