import { describe, expect, it } from 'vitest';
import { ZodError } from 'zod';
import { ServiceUnavailableError, StackError } from '@stack/shared';
import { isExpectedApiError } from './expected-error.js';

describe('isExpectedApiError', () => {
  it('is true for STACK\'s own refusals, a 503 for its own capacity included', () => {
    expect(isExpectedApiError(new StackError('refused', 'REFUSED', 403))).toBe(true);
    expect(isExpectedApiError(new ServiceUnavailableError())).toBe(true);
  });

  it('is true for validation, rate limit and Fastify parser errors', () => {
    expect(isExpectedApiError(new ZodError([]))).toBe(true);
    expect(isExpectedApiError(Object.assign(new Error('Rate limit exceeded'), { statusCode: 429 }))).toBe(true);
    expect(isExpectedApiError(Object.assign(new Error('bad'), { validation: [{}] }))).toBe(true);
    expect(isExpectedApiError(Object.assign(new Error('too big'), { code: 'FST_ERR_CTP_BODY_TOO_LARGE' }))).toBe(true);
  });

  it('is false for a genuine fault', () => {
    expect(isExpectedApiError(new Error('boom'))).toBe(false);
    expect(isExpectedApiError(Object.assign(new Error('boom'), { statusCode: 500 }))).toBe(false);
    expect(isExpectedApiError(new TypeError('x is undefined'))).toBe(false);
    expect(isExpectedApiError(undefined)).toBe(false);
    expect(isExpectedApiError('a string')).toBe(false);
  });
});
