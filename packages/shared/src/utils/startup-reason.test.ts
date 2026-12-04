import { describe, expect, it } from 'vitest';
import { STARTUP_CONFIG_SETTINGS, STARTUP_REASON_CODES, StartupReasonError, startupReason } from './index.js';

describe('the reason a start failed', () => {
  it('is the error\'s own code, found through its causes', () => {
    expect(startupReason(new StartupReasonError('kms_unavailable', 'x'))).toBe('kms_unavailable');
    expect(startupReason(new Error('outer', { cause: new StartupReasonError('redis_unreachable', 'x') }))).toBe('redis_unreachable');
    expect(startupReason(new StartupReasonError({ configInvalid: 'DATABASE_URL' }, 'x'))).toBe('config_invalid:DATABASE_URL');
  });

  it('is unknown for anything else, and for a setting that is not on the list', () => {
    expect(startupReason(new Error('postgres://u:p@h/db'))).toBe('unknown');
    expect(startupReason('text')).toBe('unknown');
    expect(startupReason(new StartupReasonError({ configInvalid: 'a name with a secret in it' }, 'x'))).toBe('unknown');
    expect(startupReason(new StartupReasonError({ configInvalid: 'SOME_OTHER_SETTING' }, 'x'))).toBe('unknown');
  });

  it('never carries the message', () => {
    expect(startupReason(new StartupReasonError('database_unreachable', 'the driver said: password hunter2 for host 10.0.0.1'))).toBe('database_unreachable');
  });

  it('has closed lists', () => {
    expect([...STARTUP_REASON_CODES]).toEqual([
      'database_unreachable',
      'redis_unreachable',
      'kms_unavailable',
      'signing_key_missing',
      'audit_bucket_missing',
      'unknown',
    ]);
    expect(STARTUP_CONFIG_SETTINGS).toContain('DATABASE_URL');
  });
});
