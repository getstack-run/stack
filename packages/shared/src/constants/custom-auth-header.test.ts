import { describe, expect, it } from 'vitest';
import {
  CUSTOM_AUTH_HEADER_NAME_FIELD as NAME,
  CUSTOM_AUTH_HEADER_VALUE_FIELD as VALUE,
  customAuthHeaderFromFields,
  customAuthHeaderNameProblem,
  customAuthHeaderValueProblem,
} from './custom-auth-header.js';
import { ConnectCustomServiceInput } from '../schemas/service.js';

describe('custom auth header', () => {
  it('builds the header a stored format asks for, its name in lower case', () => {
    expect(customAuthHeaderFromFields({ api_key: 'k1', [NAME]: 'Authorization', [VALUE]: 'Key {{api_key}}' }))
      .toEqual({ authorization: 'Key k1' });
    expect(customAuthHeaderFromFields({ id: 'a', secret: 'b', [NAME]: 'X-Api-Key', [VALUE]: '{{id}}:{{secret}}' }))
      .toEqual({ 'x-api-key': 'a:b' });
  });

  it('answers null for a credential with no format', () => {
    expect(customAuthHeaderFromFields({ api_key: 'k1' })).toBeNull();
  });

  it('throws rather than send a field it does not have, or a broken format', () => {
    expect(() => customAuthHeaderFromFields({ [NAME]: 'Authorization', [VALUE]: 'Key {{api_key}}' })).toThrow();
    expect(() => customAuthHeaderFromFields({ api_key: '', [NAME]: 'Authorization', [VALUE]: 'Key {{api_key}}' })).toThrow();
    expect(() => customAuthHeaderFromFields({ api_key: 'k', [NAME]: 'Authorization' })).toThrow();
    expect(() => customAuthHeaderFromFields({ api_key: 'k', [NAME]: 'Host', [VALUE]: '{{api_key}}' })).toThrow();
    expect(() => customAuthHeaderFromFields({ api_key: 'k\r\nX-Evil: 1', [NAME]: 'Authorization', [VALUE]: 'Key {{api_key}}' })).toThrow();
  });

  it('refuses header names that are not tokens or that frame the request or belong to STACK', () => {
    expect(customAuthHeaderNameProblem('Authorization')).toBeNull();
    expect(customAuthHeaderNameProblem('X-Api-Key')).toBeNull();
    for (const bad of ['', 'Bad Name', 'a:b', 'Host', 'content-length', 'Transfer-Encoding', 'x-stack-agent', 'X-Passport-Token', 'Proxy-Authorization', 'Signature-Input', 'Cookie\r\n']) {
      expect(customAuthHeaderNameProblem(bad), bad).not.toBeNull();
    }
  });

  it('refuses value patterns that name no field, a reserved field, or span lines', () => {
    expect(customAuthHeaderValueProblem('Key {{api_key}}')).toBeNull();
    for (const bad of ['', 'Key', 'Key {{__stack_auth_header_name}}', 'Key {{api_key}}\r\nX: 1', 'x'.repeat(600) + '{{api_key}}']) {
      expect(customAuthHeaderValueProblem(bad), bad).not.toBeNull();
    }
  });

  it('is part of the custom connect input, checked there', () => {
    const base = { name: 'fal', credential: 'k', allowed_hosts: ['queue.fal.run'] };
    expect(ConnectCustomServiceInput.safeParse({ ...base, auth_header: { name: 'Authorization', value: 'Key {{api_key}}' } }).success).toBe(true);
    expect(ConnectCustomServiceInput.safeParse({ ...base, auth_header: { name: 'Host', value: '{{api_key}}' } }).success).toBe(false);
    expect(ConnectCustomServiceInput.safeParse({ ...base, auth_header: { name: 'Authorization', value: 'Key' } }).success).toBe(false);
    expect(ConnectCustomServiceInput.safeParse({ name: 'fal', auth_header: { name: 'Authorization', value: 'Key {{api_key}}' } }).success).toBe(false);
    expect(ConnectCustomServiceInput.safeParse({ ...base, credential: { [NAME]: 'Host', api_key: 'k' } }).success).toBe(false);
  });
});
