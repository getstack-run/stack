import { describe, expect, it } from 'vitest';
import { awsUriEncode, readAwsCredentials, signAwsRequest } from './aws-sigv4.js';

// The signatures below were made by AWS's own signer, @smithy/signature-v4 5.7.5 (uriEscapePath on, no payload checksum
// header, service `bedrock`), over the same requests, keys and time: this signer must give the same bytes.
const credentials = { accessKeyId: 'AKIDEXAMPLE0000000', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' };
const now = new Date('2026-12-22T10:31:36Z');

function sign(url: string, region: string, body: string, accept: string) {
  return signAwsRequest({ method: 'POST', url, headers: { accept, 'content-type': 'application/json' }, body, region, service: 'bedrock', credentials, now });
}

describe('AWS Signature Version 4', () => {
  it('signs a streamed invoke as AWS\'s signer does', () => {
    const headers = sign(
      'https://bedrock-runtime.eu-north-1.amazonaws.com/model/global.anthropic.claude-opus-5-6/invoke-with-response-stream',
      'eu-north-1',
      '{"messages":[{"role":"user","content":"hi"}],"max_tokens":16,"anthropic_version":"bedrock-2023-05-31"}',
      'application/vnd.amazon.eventstream',
    );
    expect(headers['x-amz-date']).toBe('20261222T103136Z');
    expect(headers['host']).toBe('bedrock-runtime.eu-north-1.amazonaws.com');
    expect(headers['authorization']).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE0000000/20261222/eu-north-1/bedrock/aws4_request, ' +
        'SignedHeaders=accept;content-type;host;x-amz-date, ' +
        'Signature=fe0b029a1d908158d260a216d3307c789562979e32a6f18e66c03a4a0c5cae47',
    );
  });

  it('signs a body that is not ASCII by its UTF-8 bytes', () => {
    const headers = sign('https://bedrock-runtime.eu-central-1.amazonaws.com/model/eu.anthropic.claude-haiku-5-5/invoke', 'eu-central-1', '{"a":"ö ✓"}', 'application/json');
    expect(headers['authorization']).toContain('Signature=e920ffd2c8eb0a8615641c5d3ecec5ecc9f1d6b273862c5822f57cca6837fabb');
  });

  it('encodes an encoded path once more, as AWS does for every service but S3', () => {
    const headers = sign('https://bedrock-runtime.eu-north-1.amazonaws.com/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0/invoke', 'eu-north-1', '{}', 'application/json');
    expect(headers['authorization']).toContain('Signature=b052433d889ea22b5cfa8a7ba018155858bfd76f77fb9b736d5b50b0af8b8e98');
  });

  it('adds a session token when the credentials carry one, and signs it', () => {
    const headers = signAwsRequest({
      method: 'POST', url: 'https://bedrock-runtime.eu-north-1.amazonaws.com/model/x/invoke', headers: {}, body: '{}', region: 'eu-north-1', service: 'bedrock',
      credentials: { ...credentials, sessionToken: 'token-value' }, now,
    });
    expect(headers['x-amz-security-token']).toBe('token-value');
    expect(headers['authorization']).toContain('SignedHeaders=host;x-amz-date;x-amz-security-token');
  });

  it('refuses a key, a region or a URL it cannot sign safely', () => {
    const base = { method: 'POST', headers: {}, body: '{}', service: 'bedrock', credentials, now };
    expect(() => signAwsRequest({ ...base, url: 'https://bedrock-runtime.eu-north-1.amazonaws.com/model/x/invoke?a=1', region: 'eu-north-1' })).toThrow();
    expect(() => signAwsRequest({ ...base, url: 'https://bedrock-runtime.eu-north-1.amazonaws.com/model/x/invoke', region: 'eu north' })).toThrow();
    expect(() => signAwsRequest({ ...base, url: 'https://bedrock-runtime.eu-north-1.amazonaws.com/model/x/invoke', region: 'eu-north-1', credentials: { accessKeyId: 'short', secretAccessKey: credentials.secretAccessKey } })).toThrow();
  });

  it('encodes as RFC 3986 unreserved characters only', () => {
    expect(awsUriEncode("a b/c:d~e_f.g-h*i'j")).toBe("a%20b%2Fc%3Ad~e_f.g-h%2Ai%27j");
  });
});

describe('the AWS key in a stored credential', () => {
  it('is read from its two fields', () => {
    expect(readAwsCredentials(JSON.stringify({ access_key_id: credentials.accessKeyId, secret_access_key: credentials.secretAccessKey }))).toEqual(credentials);
  });

  it('is nothing when a field is missing, empty or the credential is not JSON', () => {
    expect(readAwsCredentials('not json')).toBeNull();
    expect(readAwsCredentials(JSON.stringify({ access_key_id: credentials.accessKeyId }))).toBeNull();
    expect(readAwsCredentials(JSON.stringify({ access_key_id: '', secret_access_key: 'x' }))).toBeNull();
  });
});
