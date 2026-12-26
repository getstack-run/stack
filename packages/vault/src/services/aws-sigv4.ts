// AWS Signature Version 4, for the model gateway's calls to Amazon Bedrock on the customer's own key.
//
// The customer's access key never leaves STACK: the gateway signs each request with it (an Authorization header that
// proves the key without carrying the secret) and sends only the signature. Written to AWS's published algorithm
// (docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html) with node:crypto, so the gateway
// needs no AWS SDK. Its output is held equal to @smithy/signature-v4's by test vectors that library produced
// (aws-sigv4.test.ts).
//
// Only what Bedrock's runtime needs: a request with a JSON body, no query string, a path whose segments are encoded once
// by the caller and once more here (every AWS service but S3 signs the path encoded twice).

import { createHash, createHmac } from 'node:crypto';

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  /** Present for temporary credentials only. */
  sessionToken?: string;
}

export interface SignAwsRequestInput {
  method: string;
  /** The whole address; its query must be empty. */
  url: string;
  /** Headers to sign and send; `host` and the `x-amz-*` ones are added here. Names are taken lower-cased. */
  headers: Record<string, string>;
  body: string;
  region: string;
  service: string;
  credentials: AwsCredentials;
  /** The signing time; now by default. */
  now?: Date;
}

const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;
const REGION = /^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/;

const sha256Hex = (data: string): string => createHash('sha256').update(data, 'utf8').digest('hex');
const hmac = (key: Buffer | string, data: string): Buffer => createHmac('sha256', key).update(data, 'utf8').digest();

/** AWS's URI encoding: every byte but the unreserved characters as %XX, upper-case hex. */
export function awsUriEncode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/** `20261222T103136Z`, the form of x-amz-date. */
function amzDate(now: Date): string {
  return now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

/** The headers to send: the caller's, `host`, `x-amz-date`, `x-amz-security-token` when there is one, and `authorization`. */
export function signAwsRequest(input: SignAwsRequestInput): Record<string, string> {
  const { credentials } = input;
  if (!ACCESS_KEY_ID.test(credentials.accessKeyId) || credentials.secretAccessKey.length < 16) {
    throw new Error('The AWS access key is not an access key id and secret access key');
  }
  if (!REGION.test(input.region)) throw new Error('The AWS region is not a region name');
  const url = new URL(input.url);
  if (url.search !== '' || url.hash !== '') throw new Error('A signed AWS request here has no query string');
  const now = input.now ?? new Date();
  const date = amzDate(now);
  const day = date.slice(0, 8);

  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(input.headers)) headers[name.toLowerCase()] = value;
  headers['host'] = url.host;
  headers['x-amz-date'] = date;
  if (credentials.sessionToken) headers['x-amz-security-token'] = credentials.sessionToken;
  delete headers['authorization'];

  const names = Object.keys(headers).sort();
  const canonicalHeaders = names.map((name) => `${name}:${headers[name]!.trim().replace(/\s+/g, ' ')}\n`).join('');
  const signedHeaders = names.join(';');
  // The path as sent is already encoded once; every service but S3 signs it encoded again, segment by segment.
  const canonicalUri = url.pathname.split('/').map(awsUriEncode).join('/');
  const canonicalRequest = [
    input.method.toUpperCase(),
    canonicalUri,
    '',
    canonicalHeaders,
    signedHeaders,
    sha256Hex(input.body),
  ].join('\n');

  const scope = `${day}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', date, scope, sha256Hex(canonicalRequest)].join('\n');
  const key = hmac(hmac(hmac(hmac(`AWS4${credentials.secretAccessKey}`, day), input.region), input.service), 'aws4_request');
  const signature = createHmac('sha256', key).update(stringToSign, 'utf8').digest('hex');
  headers['authorization'] =
    `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return headers;
}

/**
 * The access key of a Bedrock connection's credential (the JSON of its template's fields), or null when it is not one.
 * Never echoed: a caller that gets null says the key is malformed and nothing else.
 */
export function readAwsCredentials(credential: string): AwsCredentials | null {
  let fields: unknown;
  try {
    fields = JSON.parse(credential);
  } catch {
    return null;
  }
  if (!fields || typeof fields !== 'object' || Array.isArray(fields)) return null;
  const f = fields as Record<string, unknown>;
  const accessKeyId = typeof f['access_key_id'] === 'string' ? f['access_key_id'].trim() : '';
  const secretAccessKey = typeof f['secret_access_key'] === 'string' ? f['secret_access_key'].trim() : '';
  if (!ACCESS_KEY_ID.test(accessKeyId) || secretAccessKey.length < 16) return null;
  return { accessKeyId, secretAccessKey };
}
