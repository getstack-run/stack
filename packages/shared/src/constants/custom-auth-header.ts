// How a custom service's credential is sent: the header name and a value pattern the owner gives when connecting it,
// such as `Authorization` and `Key {{api_key}}`. Without one a custom service's key goes as `Authorization: Bearer`.
// The format is kept inside the connection's encrypted credential under the two reserved field names below, so it
// travels with the key and needs no column of its own.

/** Reserved credential field holding the header name. */
export const CUSTOM_AUTH_HEADER_NAME_FIELD = '__stack_auth_header_name';
/** Reserved credential field holding the value pattern. */
export const CUSTOM_AUTH_HEADER_VALUE_FIELD = '__stack_auth_header_value';

const RESERVED_PREFIX = '__stack_';

/** An HTTP header name (RFC 9110 token), at most 64 characters. */
const HEADER_TOKEN = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
const PLACEHOLDER = /\{\{(\w+)\}\}/g;
export const CUSTOM_AUTH_HEADER_VALUE_MAX = 512;

/** Headers a credential may never be put in: the request's framing, the hop, STACK's own and the egress signature. */
const REFUSED_HEADER_NAMES = new Set([
  'host',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'expect',
  'x-passport-token',
  'signature',
  'signature-input',
  'signature-agent',
]);
const REFUSED_HEADER_PREFIXES = ['content-', 'proxy-', 'x-stack-', 'x-forwarded-', 'fly-'];

export function isReservedCredentialField(name: string): boolean {
  return name.startsWith(RESERVED_PREFIX);
}

/** Why a header name cannot carry a credential, or null when it can. */
export function customAuthHeaderNameProblem(name: string): string | null {
  if (!HEADER_TOKEN.test(name)) return 'must be a header name: letters, digits and - only, at most 64 characters';
  const lower = name.toLowerCase();
  if (REFUSED_HEADER_NAMES.has(lower) || REFUSED_HEADER_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
    return `"${name}" cannot carry a credential`;
  }
  return null;
}

/** The credential fields a value pattern names, in order. */
export function customAuthHeaderPlaceholders(value: string): string[] {
  return [...value.matchAll(PLACEHOLDER)].map((match) => match[1]!);
}

/** Why a value pattern cannot be used, or null when it can. */
export function customAuthHeaderValueProblem(value: string): string | null {
  if (value.length === 0 || value.length > CUSTOM_AUTH_HEADER_VALUE_MAX) {
    return `must be 1 to ${CUSTOM_AUTH_HEADER_VALUE_MAX} characters`;
  }
  if (/[\r\n\0]/.test(value)) return 'must be one line';
  const names = customAuthHeaderPlaceholders(value);
  if (names.length === 0) return 'must name a credential field, for example Key {{api_key}}';
  if (names.some(isReservedCredentialField)) return 'cannot name a field STACK reserves';
  return null;
}

/**
 * The header a stored credential asks for, or null when it asks for none. Throws when the stored format is unusable,
 * so a connection whose format cannot be honoured sends nothing rather than the key in another shape.
 */
export function customAuthHeaderFromFields(fields: Record<string, string>): Record<string, string> | null {
  const name = fields[CUSTOM_AUTH_HEADER_NAME_FIELD];
  const pattern = fields[CUSTOM_AUTH_HEADER_VALUE_FIELD];
  if (name === undefined && pattern === undefined) return null;
  if (typeof name !== 'string' || typeof pattern !== 'string') {
    throw new Error('custom auth header: stored format is incomplete');
  }
  if (customAuthHeaderNameProblem(name) || customAuthHeaderValueProblem(pattern)) {
    throw new Error('custom auth header: stored format is not valid');
  }
  const value = pattern.replace(PLACEHOLDER, (_, key: string) => {
    const field = fields[key];
    if (typeof field !== 'string' || field === '') throw new Error(`custom auth header: field ${key} is empty`);
    return field;
  });
  if (/[\r\n\0]/.test(value)) throw new Error('custom auth header: the credential holds a line break');
  return { [name.toLowerCase()]: value };
}
