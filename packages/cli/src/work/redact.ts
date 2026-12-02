/** Takes anything shaped like a credential out of text before it leaves the machine. Pattern redaction misses some secrets; tool output is never sent, which is where most appear. */

export const REDACTED = '[redacted]';

const PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g;

/** Shapes that are a credential whole. */
const WHOLE_SHAPES: RegExp[] = [
  /\bsk-[A-Za-z0-9_-]{16,}/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}/g,
  /\bwhsec_[A-Za-z0-9]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g,
  /([?&](?:token|code|key|secret|signature|access_token|api_key)=)[^&\s"'<>]{8,}/gi,
  /\b[A-Fa-f0-9]{48,}\b/g,
];

const BEARER = /\bBearer\s+([A-Za-z0-9._~+/-]{16,}=*)/gi;
const CONNECTION = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi;
const ASSIGNMENT =
  /\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z0-9_-]*)(["']?\s*[:=]\s*["']?)([^\s"'`,;&)}\]]{4,})/gi;
/** The words that make a variable's name a secret's. The judge keeps such variables out of a check's environment; this is the name part of `ASSIGNMENT` above. */
export const SECRET_NAME = /(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)/i;
const LONG_BASE64 = /[A-Za-z0-9+/]{64,}={0,2}/g;
const NOT_A_VALUE = /^(?:true|false|null|none|undefined|string|required|optional|\[redacted\]?)$/i;

/** True for a long run that is a file path, not a key. */
function looksLikePath(run: string): boolean {
  return run.split('/').length > 3 && !run.includes('+') && run.replace(/[^0-9]/g, '').length < 6;
}

export function redact(text: string): string {
  let out = String(text ?? '');
  out = out.replace(PRIVATE_KEY, REDACTED);
  out = out.replace(CONNECTION, (_m, scheme: string) => `${scheme}${REDACTED}@`);
  for (const pattern of WHOLE_SHAPES) {
    out = out.replace(pattern, (match: string, prefix?: unknown) =>
      typeof prefix === 'string' && match.startsWith(prefix) ? `${prefix}${REDACTED}` : REDACTED,
    );
  }
  out = out.replace(BEARER, (match: string, token: string) =>
    /\d/.test(token) || token.length >= 24 ? `Bearer ${REDACTED}` : match,
  );
  out = out.replace(ASSIGNMENT, (match: string, name: string, separator: string, value: string) =>
    NOT_A_VALUE.test(value) ? match : `${name}${separator}${REDACTED}`,
  );
  out = out.replace(LONG_BASE64, (match: string) => (looksLikePath(match) ? match : REDACTED));
  return out;
}
