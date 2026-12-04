// The one reason a process prints when it fails to start. The log says why in a fixed word from a closed list, never the error's own
// text: that text can carry an address, a key's name or a driver's message. A place that refuses to start on purpose throws a
// `StartupReasonError`; anything else reads as `unknown`. Each app prints the reason itself (`start-failure.ts` beside its entry), one
// literal line per reason, because the console guard keeps a first argument only when it is a fixed label.

/** The reasons a start can fail, besides `config_invalid:<SETTING>`. */
export const STARTUP_REASON_CODES = [
  'database_unreachable',
  'redis_unreachable',
  'kms_unavailable',
  'signing_key_missing',
  'audit_bucket_missing',
  'unknown',
] as const;

export type StartupReasonCode = (typeof STARTUP_REASON_CODES)[number];

/** The settings a `config_invalid` reason may name. A name outside this list reads as `unknown`. */
export const STARTUP_CONFIG_SETTINGS = [
  'DATABASE_URL',
  'STACK_STAGING',
  'STAGING_SIGNIN_ALLOWLIST',
  'STACK_DEPLOYMENT',
  'STACK_SITE_URL',
  'STACK_API_BASE_URL',
  'DASHBOARD_URL',
  'STACK_MCP_BASE_URL',
] as const;

export type StartupConfigSetting = (typeof STARTUP_CONFIG_SETTINGS)[number];

export type StartupReason = StartupReasonCode | `config_invalid:${StartupConfigSetting}`;

export class StartupReasonError extends Error {
  readonly reason: StartupReason;

  constructor(reason: StartupReasonCode | { configInvalid: string }, message: string) {
    super(message);
    this.name = 'StartupReasonError';
    if (typeof reason === 'string') {
      this.reason = reason;
    } else {
      const known = (STARTUP_CONFIG_SETTINGS as readonly string[]).includes(reason.configInvalid);
      this.reason = known ? (`config_invalid:${reason.configInvalid}` as StartupReason) : 'unknown';
    }
  }
}

/** The reason an error stands for: its own when it is a `StartupReasonError` (or has one in its causes), else `unknown`. */
export function startupReason(error: unknown): StartupReason {
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth += 1) {
    if (current instanceof StartupReasonError) return current.reason;
    current = (current as { cause?: unknown }).cause;
  }
  return 'unknown';
}
