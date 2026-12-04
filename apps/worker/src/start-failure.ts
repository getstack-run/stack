import { startupReason, type StartupReason } from '@stack/shared';

/** Prints `[worker] Failed to start: <reason>` for the worker: the reason is from the closed list in @stack/shared, never the error's text. */
// Every line is a literal because the console guard keeps a first argument only when it is a fixed label.
const LINES: Record<StartupReason, () => void> = {
  'database_unreachable': () => console.error('[worker] Failed to start: database_unreachable'),
  'redis_unreachable': () => console.error('[worker] Failed to start: redis_unreachable'),
  'kms_unavailable': () => console.error('[worker] Failed to start: kms_unavailable'),
  'signing_key_missing': () => console.error('[worker] Failed to start: signing_key_missing'),
  'audit_bucket_missing': () => console.error('[worker] Failed to start: audit_bucket_missing'),
  'unknown': () => console.error('[worker] Failed to start: unknown'),
  'config_invalid:DATABASE_URL': () => console.error('[worker] Failed to start: config_invalid:DATABASE_URL'),
  'config_invalid:STACK_STAGING': () => console.error('[worker] Failed to start: config_invalid:STACK_STAGING'),
  'config_invalid:STAGING_SIGNIN_ALLOWLIST': () => console.error('[worker] Failed to start: config_invalid:STAGING_SIGNIN_ALLOWLIST'),
  'config_invalid:STACK_DEPLOYMENT': () => console.error('[worker] Failed to start: config_invalid:STACK_DEPLOYMENT'),
  'config_invalid:STACK_SITE_URL': () => console.error('[worker] Failed to start: config_invalid:STACK_SITE_URL'),
  'config_invalid:STACK_API_BASE_URL': () => console.error('[worker] Failed to start: config_invalid:STACK_API_BASE_URL'),
  'config_invalid:DASHBOARD_URL': () => console.error('[worker] Failed to start: config_invalid:DASHBOARD_URL'),
  'config_invalid:STACK_MCP_BASE_URL': () => console.error('[worker] Failed to start: config_invalid:STACK_MCP_BASE_URL'),
};

export function reportStartFailure(error: unknown): void {
  LINES[startupReason(error)]();
}
