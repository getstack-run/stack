const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const STACK_CI_DATABASE = /^\/stack_ci(?:_[a-zA-Z0-9_-]+)?$/;
// The throwaway container on 55433, and the throwaway server the full test run starts on this machine on a free port (`--local-postgres`),
// host one database per parallel run: `stack`, or
// `stack_` and 1 to 32 lowercase letters, digits or underscores.
const STACK_THROWAWAY_DATABASE = /^\/stack(?:_[a-z0-9_]{1,32})?$/;

/**
 * The port of the server `test-all --local-postgres` started for this run, which it names in STACK_TEST_LOCAL_POSTGRES_PORT: a free port
 * the operating system picked, so no fixed number can be listed. Only a plain port above 1024 counts, and never the ones a developer's
 * own databases use.
 */
function localRunPort(): string | undefined {
  const port = process.env.STACK_TEST_LOCAL_POSTGRES_PORT;
  return port && /^[1-9]\d{3,4}$/.test(port) && Number(port) <= 65535 && !['5432', '5433', '5497'].includes(port) ? port : undefined;
}

/** Refuse destructive or stateful test fixtures outside the reviewed local databases. */
export function isDedicatedStackTestDatabase(
  databaseUrl: string | undefined,
): databaseUrl is string {
  if (!databaseUrl) return false;

  let parsed: URL;
  try {
    parsed = new URL(databaseUrl);
  } catch {
    return false;
  }

  if (!['postgres:', 'postgresql:'].includes(parsed.protocol)) return false;
  if (!LOOPBACK_HOSTS.has(parsed.hostname)) return false;
  // postgres.js forwards query parameters as startup options. A URL such as
  // stack_ci?database=stack would otherwise pass this guard and connect to the
  // application database.
  if (parsed.search || parsed.hash) return false;

  return (
    (parsed.port === '5433' && STACK_CI_DATABASE.test(parsed.pathname)) ||
    (parsed.port === '5497' && parsed.pathname === '/stack_security_resume') ||
    (['55433', localRunPort()].includes(parsed.port) && STACK_THROWAWAY_DATABASE.test(parsed.pathname))
  );
}
