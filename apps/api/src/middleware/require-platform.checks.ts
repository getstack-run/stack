import type { RouteScanner } from '../test/route-scan.js';

/**
 * The structural checks of `require-platform.test.ts`, written once and run by both scanners: the engine's test over
 * `routes/**`, and the deployment's own test over its own route files.
 * Each returns what is wrong, so a test can name it.
 */

/** A route file's source without its comments, so a description of a forbidden pattern does not trip a check for it. */
/**
 * It reads strings, template literals and regular expression literals as such, so a `/*` or `//` inside one (a route path
 * such as `'/v1/llm/openrouter/*'`, a URL) is kept: read as a comment, it would hide every route up to the next `*\/` from
 * the checks. A comment becomes spaces with its line breaks kept.
 */
export function withoutComments(src: string): string {
  let out = '';
  let i = 0;
  // The last character that was code and not a space: a `/` after one of these starts a regular expression.
  let previous = '';
  const regexAfter = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^']);
  while (i < src.length) {
    const char = src[i] as string;
    const next = src[i + 1];
    if (char === '/' && next === '/') {
      while (i < src.length && src[i] !== '\n') { out += ' '; i += 1; }
      continue;
    }
    if (char === '/' && next === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end === -1 ? src.length : end + 2;
      out += src.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
      continue;
    }
    if (char === '\'' || char === '"' || char === '`' || (char === '/' && regexAfter.has(previous))) {
      const close = char;
      let inClass = false;
      out += char;
      i += 1;
      while (i < src.length) {
        const c = src[i] as string;
        out += c;
        i += 1;
        if (c === '\\') { if (i < src.length) { out += src[i]; i += 1; } continue; }
        if (close === '/' && c === '[') inClass = true;
        else if (close === '/' && c === ']') inClass = false;
        else if (c === close && !inClass) break;
        else if (c === '\n' && close !== '`') break;
      }
      previous = close === '/' ? 'a' : close;
      continue;
    }
    out += char;
    if (!/\s/.test(char)) previous = char;
    i += 1;
  }
  return out;
}

/**
 * Route files that read `request.isAdmin`. The property is the operator account's admin flag, never a platform-staff
 * check, and a privilege gate written inline in a handler is the fragility `requireOperatorAdmin` replaced.
 */
export function isAdminReaders(scanner: RouteScanner): { file: string; lines: number[] }[] {
  const violators: { file: string; lines: number[] }[] = [];
  for (const file of scanner.files()) {
    const hits: number[] = [];
    scanner.read(file).split('\n').forEach((line, idx) => {
      // Only count uses that read the property: the declare-module typing additions in middleware/auth.ts are
      // fine, and comments are too.
      const stripped = line.replace(/\/\/.*$/, '').replace(/\/\*.*?\*\//g, '');
      if (/\brequest\.isAdmin\b/.test(stripped)) hits.push(idx + 1);
    });
    if (hits.length > 0) violators.push({ file, lines: hits });
  }
  return violators;
}

/** What the mutating-route check is told: files whose scope or auth model excludes watched agents, and the paths agents legitimately call. */
export interface MutatingRouteClassification {
  scopeOrPublicFiles: ReadonlySet<string>;
  operationalMutating: ReadonlySet<string>;
}

/**
 * Mutating routes (POST, PUT, PATCH, DELETE) that neither deny agent contexts nor are classified as part of the
 * agents' operational surface. A new route lands here until it is one or the other deliberately.
 */
export function unclassifiedMutatingRoutes(scanner: RouteScanner, classification: MutatingRouteClassification): string[] {
  const files = scanner.files().filter((file) => !classification.scopeOrPublicFiles.has(file));
  const violations: string[] = [];
  for (const file of files) {
    const src = scanner.read(file);
    for (const m of src.matchAll(/app\.(post|put|patch|delete)\b/g)) {
      const at = m.index ?? 0;
      // Slice from the declaration to the handler arrow - contains the path string and the options object.
      const handlerAt = src.indexOf('async', at);
      const slice = src.slice(at, handlerAt === -1 ? at + 400 : handlerAt + 5);
      const pathMatch = slice.match(/['"`](\/[^'"`]*)['"`]/);
      const path = pathMatch?.[1] ?? '(unparsed)';
      const denied =
        slice.includes('denyAgentContexts') ||
        slice.includes('requireOperatorAdmin') ||
        slice.includes('enrollmentAuth') ||
        // This exact route has a stronger direct-owner + recent-browser gate at the start of its handler. Do not
        // exempt sibling routes. admin-billing-attribution.test.ts exercises every excluded principal class and
        // proves denial precedes service access.
        (file === 'admin-billing-attribution.ts' && m[1] === 'post'
          && path === '/billing-attribution/payouts/:payoutId/confirm'
          && /^async\s*\(request, reply\)\s*=>\s*\{\s*ownerSession\(request, reply, true\);/.test(src.slice(handlerAt)));
      // LLM gateway paths are prefix-matched (provider wildcard files).
      const allowlisted = classification.operationalMutating.has(path) || path.startsWith('/v1/llm/');
      if (!denied && !allowlisted) violations.push(`${file} ${String(m[1]).toUpperCase()} ${path}`);
    }
  }
  return violations;
}

/** What the read-route check is told: files whose scope or auth model excludes watched agents, and the reads an agent may make on purpose, each with why. */
export interface AgentReadClassification {
  scopeOrPublicFiles: ReadonlySet<string>;
  /** Paths an agent may read that neither deny agents nor scope themselves by the caller's agent: path -> why that is safe. */
  agentReadable: Readonly<Record<string, string>>;
}

/**
 * Read routes (GET) that let an agent read the account at large. A watched agent may read itself, its teammates' names and
 * ids, and what is scoped to it; it may not read the owner's profile, the audit log, other agents' Passports or Missions, or
 * the account's money and settings. So a GET must do one of: deny agent contexts, scope its answer by the caller's own
 * agent (the handler reads `request.agentId`), sit in a file whose scope or auth keeps agents out, or be listed in
 * `agentReadable` with the reason it is safe. A new route lands here until it is one of those deliberately.
 */
export function unclassifiedAgentReadableGets(scanner: RouteScanner, classification: AgentReadClassification): string[] {
  const violations: string[] = [];
  for (const file of scanner.files().filter((name) => !classification.scopeOrPublicFiles.has(name))) {
    const src = withoutComments(scanner.read(file));
    const starts = [...src.matchAll(/\bapp\.(get|post|put|patch|delete)\b/g)].map((m) => ({ at: m.index ?? 0, verb: m[1] as string }));
    starts.forEach((start, i) => {
      if (start.verb !== 'get') return;
      const block = src.slice(start.at, starts[i + 1]?.at ?? src.length);
      const handlerAt = block.indexOf('async');
      const head = block.slice(0, handlerAt === -1 ? 400 : handlerAt + 5);
      const path = head.match(/['"`](\/[^'"`]*)['"`]/)?.[1] ?? '(unparsed)';
      // `admit`, `admitReader`, `callingAgent`, `accountFor`, `scopedReadQuery` and `assertCallerAgentOwns`, and the helpers of the calls and voice routes, are the helpers that read the caller's
      // own agent from the verified request and refuse or narrow to it.
      const guarded =
        /denyAgentContexts|requireOperatorAdmin|requirePlatform/.test(head) ||
        (/preHandler:\s*admin\b/.test(head) && /const admin = \[[^\]]*denyAgentContexts/.test(src)) ||
        /\brequest\.agentId\b|\bscopeToCallerAgent\b|\badmit(?:CallUser|Reader)?\(|\bcallingAgent\(|\bownVoiceAccount\(|\baccountFor\(|\bscopedReadQuery\(|\bassertCallerAgentOwns\(/.test(block);
      const allowlisted = path in classification.agentReadable || path.startsWith('/v1/llm/');
      if (!guarded && !allowlisted) violations.push(`${file} GET ${path}`);
    });
  }
  return violations;
}

/** The platform-staff route files that set up auth of their own instead of inheriting the gate of their scope. */
export function perRouteAuthSetups(scanner: RouteScanner, files: readonly string[]): string[] {
  const problems: string[] = [];
  for (const file of files) {
    const stripped = withoutComments(scanner.read(file));
    if (/createAuthMiddleware\s*\(/.test(stripped)) problems.push(`${file} calls createAuthMiddleware`);
    if (/preHandler:\s*auth\b/.test(stripped)) problems.push(`${file} declares a per-route preHandler: auth`);
    if (/\brequireRole\s*\(/.test(stripped)) problems.push(`${file} calls requireRole`);
    if (/request\.isPlatformStaff/.test(stripped)) problems.push(`${file} checks request.isPlatformStaff inline (the gate is at scope)`);
  }
  return problems;
}
