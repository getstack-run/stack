import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import ts from 'typescript';

/**
 * The classification of every outbound `fetch`, shared by the engine's egress test and the hosted one. Each CALL SITE
 * that reaches the network is one of:
 *
 * - GUARDED: `assertPublicUrl` runs in the function that makes the call, or in a function enclosing it. A guard
 *   elsewhere in the same file does not cover the call.
 * - PINNED: the file's destination is a compile-time constant, a literal the test re-reads from the file (or a named
 *   import followed to its literal definition, and every call in the file passes exactly that name).
 * - ALLOWED: the call is listed by its URL argument, with the reason its destination cannot be steered by a caller
 *   (a URL from the deployment's own configuration, for one).
 *
 * The calls are found in the syntax tree, never in comments or strings: the global `fetch(...)`, `globalThis.fetch(...)`,
 * an injected implementation on `this` (`this.fetchImpl(...)`, `this.#fetch(...)`) and an injected one with the global as
 * its fallback (`(deps.fetch ?? fetch)(...)`). A stale pin, a stale allowance, an allowance with no reason and an entry
 * for a file that no longer fetches are failures too.
 */

const escapeRegex = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

type ImportedPin = { literal: string; exportedFrom: string; name: string };
export type PinTable = Record<string, string | ImportedPin>;
/** One call site, named by its URL argument exactly as written (whitespace collapsed), and why it needs no guard. */
export type CallAllowance = { call: string; reason: string };
export type AllowTable = Record<string, readonly CallAllowance[]>;

/** A property on `this` that holds an injected `fetch`. */
const INJECTED_FETCH = /^#?fetch(Impl|Fn)?$/;
const GUARD_CALL = /\bassertPublicUrl\(/;

type CallSite = { line: number; callee: string; url: string; guarded: boolean };

function walk(dir: string, skipHosted: boolean, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      if (skipHosted && entry === 'hosted') continue;
      walk(full, skipHosted, out);
    } else if (entry.endsWith('.ts') && !entry.endsWith('.test.ts') && !entry.endsWith('.d.ts')) {
      out.push(full);
    }
  }
  return out;
}

const collapse = (text: string) => text.replace(/\s+/g, ' ').trim();

function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (ts.isParenthesizedExpression(current)) current = current.expression;
  return current;
}

/** Whether a call's callee is one of the outbound forms the check covers. */
function isOutboundCallee(callee: ts.Expression): boolean {
  const target = unwrap(callee);
  if (ts.isIdentifier(target)) return target.text === 'fetch';
  if (ts.isPropertyAccessExpression(target)) {
    const owner = unwrap(target.expression);
    if (ts.isIdentifier(owner) && owner.text === 'globalThis') return target.name.text === 'fetch';
    if (owner.kind === ts.SyntaxKind.ThisKeyword) return INJECTED_FETCH.test(target.name.text);
    return false;
  }
  if (ts.isBinaryExpression(target)) {
    const op = target.operatorToken.kind;
    if (op !== ts.SyntaxKind.QuestionQuestionToken && op !== ts.SyntaxKind.BarBarToken) return false;
    const fallback = unwrap(target.right);
    return ts.isIdentifier(fallback) && fallback.text === 'fetch';
  }
  return false;
}

/** Guarded when a function enclosing the call, at any depth, runs `assertPublicUrl`. */
function enclosedByGuard(node: ts.Node, sourceFile: ts.SourceFile): boolean {
  for (let current = node.parent; current; current = current.parent) {
    if (ts.isFunctionLike(current) && GUARD_CALL.test(current.getText(sourceFile))) return true;
  }
  return false;
}

export function findOutboundCalls(source: string, fileName = 'file.ts'): CallSite[] {
  const sourceFile = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const sites: CallSite[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) && isOutboundCallee(node.expression)) {
      const first = node.arguments[0];
      sites.push({
        line: sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1,
        callee: collapse(node.expression.getText(sourceFile)),
        url: first ? collapse(first.getText(sourceFile)) : '',
        guarded: enclosedByGuard(node, sourceFile),
      });
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return sites;
}

export function classifyOutboundFetches(options: {
  repo: string;
  roots: readonly string[];
  pinned: PinTable;
  allowed?: AllowTable;
  skipHosted: boolean;
}) {
  const { repo, roots, pinned, allowed = {}, skipHosted } = options;
  const unclassified: string[] = [];
  const stale: string[] = [];
  const seen = new Set<string>();

  for (const root of roots) {
    for (const file of walk(join(repo, root), skipHosted)) {
      const src = readFileSync(file, 'utf8');
      const sites = findOutboundCalls(src, file);
      if (sites.length === 0) continue;
      const rel = relative(repo, file).split('\\').join('/');
      seen.add(rel);

      const allowances = allowed[rel] ?? [];
      for (const allowance of allowances) {
        if (allowance.reason.trim().length === 0) stale.push(`${rel} (the allowance for ${allowance.call} gives no reason)`);
        if (!sites.some((site) => site.url === collapse(allowance.call))) {
          stale.push(`${rel} (no longer calls out with ${allowance.call})`);
        }
      }

      const open = sites.filter((site) => !site.guarded && !allowances.some((a) => collapse(a.call) === site.url));
      const pin = pinned[rel];
      if (pin === undefined) {
        for (const site of open) unclassified.push(`${rel}:${site.line} ${site.callee}(${site.url})`);
      } else if (typeof pin !== 'string') {
        // Follow the named import through its literal const definition and
        // direct fetch operand. A matching URL in an unrelated file is not a pin.
        const definition = readFileSync(join(dirname(file), pin.exportedFrom.replace(/\.js$/, '.ts')), 'utf8');
        const imports = [...src.matchAll(/import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]/g)];
        const binding = imports.some((match) => match[2] === pin.exportedFrom
          && match[1]!.split(',').map((name) => name.trim()).includes(pin.name));
        const literalDefinition = new RegExp(
          `export\\s+const\\s+${escapeRegex(pin.name)}\\s*=\\s*['"]${escapeRegex(pin.literal)}['"]\\s*;`,
        ).test(definition);
        if (!binding || !literalDefinition || open.some((site) => site.url !== pin.name)) {
          stale.push(`${rel} (imported destination is no longer pinned)`);
        }
      } else if (!src.includes(pin)) {
        stale.push(`${rel} (no longer contains ${pin})`);
      }
    }
  }

  // Guard against the tables rotting the other way: an entry for a file that no
  // longer fetches anything is a stale exemption waiting to cover a new one.
  const dead = [...Object.keys(pinned), ...Object.keys(allowed)].filter((k) => !seen.has(k));
  return { unclassified, stale, dead };
}

export const UNCLASSIFIED_MESSAGE =
  'these calls reach the network but neither run assertPublicUrl in the calling function, nor sit in a file ' +
  'pinned to a constant host, nor are allowed by their URL argument with a reason. If the URL can be ' +
  'influenced by a caller, guard it. If it cannot, pin the file or allow the call and say why.';
export const STALE_MESSAGE =
  'these files are classified PINNED or ALLOWED against something they no longer contain: the pin or the call ' +
  'moved, and the classification is now a claim about nothing';
