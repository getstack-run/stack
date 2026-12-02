import { createHash } from 'node:crypto';

/** Repository keys, check hashes and unit-set hashes. The API holds its own copy of the hash definitions; both follow spec/work-units. */

const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

export interface RepositoryKey {
  /** `sha256:` plus the hex digest of the canonical string, or `folder:` plus the folder's name. */
  key: string;
  /** What a person reads: the path part of the locator, or the folder's name. */
  label: string;
  /** `host/path` the digest was taken over; null for a folder. */
  canonical: string | null;
}

const DEFAULT_PORTS: Record<string, string> = { 'https:': '443', 'http:': '80', 'ssh:': '22', 'git:': '9418' };

function tidyPath(path: string): string {
  let out = path.trim().replace(/^\/+/, '').replace(/\/+$/, '');
  out = out.replace(/\.git$/i, '').replace(/\/+$/, '');
  return out.toLowerCase();
}

/**
 * The key of a git remote. Accepts https://host/owner/repo(.git), ssh://git@host/owner/repo(.git) and the scp form
 * git@host:owner/repo(.git). Credentials are dropped, a port stays only when it is not the scheme's default.
 * `resolveHost` maps an ssh config alias to the real host and is applied to the ssh forms only.
 */
export function repositoryKeyFromLocator(locator: string, resolveHost?: (host: string) => string): RepositoryKey | null {
  const text = locator.trim();
  let host: string;
  let port = '';
  let path: string;
  let ssh: boolean;

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    let url: URL;
    try {
      url = new URL(text);
    } catch {
      return null;
    }
    host = url.hostname;
    port = url.port && url.port !== DEFAULT_PORTS[url.protocol] ? url.port : '';
    path = decodeURIComponent(url.pathname);
    ssh = url.protocol === 'ssh:';
  } else {
    const scp = /^(?:[^@\s/]+@)?([^:/\s]{2,}):(?!\/\/)(.+)$/.exec(text);
    if (!scp) return null;
    host = scp[1] ?? '';
    path = scp[2] ?? '';
    ssh = true;
  }

  host = host.toLowerCase();
  if (ssh && resolveHost) host = resolveHost(host).trim().toLowerCase();
  const tidy = tidyPath(path);
  if (!host || !tidy) return null;
  const canonical = `${host}${port ? `:${port}` : ''}/${tidy}`;
  return { key: `sha256:${sha256Hex(canonical)}`, label: tidy, canonical };
}

/** The key of a piece of work outside a repository. */
export function folderRepositoryKey(name: string): RepositoryKey {
  const trimmed = name.trim();
  return { key: `folder:${trimmed.toLowerCase()}`, label: trimmed, canonical: null };
}

/**
 * Maps an ssh config alias to the host it connects to, from the output of `ssh -G <host>`. The runner is given the
 * alias and returns that output; a runner that throws, or an output with no hostname line, leaves the host as it was.
 */
export function resolveSshHostAlias(host: string, runSshG: (host: string) => string): string {
  try {
    const match = /^hostname[ \t]+(\S+)[ \t]*$/im.exec(runSshG(host));
    return match?.[1] ? match[1].toLowerCase() : host;
  } catch {
    return host;
  }
}

/** The `sha256` of a check: hex of the command's UTF-8 bytes with trailing whitespace and newlines removed. */
export function checkHash(command: string): string {
  return sha256Hex(command.replace(/\s+$/, ''));
}

export interface HashedUnit {
  key: string;
  task: string;
  paths: string[];
  waits_for: string[];
  check?: string | null;
  proves_goal: boolean;
}

export interface HashedUnitSet {
  title: string;
  outcome: string;
  units: HashedUnit[];
}

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Canonical JSON, no whitespace: {"title","outcome","units"}; units sorted by key; each unit's keys in the fixed order; waits_for sorted; paths as given. */
export function canonicalUnitSet(set: HashedUnitSet): string {
  const units = [...set.units]
    .sort((a, b) => byCodeUnit(a.key, b.key))
    .map((unit) => ({
      key: unit.key,
      task: unit.task,
      paths: [...unit.paths],
      waits_for: [...unit.waits_for].sort(byCodeUnit),
      check: unit.check ?? null,
      proves_goal: unit.proves_goal,
    }));
  return JSON.stringify({ title: set.title, outcome: set.outcome, units });
}

/** Hex `sha256` of the canonical form's UTF-8 bytes. */
export function unitSetHash(set: HashedUnitSet): string {
  return sha256Hex(canonicalUnitSet(set));
}
