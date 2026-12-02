import { execFileSync } from 'node:child_process';
import { basename, resolve } from 'node:path';
import { folderRepositoryKey, repositoryKeyFromLocator, resolveSshHostAlias, type RepositoryKey } from './repository.js';
import type { GitSummary } from './state.js';

/** Git, read only. Every call is `git -C <folder> ...`; nothing here changes a repository. */

/** Runs git in a folder and returns its output, or null when git fails or is missing. */
export type GitRunner = (cwd: string, args: string[]) => string | null;

export const runGit: GitRunner = (cwd, args) => {
  try {
    return execFileSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 15_000,
      windowsHide: true,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' },
    });
  } catch {
    return null;
  }
};

const runSshG = (host: string): string => execFileSync('ssh', ['-G', host], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5_000, windowsHide: true });

export interface RepoContext {
  isRepo: boolean;
  key: RepositoryKey;
  branch: string | null;
  defaultBranch: string | null;
  onDefaultBranch: boolean;
  linkedWorktree: boolean;
  topLevel: string | null;
  summary: GitSummary;
}

const trimmed = (text: string | null): string | null => {
  const value = text?.trim();
  return value ? value : null;
};

/** The paths `git status --porcelain=v1 -z` lists: a renamed file is named by its new path. */
export function parsePorcelainZ(output: string): string[] {
  const parts = output.split('\0');
  const paths: string[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const entry = parts[i] ?? '';
    if (entry.length < 4) continue;
    const code = entry.slice(0, 2);
    paths.push(entry.slice(3));
    if (code.includes('R') || code.includes('C')) i += 1;
  }
  return paths;
}

export function repoContext(cwd: string, git: GitRunner = runGit, ssh: (host: string) => string = runSshG): RepoContext {
  const top = trimmed(git(cwd, ['rev-parse', '--show-toplevel']));
  if (!top) {
    return {
      isRepo: false,
      key: folderRepositoryKey(basename(resolve(cwd)) || 'folder'),
      branch: null,
      defaultBranch: null,
      onDefaultBranch: false,
      linkedWorktree: false,
      topLevel: null,
      summary: { branch: null, head: null, ahead: null, behind: null, changed: [] },
    };
  }

  const dirs = (git(cwd, ['rev-parse', '--path-format=absolute', '--git-dir', '--git-common-dir']) ?? '').split(/\r?\n/).filter(Boolean);
  const linkedWorktree = dirs.length === 2 && resolve(dirs[0] as string) !== resolve(dirs[1] as string);

  const branch = trimmed(git(cwd, ['branch', '--show-current']));
  const head = trimmed(git(cwd, ['rev-parse', 'HEAD']));

  const remotes = (git(cwd, ['remote']) ?? '').split(/\r?\n/).map((name) => name.trim()).filter(Boolean);
  const remoteName = remotes.includes('origin') ? 'origin' : remotes[0];
  const locator = remoteName ? trimmed(git(cwd, ['remote', 'get-url', remoteName])) : null;
  const fromRemote = locator ? repositoryKeyFromLocator(locator, (host) => resolveSshHostAlias(host, ssh)) : null;
  const key = fromRemote ?? folderRepositoryKey(basename(top));

  let defaultBranch = trimmed(git(cwd, ['symbolic-ref', '--short', 'refs/remotes/origin/HEAD']))?.replace(/^origin\//, '') ?? null;
  if (!defaultBranch) {
    for (const candidate of ['main', 'master']) {
      if (git(cwd, ['rev-parse', '--verify', '--quiet', `refs/heads/${candidate}`])) {
        defaultBranch = candidate;
        break;
      }
    }
  }

  let ahead: number | null = null;
  let behind: number | null = null;
  const counts = /^(\d+)\s+(\d+)/.exec((git(cwd, ['rev-list', '--left-right', '--count', '@{upstream}...HEAD']) ?? '').trim());
  if (counts) {
    behind = Number(counts[1]);
    ahead = Number(counts[2]);
  }

  const changed = parsePorcelainZ(git(cwd, ['status', '--porcelain=v1', '-z', '--untracked-files=normal']) ?? '').slice(0, 200);

  return {
    isRepo: true,
    key,
    branch,
    defaultBranch,
    onDefaultBranch: branch !== null && branch === defaultBranch,
    linkedWorktree,
    topLevel: top,
    summary: { branch, head, ahead, behind, changed },
  };
}
