import { execFileSync } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import { basename, posix, resolve, win32 } from 'node:path';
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

const line = (cwd: string, args: string[], git: GitRunner): string | null => git(cwd, args)?.trim() || null;

/** The branch checked out in a folder, or null when none is. */
export const checkedOutBranch = (cwd: string, git: GitRunner = runGit): string | null => line(cwd, ['symbolic-ref', '--quiet', '--short', 'HEAD'], git);
/** The full id of a local branch's last commit, or null when there is no such branch. */
export const tipOfBranch = (cwd: string, branch: string, git: GitRunner = runGit): string | null => line(cwd, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`], git);
/** Whether files git follows have changes that are in no commit. */
export const hasUncommittedChanges = (cwd: string, git: GitRunner = runGit): boolean => line(cwd, ['status', '--porcelain', '--untracked-files=no'], git) !== null;
/** A commit's first line, or null when the folder does not have the commit. */
export const commitTitle = (cwd: string, commit: string, git: GitRunner = runGit): string | null => line(cwd, ['log', '-1', '--format=%s', commit], git);

const runSshG = (host: string): string => execFileSync('ssh', ['-G', host], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 1_500, windowsHide: true });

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

/** A path as it can be compared: absolute, real where it exists, with "/" and (on Windows and macOS) without case. */
function comparable(path: string, cwd: string, platform: NodeJS.Platform): string {
  const flavour = platform === 'win32' ? win32 : posix;
  let absolute = flavour.resolve(cwd, path.trim());
  try {
    // The real path only where the path is of this machine's own kind; a path of another kind is compared as written.
    if (flavour === (process.platform === 'win32' ? win32 : posix) && existsSync(absolute)) absolute = realpathSync.native(absolute);
  } catch {
    /* compared as written */
  }
  const text = flavour.normalize(absolute).replaceAll('\\', '/').replace(/\/+$/, '');
  return platform === 'win32' || platform === 'darwin' ? text.toLowerCase() : text;
}

/**
 * Whether `cwd` is in a linked worktree (made by `git worktree add`) rather than in the main checkout: the worktree's own git
 * folder (`--git-dir`) is a folder inside the main one (`--git-common-dir`) in a linked worktree, and the same folder in a main
 * checkout, from whichever subfolder of either the record's folder is asked. A submodule has a git folder of its own and is not
 * one. Git before 2.31 does not know `--path-format=absolute`; its relative answers are read against `cwd`.
 */
export function isLinkedWorktree(git: GitRunner, cwd: string, platform: NodeJS.Platform = process.platform): boolean {
  const dirs = gitDirs(git, cwd);
  return dirs !== null && comparable(dirs.gitDir, cwd, platform) !== comparable(dirs.commonDir, cwd, platform);
}

/** The git folder of this checkout and the common one (the main checkout's), as git printed them. */
function gitDirs(git: GitRunner, cwd: string): { gitDir: string; commonDir: string } | null {
  let lines = (git(cwd, ['rev-parse', '--path-format=absolute', '--git-dir', '--git-common-dir']) ?? '').split(/\r?\n/).filter(Boolean);
  if (lines.length !== 2) lines = (git(cwd, ['rev-parse', '--git-dir', '--git-common-dir']) ?? '').split(/\r?\n/).filter(Boolean);
  return lines.length === 2 ? { gitDir: lines[0] as string, commonDir: lines[1] as string } : null;
}

/**
 * The name of the main checkout's folder, when `cwd` is in a linked worktree: a repository with no remote is named after its folder,
 * and every worktree of it must carry the same name as the main checkout does.
 */
function mainCheckoutName(git: GitRunner, cwd: string, platform: NodeJS.Platform): string | null {
  const dirs = gitDirs(git, cwd);
  if (!dirs) return null;
  const flavour = platform === 'win32' ? win32 : posix;
  const common = flavour.resolve(cwd, dirs.commonDir.trim());
  return flavour.basename(common) === '.git' ? flavour.basename(flavour.dirname(common)) || null : null;
}

/**
 * Which repository and branch a folder is: what a pick-up asks the server about, from three git calls instead of the nine a state write
 * needs (a sandbox runs each slowly). It does not look at the default branch, the head, the changed files or whether the checkout is a
 * linked worktree: those fields hold their empty values.
 */
export function repoIdentity(cwd: string, git: GitRunner = runGit, ssh: (host: string) => string = runSshG, platform: NodeJS.Platform = process.platform): RepoContext {
  const both = (git(cwd, ['rev-parse', '--show-toplevel', '--abbrev-ref', 'HEAD']) ?? '').split(/\r?\n/).filter(Boolean);
  const top = both.length >= 1 && both[0] ? both[0].trim() : trimmed(git(cwd, ['rev-parse', '--show-toplevel']));
  if (!top) return repoContext(cwd, git, ssh, platform);
  const named = both.length >= 2 ? (both[1] as string).trim() : (trimmed(git(cwd, ['branch', '--show-current'])) ?? 'HEAD');
  const branch = named === 'HEAD' ? null : named;
  let locator = trimmed(git(cwd, ['remote', 'get-url', 'origin']));
  if (!locator) {
    const first = (git(cwd, ['remote']) ?? '').split(/\r?\n/).map((name) => name.trim()).find(Boolean);
    locator = first ? trimmed(git(cwd, ['remote', 'get-url', first])) : null;
  }
  const fromRemote = locator ? repositoryKeyFromLocator(locator, (host) => resolveSshHostAlias(host, ssh)) : null;
  const linked = fromRemote ? false : isLinkedWorktree(git, cwd, platform);
  const key = fromRemote ?? folderRepositoryKey((linked ? mainCheckoutName(git, cwd, platform) : null) ?? basename(top));
  return { isRepo: true, key, branch, defaultBranch: null, onDefaultBranch: false, linkedWorktree: false, topLevel: top, summary: { branch, head: null, ahead: null, behind: null, changed: [] } };
}

export function repoContext(cwd: string, git: GitRunner = runGit, ssh: (host: string) => string = runSshG, platform: NodeJS.Platform = process.platform): RepoContext {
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

  const linkedWorktree = isLinkedWorktree(git, cwd, platform);

  const branch = trimmed(git(cwd, ['branch', '--show-current']));
  const head = trimmed(git(cwd, ['rev-parse', 'HEAD']));

  const remotes = (git(cwd, ['remote']) ?? '').split(/\r?\n/).map((name) => name.trim()).filter(Boolean);
  const remoteName = remotes.includes('origin') ? 'origin' : remotes[0];
  const locator = remoteName ? trimmed(git(cwd, ['remote', 'get-url', remoteName])) : null;
  const fromRemote = locator ? repositoryKeyFromLocator(locator, (host) => resolveSshHostAlias(host, ssh)) : null;
  const key = fromRemote ?? folderRepositoryKey((linkedWorktree ? mainCheckoutName(git, cwd, platform) : null) ?? basename(top));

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
