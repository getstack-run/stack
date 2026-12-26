import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { checkedOutBranch, commitTitle, hasUncommittedChanges, isLinkedWorktree, repoContext, repoIdentity, tipOfBranch, type GitRunner } from './git.js';

let root: string;
let main: string;
let linked: string;
const git = (cwd: string, ...args: string[]): string => execFileSync('git', ['-C', cwd, '-c', 'user.name=Test', '-c', 'user.email=test@example.test', ...args], { encoding: 'utf8' });

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'stack-git-test-')));
  main = join(root, 'main');
  linked = join(root, 'linked');
  execFileSync('git', ['init', '-q', main]);
  mkdirSync(join(main, 'src', 'deep'), { recursive: true });
  writeFileSync(join(main, 'src', 'a.txt'), 'one\n');
  git(main, 'add', '.');
  git(main, 'commit', '-q', '-m', 'first');
  git(main, 'worktree', 'add', '-q', '-b', 'feature', linked);
  mkdirSync(join(linked, 'src', 'deep'), { recursive: true });
});
afterEach(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

describe('linked_worktree in the state write', () => {
  it('is false in a main checkout, from its root and from any subfolder', () => {
    for (const cwd of [main, join(main, 'src'), join(main, 'src', 'deep')]) {
      const context = repoContext(cwd);
      expect(context.linkedWorktree, cwd).toBe(false);
      expect(context.isRepo).toBe(true);
    }
  }, 60_000);

  it('is true in a linked worktree, from its root and from a subfolder the record names', () => {
    for (const cwd of [linked, join(linked, 'src'), join(linked, 'src', 'deep')]) {
      const context = repoContext(cwd);
      expect(context.linkedWorktree, cwd).toBe(true);
      expect(context.branch).toBe('feature');
    }
  }, 60_000);

  it('is false for a folder that is no repository, and the repository key is the same in both checkouts', () => {
    const plain = join(root, 'plain');
    mkdirSync(plain);
    expect(repoContext(plain)).toMatchObject({ isRepo: false, linkedWorktree: false });
    expect(repoContext(linked).key.key).toBe(repoContext(main).key.key);
  }, 60_000);
});

/** A runner that answers the two questions with what git printed. */
const answering = (answers: { absolute: string | null; plain?: string | null }): GitRunner => (_cwd, args) => (args.includes('--path-format=absolute') ? answers.absolute : (answers.plain ?? null));

describe('the light look a pick-up takes', () => {
  it('names the same repository and branch as the full look, in a main checkout, a linked worktree and a subfolder, with fewer git calls', () => {
    for (const cwd of [main, join(main, 'src'), linked, join(linked, 'src', 'deep')]) {
      const full = repoContext(cwd);
      let calls = 0;
      const counted: GitRunner = (folder, args) => {
        calls += 1;
        return execFileSync('git', ['-C', folder, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      };
      const light = repoIdentity(cwd, (folder, args) => {
        try {
          return counted(folder, args);
        } catch {
          return null;
        }
      });
      expect(light.key, cwd).toEqual(full.key);
      expect(light.branch, cwd).toBe(full.branch);
      expect(light.topLevel, cwd).toBe(full.topLevel);
      expect(calls, cwd).toBeLessThanOrEqual(5);
    }
    const plain = join(root, 'plain');
    mkdirSync(plain);
    expect(repoIdentity(plain)).toMatchObject({ isRepo: false });
  }, 60_000);
});

describe('how a linked worktree is told from a main checkout', () => {
  it('compares Windows paths as Windows does: slashes either way, any case, a trailing slash', () => {
    const inLinked = answering({ absolute: 'C:/Repo/.git/worktrees/wt\nC:/Repo/.git' });
    expect(isLinkedWorktree(inLinked, 'C:\\Work\\wt\\src', 'win32')).toBe(true);
    const inMain = answering({ absolute: 'C:/Repo/.git\nc:\\repo\\.git\\' });
    expect(isLinkedWorktree(inMain, 'C:\\Repo\\src', 'win32')).toBe(false);
  });

  it('reads the relative answers of a git that does not know --path-format against the folder asked about', () => {
    expect(isLinkedWorktree(answering({ absolute: null, plain: '.git\n.git' }), 'C:\\Repo', 'win32')).toBe(false);
    expect(isLinkedWorktree(answering({ absolute: null, plain: '../../.git\n../../.git' }), 'C:\\Repo\\a\\b', 'win32')).toBe(false);
    expect(isLinkedWorktree(answering({ absolute: null, plain: 'C:/Repo/.git/worktrees/wt\nC:/Repo/.git' }), 'C:\\Work\\wt', 'win32')).toBe(true);
    expect(isLinkedWorktree(answering({ absolute: null, plain: '/main/.git/worktrees/wt\n/main/.git' }), '/work/wt/src', 'linux')).toBe(true);
  });

  it('is false, not a guess, when git gives no answer or a submodule\'s own git folder', () => {
    expect(isLinkedWorktree(answering({ absolute: null, plain: null }), '/x', 'linux')).toBe(false);
    expect(isLinkedWorktree(answering({ absolute: '/main/.git/modules/sub\n/main/.git/modules/sub' }), '/main/sub', 'linux')).toBe(false);
  });

  it('treats paths that differ only in case as different on Linux', () => {
    expect(isLinkedWorktree(answering({ absolute: '/Main/.git\n/main/.git' }), '/x', 'linux')).toBe(true);
  });
});

describe('what `ship queue` reads', () => {
  const run = (...args: string[]): string => execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@example.com', ...args], { cwd: main, encoding: 'utf8' }).trim();

  it('names the branch, its last commit and its title, and tells followed files that changed from new ones', () => {
    run('checkout', '-q', '-B', 'fix/one');
    writeFileSync(join(main, 'queued.txt'), 'one');
    run('add', 'queued.txt');
    run('commit', '-q', '--no-verify', '-m', 'Fix the total', '-m', 'More about it');
    const tip = run('rev-parse', 'HEAD');
    expect([checkedOutBranch(main), tipOfBranch(main, 'fix/one'), commitTitle(main, tip)]).toEqual(['fix/one', tip, 'Fix the total']);
    writeFileSync(join(main, 'new.txt'), 'not followed');
    expect(hasUncommittedChanges(main)).toBe(false);
    writeFileSync(join(main, 'queued.txt'), 'two');
    expect(hasUncommittedChanges(main)).toBe(true);
    expect([tipOfBranch(main, 'fix/none'), commitTitle(main, '0'.repeat(40)), checkedOutBranch(join(main, 'nowhere'))]).toEqual([null, null, null]);
    run('checkout', '-q', '--detach');
    expect(checkedOutBranch(main)).toBeNull();
  });
});
