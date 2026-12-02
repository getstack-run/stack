import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  canonicalUnitSet,
  checkHash,
  folderRepositoryKey,
  repositoryKeyFromLocator,
  resolveSshHostAlias,
  unitSetHash,
} from './repository.js';

const digest = (text: string) => `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;

describe('repositoryKeyFromLocator', () => {
  it('gives https, ssh and scp forms of one repository the same key', () => {
    const forms = [
      'https://github.com/Acme/Widgets.git',
      'https://user:pw@GitHub.com/acme/widgets/',
      'ssh://git@github.com/acme/widgets.git',
      'git@github.com:acme/widgets.git',
      'git@GITHUB.COM:Acme/Widgets',
    ];
    const keys = forms.map((form) => repositoryKeyFromLocator(form)?.key);
    expect(new Set(keys).size).toBe(1);
    expect(keys[0]).toBe(digest('github.com/acme/widgets'));
  });

  it('labels with the path and reports the canonical string', () => {
    const result = repositoryKeyFromLocator('https://example.org/Team/Sub/Repo.git');
    expect(result).toMatchObject({ label: 'team/sub/repo', canonical: 'example.org/team/sub/repo' });
  });

  it('keeps a port only when it is not the default', () => {
    expect(repositoryKeyFromLocator('https://example.org:443/a/b')?.canonical).toBe('example.org/a/b');
    expect(repositoryKeyFromLocator('ssh://git@example.org:22/a/b')?.canonical).toBe('example.org/a/b');
    expect(repositoryKeyFromLocator('https://example.org:8443/a/b')?.canonical).toBe('example.org:8443/a/b');
    expect(repositoryKeyFromLocator('ssh://git@example.org:2222/a/b.git')?.canonical).toBe('example.org:2222/a/b');
  });

  it('resolves an ssh alias for the ssh forms only', () => {
    const resolve = (host: string) => (host === 'work-alias' ? 'github.com' : host);
    expect(repositoryKeyFromLocator('git@work-alias:acme/widgets.git', resolve)?.canonical).toBe('github.com/acme/widgets');
    expect(repositoryKeyFromLocator('ssh://git@work-alias/acme/widgets', resolve)?.canonical).toBe('github.com/acme/widgets');
    expect(repositoryKeyFromLocator('https://work-alias/acme/widgets', resolve)?.canonical).toBe('work-alias/acme/widgets');
  });

  it('refuses what is not a remote', () => {
    for (const bad of ['', 'C:\\Projects\\thing', '/home/someone/repo', 'https://github.com/', 'git@github.com:']) {
      expect(repositoryKeyFromLocator(bad)).toBeNull();
    }
  });
});

describe('folderRepositoryKey', () => {
  it('lowercases and trims the name', () => {
    expect(folderRepositoryKey('  My Scratch  ')).toMatchObject({ key: 'folder:my scratch', label: 'My Scratch' });
  });
});

describe('resolveSshHostAlias', () => {
  const output = 'user git\nhostname ssh.example.com\nport 22\nidentityfile ~/.ssh/id\n';
  it('reads the hostname line of ssh -G', () => {
    const asked: string[] = [];
    expect(resolveSshHostAlias('alias', (host) => (asked.push(host), output))).toBe('ssh.example.com');
    expect(asked).toEqual(['alias']);
  });
  it('keeps the host when the runner fails or prints no hostname', () => {
    expect(resolveSshHostAlias('alias', () => { throw new Error('no ssh'); })).toBe('alias');
    expect(resolveSshHostAlias('alias', () => 'port 22\n')).toBe('alias');
  });
});

describe('checkHash', () => {
  it('hashes the command without trailing whitespace', () => {
    const expected = createHash('sha256').update('pnpm test', 'utf8').digest('hex');
    expect(checkHash('pnpm test')).toBe(expected);
    expect(checkHash('pnpm test \r\n\n')).toBe(expected);
    expect(checkHash(' pnpm test')).not.toBe(expected);
  });
});

describe('unit set hash', () => {
  const unit = (key: string, extra: object = {}) => ({
    key,
    task: `do ${key}`,
    paths: ['b/', 'a/'],
    waits_for: ['z', 'a'],
    proves_goal: false,
    ...extra,
  });

  it('writes the canonical form with fixed key order, sorted units and sorted waits_for', () => {
    const text = canonicalUnitSet({
      title: 'T',
      outcome: 'O',
      units: [unit('B', { check: 'x' }), { ...unit('A'), proves_goal: true }],
    });
    expect(text).toBe(
      '{"title":"T","outcome":"O","units":[' +
        '{"key":"A","task":"do A","paths":["b/","a/"],"waits_for":["a","z"],"check":null,"proves_goal":true},' +
        '{"key":"B","task":"do B","paths":["b/","a/"],"waits_for":["a","z"],"check":"x","proves_goal":false}]}',
    );
  });

  it('does not depend on the order units are given in or on the order of keys in an input object', () => {
    const a = { title: 'T', outcome: 'O', units: [unit('A'), unit('B')] };
    const b = { outcome: 'O', units: [{ proves_goal: false, waits_for: ['a', 'z'], paths: ['b/', 'a/'], task: 'do B', key: 'B' }, unit('A')], title: 'T' };
    expect(unitSetHash(a)).toBe(unitSetHash(b));
  });

  it('changes when a path order, a task or a check changes', () => {
    const base = { title: 'T', outcome: 'O', units: [unit('A')] };
    const hash = unitSetHash(base);
    expect(unitSetHash({ ...base, units: [unit('A', { paths: ['a/', 'b/'] })] })).not.toBe(hash);
    expect(unitSetHash({ ...base, units: [unit('A', { task: 'other' })] })).not.toBe(hash);
    expect(unitSetHash({ ...base, units: [unit('A', { check: 'true' })] })).not.toBe(hash);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });
});
