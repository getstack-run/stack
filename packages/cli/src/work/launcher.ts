import { chmodSync, mkdirSync, rmdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * A launcher for `resume` that needs no npm: a one-line script that runs this CLI's own entry with the node that runs the watcher.
 * `npx` fails in a sandbox that may not write the npm cache or reach the network; this does not.
 */

export type LauncherPlatform = 'win32' | 'darwin' | 'linux';

export const launcherDir = (home: string): string => join(home, '.stack', 'bin');
export const launcherName = (platform: LauncherPlatform): string => (platform === 'win32' ? 'stack-resume.cmd' : 'stack-resume');
export const launcherPath = (home: string, platform: LauncherPlatform): string => join(launcherDir(home), launcherName(platform));

/** Characters cmd.exe reads inside a quoted word: a percent sign is doubled, a quote cannot be in a path it runs. */
const forCmd = (text: string): string => text.replaceAll('%', '%%').replaceAll('"', '');
const forSh = (text: string): string => `'${text.replaceAll("'", "'\\''")}'`;

export function launcherContent(platform: LauncherPlatform, nodePath: string, entry: string): string {
  if (platform === 'win32') return `@echo off\r\n"${forCmd(nodePath)}" "${forCmd(entry)}" resume %*\r\n`;
  return `#!/bin/sh\nexec ${forSh(nodePath)} ${forSh(entry)} resume "$@"\n`;
}

/** Writes the launcher (executable on systems with modes) and returns its path. */
export function writeLauncher(home: string, platform: LauncherPlatform, nodePath: string, entry: string): string {
  const path = launcherPath(home, platform);
  mkdirSync(launcherDir(home), { recursive: true });
  writeFileSync(path, launcherContent(platform, nodePath, entry), { encoding: 'utf8', mode: 0o755 });
  try {
    chmodSync(path, 0o755);
  } catch {
    /* a file system with no modes */
  }
  return path;
}

export function removeLaunchers(home: string): void {
  for (const platform of ['win32', 'darwin', 'linux'] as const) rmSync(launcherPath(home, platform), { force: true });
  try {
    rmdirSync(launcherDir(home));
  } catch {
    /* the folder holds something else, or is gone */
  }
}
