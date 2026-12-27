import { spawn } from 'node:child_process';
import { powershellPath } from './windows-program.js';

/** One notification of the operating system, for a person who has no terminal open. Fixed text only: nothing of a session or an account. */

export interface NotifyCommand {
  program: string;
  args: string[];
}

const plain = (text: string): string => text.replace(/[^A-Za-z0-9 .,:@/-]/g, '');

/** The program that shows a notification on this platform. The text is cut to plain characters, since two of the three read it as script. */
export function notifyCommand(platform: NodeJS.Platform, title: string, body: string): NotifyCommand {
  const [head, text] = [plain(title), plain(body)];
  if (platform === 'darwin') return { program: 'osascript', args: ['-e', `display notification "${text}" with title "${head}"`] };
  if (platform !== 'win32') return { program: 'notify-send', args: [head, text] };
  // Shown under Windows PowerShell's own app id: a notification needs a registered one, and the CLI registers none.
  const script = [
    "$ErrorActionPreference='Stop'",
    '[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]',
    '$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)',
    "$t=$x.GetElementsByTagName('text')",
    `[void]$t.Item(0).AppendChild($x.CreateTextNode('${head}'))`,
    `[void]$t.Item(1).AppendChild($x.CreateTextNode('${text}'))`,
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show([Windows.UI.Notifications.ToastNotification]::new($x))",
  ].join(';');
  return { program: powershellPath(), args: ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', script] };
}

/** Shows it and forgets it: a machine with no such program is told through `resume` and `watch status` instead. */
export function notify(title: string, body: string, platform: NodeJS.Platform = process.platform): void {
  try {
    const { program, args } = notifyCommand(platform, title, body);
    const child = spawn(program, args, { stdio: 'ignore', windowsHide: true });
    child.on('error', () => undefined);
    child.unref();
  } catch {
    /* the warning is also printed by `resume` and `watch status` */
  }
}
