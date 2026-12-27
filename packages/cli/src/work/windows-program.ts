import { win32 } from 'node:path';

/** A program of Windows itself by its full path: by its name alone Windows would first look in the folder the command runs in. */
export const windowsProgram = (...parts: string[]): string => win32.join(process.env['SystemRoot'] ?? 'C:\\Windows', 'System32', ...parts);
export const powershellPath = (): string => windowsProgram('WindowsPowerShell', 'v1.0', 'powershell.exe');
