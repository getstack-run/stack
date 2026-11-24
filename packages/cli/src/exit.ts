import { exit as nativeExit } from 'node:process';

// How a command ends the run with a non-zero code. `process.exit()` while a connection is still closing crashes Node 24
// on Windows ("Assertion failed: !(handle->flags & UV_HANDLE_CLOSING) ... async.c"), after the error was already printed.
// The entry point turns graceful exit on: `exit` then records the code in `process.exitCode` and unwinds to the entry
// point, so the process ends by itself once its handles are closed. Anything that imports a command directly (a test)
// keeps the plain `process.exit`.

let graceful = false;

/** The unwinding that stands for "the run is over"; the entry point swallows it, after the code is set. */
export class CliExit extends Error {
  constructor(readonly code: number) {
    super(`exit ${code}`);
    this.name = 'CliExit';
  }
}

export function isCliExit(error: unknown): error is CliExit {
  return error instanceof CliExit;
}

/** Called once by the entry point before it runs a command. */
export function endRunsGracefully(): void {
  graceful = true;
}

export function exit(code = 0): never {
  if (!graceful) return nativeExit(code);
  process.exitCode = code;
  throw new CliExit(code);
}
