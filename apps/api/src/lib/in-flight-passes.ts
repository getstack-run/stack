// The passes a runner has started and not yet finished, so that stopping the runner can wait for them.
//
// A runner's stop function clears its timer; a pass that is already running goes on with its statements and its calls. Whoever stops a
// runner and then closes what the pass uses (the database, Redis) must wait for the pass first, or the pass fails against a closed
// pool and reports a failure that is only the shutdown. `track` remembers a pass until it settles, and `settled` waits for every one.

export class InFlightPasses {
  private readonly running = new Set<Promise<void>>();

  /** Remembers `pass` until it settles. A pass that fails is its runner's to report; here it only ends. */
  track(pass: Promise<unknown>): void {
    const ended: Promise<void> = pass.then(
      () => undefined,
      () => undefined,
    ).finally(() => {
      this.running.delete(ended);
    });
    this.running.add(ended);
  }

  /** How many passes are running now. */
  get count(): number {
    return this.running.size;
  }

  /** Resolves when no pass is running (passes that start while it waits are waited for too). */
  async settled(): Promise<void> {
    while (this.running.size > 0) await Promise.all([...this.running]);
  }
}
