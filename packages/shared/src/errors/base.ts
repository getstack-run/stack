export class StackError extends Error {
  /**
   * True when the deployment itself could not serve the request and nothing ran (a dependency it relies on, its own
   * limits). Not that the caller did anything wrong, so a metered action refused with it is handed back to the caller's
   * allowance. The error says so itself; nothing lists codes.
   */
  public readonly stackSide: boolean;
  /**
   * The outside service whose refusal this was, when the deployment could not serve the request because its own account there
   * could not pay (a provider id, for the deployment to tell the customer when it works again). Not enumerable, so it never reaches
   * the wire, a log line or a serialisation; the engine only passes it on to the deployment.
   */
  public readonly refusedBy!: string | undefined;

  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 500,
    public readonly details?: Record<string, unknown>,
    options: { stackSide?: boolean; refusedBy?: string } = {},
  ) {
    super(message);
    this.name = 'StackError';
    this.stackSide = options.stackSide === true;
    Object.defineProperty(this, 'refusedBy', { value: options.refusedBy, enumerable: false });
  }
}
