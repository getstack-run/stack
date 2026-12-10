/** An outside service that failed, and what it answered: fixed words and codes only, never a message, a URL or an id. */
export interface UpstreamFault {
  /** The service's name as a fixed word (`redis`, a provider id). */
  service: string;
  /** What it answered, as a short code (`http_500`, `timeout`, `unreachable`). */
  code: string;
  /** The service's own error code, when it gave one. */
  detail?: string;
}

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
  /**
   * The outside service whose own failure this was (not a refusal for money, which is `refusedBy`): its name and a short code
   * for what it answered, for the deployment to tell its own staff. Not enumerable, so it never reaches the wire, a log line or
   * a serialisation; the engine only passes it on to the deployment.
   */
  public readonly upstream!: UpstreamFault | undefined;

  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 500,
    public readonly details?: Record<string, unknown>,
    options: { stackSide?: boolean; refusedBy?: string; upstream?: UpstreamFault } = {},
  ) {
    super(message);
    this.name = 'StackError';
    this.stackSide = options.stackSide === true;
    Object.defineProperty(this, 'refusedBy', { value: options.refusedBy, enumerable: false });
    Object.defineProperty(this, 'upstream', { value: options.upstream, enumerable: false });
  }
}
