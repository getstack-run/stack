/**
 * Told when a person's AI app has just completed a connection to the MCP server (its first tokens were issued). STACK's hosted
 * deployment opens a new person's first agent account here; an install does nothing, which is `NO_CONNECTION_LISTENER`.
 *
 * It is called after the tokens are committed and is never awaited: whatever it does or fails to do, the connection stands.
 */
export interface McpConnection {
  operatorId: string;
  /** The team member who connected, or null for the account's owner. */
  memberId: string | null;
  clientId: string;
}

export interface ConnectionListener {
  /** Never throws. */
  connected(connection: McpConnection): Promise<void>;
}

export const NO_CONNECTION_LISTENER: ConnectionListener = {
  async connected() {},
};
