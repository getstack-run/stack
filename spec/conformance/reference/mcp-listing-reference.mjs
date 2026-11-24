// A reference MCP server of the listing rules (spec/mcp-tools/SPEC.md section 11), over the MCP
// TypeScript SDK and nothing of STACK's. It registers every tool of a catalog as a no-op, lists
// the ones a session is for, carries the load-on-demand hint, and sends
// `notifications/tools/list_changed` when a change of pieces changes the list. With `onDemand` (the
// default) a new session lists a small core and the loader, and loading switches the rest on. It is
// what an implementation of section 11 needs to be, in about a page.

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { DEFAULT_LOADER, DIRECTORY_MONEY_TOOLS } from '../src/mcp-listing.mjs';

const ALWAYS_LOAD = 'anthropic/alwaysLoad';

/** The rules of section 11: what a session CAN list. */
function listed(tool, session) {
  if (tool.audience === 'owner') return session.audience === 'owner';
  if (tool.audience === 'agent' && session.audience !== 'agent') return false;
  if (tool.pieces.length === 0) return true;
  return tool.pieces.some((piece) => session.pieces.has(piece));
}

/** The reference's core: the tools that are not rarely used. A deployment chooses its own. */
const inCore = (tool) => !tool.on_demand;

/**
 * Build the `open` function the mcp-listing suite takes, over a catalog (the `tools` of tools.json).
 * `options.onDemand` (default true) makes a new session list the core and the loader; false lists everything the rules give.
 * The other options turn one deliberate defect on, for the kit's own negative controls.
 * @param {object[]} catalog
 * @param {{ onDemand?: boolean, listEverything?: boolean, neverNotify?: boolean, alwaysLoadTrue?: boolean, narrowDirectory?: boolean, callUnlisted?: boolean, startWithEverything?: boolean, loadIgnoresPieces?: boolean }} [defects]
 */
export function referenceOpen(catalog, defects = {}) {
  const onDemand = defects.onDemand !== false;
  return async function open({ audience, pieces, profile }) {
    const state = { audience, pieces: new Set(pieces), loaded: false };
    const server = new McpServer({ name: 'reference', version: '0.0.0' });
    const registered = new Map();
    const inProfile = (tool) => tool.profiles.includes(profile);
    let loaderEntry;
    for (const tool of catalog.filter(inProfile)) {
      const hint = profile === 'standard' && tool.on_demand ? { [ALWAYS_LOAD]: false } : defects.alwaysLoadTrue && profile === 'standard' ? { [ALWAYS_LOAD]: true } : undefined;
      const entry = server.registerTool(
        tool.name,
        {
          title: tool.title ?? tool.name,
          description: tool.description ?? tool.name,
          inputSchema: {},
          annotations: tool.annotations ?? {},
          ...(hint ? { _meta: hint } : {}),
        },
        tool.name === DEFAULT_LOADER
          ? async () => {
              // Loading changes only what the session lists: one notice when the list changes.
              state.loaded = true;
              if (apply() && !defects.neverNotify) server.sendToolListChanged();
              return { content: [{ type: 'text', text: '{}' }] };
            }
          : async () => ({ content: [{ type: 'text', text: '{}' }] }),
      );
      if (tool.name === DEFAULT_LOADER) loaderEntry = entry;
      else registered.set(tool.name, { entry, tool });
    }
    const apply = () => {
      let changed = false;
      for (const { entry, tool } of registered.values()) {
        // The directory profile is narrowed only by client: this server cannot identify one, so it leaves out the money tools.
        const visible = profile === 'directory' || !onDemand || defects.startWithEverything || state.loaded || inCore(tool);
        const rules = defects.loadIgnoresPieces && state.loaded ? tool.audience !== 'owner' || state.audience === 'owner' : listed(tool, state);
        const on = defects.listEverything ? true : profile === 'directory' ? !DIRECTORY_MONEY_TOOLS.includes(tool.name) : rules && visible;
        if (entry.enabled !== on) {
          changed = true;
          // A plain assignment sends nothing: exactly one notice is sent below.
          entry.enabled = on;
        }
      }
      return changed;
    };
    // The loader is listed to a session that loads on demand and to no other.
    if (loaderEntry) loaderEntry.enabled = onDemand;
    apply();

    const client = new Client({ name: 'listing-suite', version: '0.0.0' });
    const handlers = [];
    client.setNotificationHandler(ToolListChangedNotificationSchema, async () => {
      for (const handler of handlers) handler();
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    return {
      async listTools() {
        const out = [];
        let cursor;
        do {
          const page = await client.listTools(cursor ? { cursor } : undefined);
          out.push(...page.tools);
          cursor = page.nextCursor;
        } while (cursor);
        return out;
      },
      async callTool(name, args) {
        if (defects.callUnlisted) return { content: [], isError: false };
        return client.callTool({ name, arguments: args });
      },
      onToolListChanged(handler) {
        handlers.push(handler);
      },
      ...(onDemand && profile === 'standard' && loaderEntry
        ? {
            async loadAll() {
              await client.callTool({ name: DEFAULT_LOADER, arguments: { groups: ['all'] } });
              await new Promise((resolve) => setTimeout(resolve, 20));
            },
          }
        : {}),
      async setPieces(next) {
        state.pieces = new Set(next);
        if (apply() && !defects.neverNotify) server.sendToolListChanged();
      },
      async close() {
        await client.close();
      },
    };
  };
}
