import { describe, expect, it } from 'vitest';
import { MCP_SURFACE_DIRECTORY, MCP_SURFACE_HEADER, OAUTH_RESOURCE_MCP, OAUTH_RESOURCE_MCP_DIRECTORY } from '@stack/shared';
import { isDirectorySurface } from './directory-surface.js';

describe('isDirectorySurface', () => {
  it('is true for a token granted for the directory resource', () => {
    expect(isDirectorySurface({ oauthResource: OAUTH_RESOURCE_MCP_DIRECTORY, headers: {} })).toBe(true);
  });

  it('is true when the MCP server marks the call as a directory session, whoever the bearer is', () => {
    expect(isDirectorySurface({ headers: { [MCP_SURFACE_HEADER]: MCP_SURFACE_DIRECTORY } })).toBe(true);
    expect(isDirectorySurface({ headers: { [MCP_SURFACE_HEADER]: ` ${MCP_SURFACE_DIRECTORY.toUpperCase()} ` } })).toBe(true);
    expect(isDirectorySurface({ headers: { [MCP_SURFACE_HEADER]: [MCP_SURFACE_DIRECTORY] } })).toBe(true);
  });

  it('is false for a /mcp token, an API key and a call with no mark', () => {
    expect(isDirectorySurface({ oauthResource: OAUTH_RESOURCE_MCP, headers: {} })).toBe(false);
    expect(isDirectorySurface({ headers: {} })).toBe(false);
    expect(isDirectorySurface({ headers: { [MCP_SURFACE_HEADER]: 'standard' } })).toBe(false);
  });
});
