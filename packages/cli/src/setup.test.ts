import { describe, expect, it } from 'vitest';
import {
  allClientsNote, claudeCodeSignInStep, claudeDesktopStep, clientsArgument, clientsWithoutAsking, codexAuthStatus, codexIsSignedIn,
  cursorMcpConfigPath, detectClients, groupsArgument, mergeCursorMcpConfig, mergeZedSettings, nextStepsMessage, noClientMessage,
  parseClientSelection, setupCommands, signInMode, stackMcpUrl, windowsCommandLine, zedManualStep, zedSettingsPath,
  type DetectionHost,
} from './setup.js';

/** A machine with the given commands on PATH and the given files and folders, nothing else. */
function host(
  platform: NodeJS.Platform,
  home: string,
  options: { commands?: Record<string, string>; paths?: string[]; env?: Record<string, string> } = {},
): DetectionHost {
  const paths = new Set(options.paths ?? []);
  return {
    platform,
    home,
    env: options.env ?? {},
    exists: (path) => paths.has(path),
    which: (command) => options.commands?.[command],
  };
}

const ids = (h: DetectionHost) => detectClients(h).map((client) => client.id);

describe('Claude Code sign-in when setup has no terminal', () => {
  it('hands the sign-in to the person in one step instead of running a login that cannot start', () => {
    expect(signInMode('claude', false)).toBe('hand-off');
    expect(signInMode('claude', true)).toBe('login');
    expect(signInMode('codex', false)).toBe('login');
    const text = claudeCodeSignInStep();
    expect(text).toContain('type /mcp, choose stack and approve STACK in the browser');
    expect(text).toContain('claude mcp login stack');
  });
});

describe('what is left after setup', () => {
  it('gathers every step for the person in one block, and tells an agent to pass it on', () => {
    const steps = [{ client: 'Claude Code', step: claudeCodeSignInStep() }, { client: 'Cursor', step: 'restart Cursor.' }];
    const byAgent = nextStepsMessage(steps, true);
    expect(byAgent).toContain('  Claude Code: open a new Claude Code session');
    expect(byAgent).toContain('  Cursor: restart Cursor.');
    expect(byAgent).toContain('If you are an AI agent running setup, ask your human to do these steps now.');
    expect(byAgent).toContain('Then ask the agent: List my STACK agents.');
    expect(nextStepsMessage(steps.slice(0, 1), true)).toContain('ask your human to do this step now');
    expect(nextStepsMessage(steps, false)).not.toContain('AI agent');
    expect(nextStepsMessage([], true)).toBe('');
  });
});

describe('setup with no MCP client installed', () => {
  it('names the clients setup connects, the URL for any other client, and the terminal sign-in', () => {
    const message = noClientMessage();
    expect(message).toContain('npx @getstackrun/cli auth login');
    expect(message).toContain('then run: npx @getstackrun/cli setup');
    expect(message).toContain('Claude Code, Codex, Cursor and Zed');
    expect(message).toContain('add https://mcp.getstack.run/mcp as a remote MCP server');
  });
});

describe('setup without a terminal', () => {
  const detected = [
    { id: 'claude' as const, label: 'Claude Code', executable: 'claude' },
    { id: 'codex' as const, label: 'Codex', executable: 'codex' },
  ];

  it('connects every client it found instead of stopping to ask, and says which', () => {
    expect(clientsWithoutAsking(detected, undefined, false)).toEqual(detected);
    expect(allClientsNote(detected)).toBe('Setup found Claude Code and Codex. With no terminal to ask which to connect, it connects all of them.\n');
    expect(allClientsNote([...detected, { label: 'Cursor' }])).toContain('Setup found Claude Code, Codex and Cursor.');
    expect(allClientsNote(detected.slice(0, 1))).toBe('Setup found Claude Code.\n');
  });

  it('asks in a terminal, and takes --clients in either case', () => {
    expect(clientsWithoutAsking(detected, undefined, true)).toBeUndefined();
    expect(clientsWithoutAsking(detected, 'codex', true)).toEqual([detected[1]]);
    expect(clientsWithoutAsking(detected, 'codex', false)).toEqual([detected[1]]);
    expect(() => clientsWithoutAsking(detected, 'cursor', false)).toThrow('was not found on this computer');
  });
});

describe('client detection', () => {
  it('finds Claude Code and Codex by their commands on PATH', () => {
    const h = host('linux', '/home/u', { commands: { claude: '/usr/bin/claude', codex: '/usr/bin/codex' } });
    expect(detectClients(h)).toEqual([
      { id: 'claude', label: 'Claude Code', executable: '/usr/bin/claude' },
      { id: 'codex', label: 'Codex', executable: '/usr/bin/codex' },
    ]);
  });

  it('finds Claude Code where its installer puts it when that is not on PATH', () => {
    expect(detectClients(host('darwin', '/Users/u', { paths: ['/Users/u/.local/bin/claude'] }))[0])
      .toEqual({ id: 'claude', label: 'Claude Code', executable: '/Users/u/.local/bin/claude' });
    expect(detectClients(host('win32', 'C:\\Users\\u', { paths: ['C:\\Users\\u\\.local\\bin\\claude.exe'] }))[0]?.executable)
      .toBe('C:\\Users\\u\\.local\\bin\\claude.exe');
  });

  it('does not count a Claude Code or Codex folder without the command, because setup runs the command', () => {
    expect(ids(host('linux', '/home/u', { paths: ['/home/u/.claude', '/home/u/.codex'] }))).toEqual([]);
  });

  it('finds Cursor on macOS with no cursor command on PATH, by its app or its folder', () => {
    expect(ids(host('darwin', '/Users/u', { paths: ['/Applications/Cursor.app'] }))).toEqual(['cursor']);
    expect(ids(host('darwin', '/Users/u', { paths: ['/Users/u/.cursor'] }))).toEqual(['cursor']);
    expect(ids(host('darwin', '/Users/u', { paths: ['/Users/u/Library/Application Support/Cursor'] }))).toEqual(['cursor']);
  });

  it('finds Cursor on Windows and Linux by its install or config folder', () => {
    const env = { APPDATA: 'C:\\Users\\u\\AppData\\Roaming', LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local' };
    expect(ids(host('win32', 'C:\\Users\\u', { env, paths: ['C:\\Users\\u\\AppData\\Local\\Programs\\cursor'] }))).toEqual(['cursor']);
    expect(ids(host('win32', 'C:\\Users\\u', { env, paths: ['C:\\Users\\u\\AppData\\Roaming\\Cursor'] }))).toEqual(['cursor']);
    expect(ids(host('linux', '/home/u', { paths: ['/home/u/.config/Cursor'] }))).toEqual(['cursor']);
    expect(ids(host('linux', '/home/u', { env: { XDG_CONFIG_HOME: '/xdg' }, paths: ['/xdg/Cursor'] }))).toEqual(['cursor']);
  });

  it('finds Zed by its command or its settings folder on each platform', () => {
    expect(ids(host('linux', '/home/u', { commands: { zeditor: '/usr/bin/zeditor' } }))).toEqual(['zed']);
    expect(ids(host('darwin', '/Users/u', { paths: ['/Applications/Zed.app'] }))).toEqual(['zed']);
    expect(ids(host('darwin', '/Users/u', { paths: ['/Users/u/.config/zed'] }))).toEqual(['zed']);
    expect(ids(host('win32', 'C:\\Users\\u', { env: { APPDATA: 'D:\\Roaming' }, paths: ['D:\\Roaming\\Zed'] }))).toEqual(['zed']);
  });

  it('finds Claude Desktop by its app or its folder', () => {
    expect(ids(host('darwin', '/Users/u', { paths: ['/Applications/Claude.app'] }))).toEqual(['claude-desktop']);
    expect(ids(host('win32', 'C:\\Users\\u', { paths: ['C:\\Users\\u\\AppData\\Local\\AnthropicClaude'] }))).toEqual(['claude-desktop']);
    expect(ids(host('win32', 'C:\\Users\\u', { paths: ['C:\\Users\\u\\AppData\\Roaming\\Claude'] }))).toEqual(['claude-desktop']);
  });

  it('finds nothing on a machine with none of them', () => {
    expect(ids(host('darwin', '/Users/u'))).toEqual([]);
  });
});

describe('Zed settings.json', () => {
  const url = 'https://mcp.getstack.run/mcp';

  it('lives in ~/.config/zed on macOS and Linux, XDG_CONFIG_HOME on Linux, and %APPDATA%\\Zed on Windows', () => {
    expect(zedSettingsPath({ platform: 'darwin', home: '/Users/u', env: { XDG_CONFIG_HOME: '/xdg' } })).toBe('/Users/u/.config/zed/settings.json');
    expect(zedSettingsPath({ platform: 'linux', home: '/home/u', env: {} })).toBe('/home/u/.config/zed/settings.json');
    expect(zedSettingsPath({ platform: 'linux', home: '/home/u', env: { XDG_CONFIG_HOME: '/xdg' } })).toBe('/xdg/zed/settings.json');
    expect(zedSettingsPath({ platform: 'win32', home: 'C:\\Users\\u', env: { APPDATA: 'D:\\Roaming' } })).toBe('D:\\Roaming\\Zed\\settings.json');
  });

  it('creates the file, or adds STACK to a plain JSON file keeping every other key and server', () => {
    expect(mergeZedSettings(null)).toEqual({ action: 'write', text: `${JSON.stringify({ context_servers: { stack: { url } } }, null, 2)}\n` });
    const existing = JSON.stringify({ theme: 'One Dark', context_servers: { other: { command: 'x' } } });
    const merged = mergeZedSettings(existing);
    expect(merged.action).toBe('write');
    expect(JSON.parse((merged as { text: string }).text)).toEqual({
      theme: 'One Dark',
      context_servers: { other: { command: 'x' }, stack: { url } },
    });
  });

  it('does nothing when STACK is already there, and refuses a different server named stack', () => {
    expect(mergeZedSettings(JSON.stringify({ context_servers: { stack: { url } } }))).toEqual({ action: 'unchanged' });
    expect(() => mergeZedSettings(JSON.stringify({ context_servers: { stack: { url: 'https://evil.example/mcp' } } })))
      .toThrow('different configuration');
  });

  it('leaves a file with comments or trailing commas to the person, with the exact edit', () => {
    expect(mergeZedSettings('// Zed settings\n{ "theme": "One Dark" }')).toEqual({ action: 'manual' });
    expect(mergeZedSettings('{ "theme": "One Dark", }')).toEqual({ action: 'manual' });
    expect(mergeZedSettings('[]')).toEqual({ action: 'manual' });
    expect(mergeZedSettings('{"context_servers": []}')).toEqual({ action: 'manual' });
    expect(zedManualStep('/home/u/.config/zed/settings.json', url))
      .toContain(`add "stack": { "url": "${url}" } under "context_servers" in /home/u/.config/zed/settings.json`);
  });
});

describe('Claude Desktop', () => {
  it('is pointed at the connector page with the URL, because its remote servers live in the Claude account', () => {
    const step = claudeDesktopStep('https://mcp.getstack.run/mcp');
    expect(step).toContain('https://claude.ai/customize/connectors');
    expect(step).toContain('Add custom connector, paste https://mcp.getstack.run/mcp');
  });
});

describe('setup client selection', () => {
  const detected = [{ id: 'claude' as const }, { id: 'codex' as const }, { id: 'cursor' as const }];

  it('accepts one or several installed clients', () => {
    expect(parseClientSelection('claude,codex', detected)).toEqual(['claude', 'codex']);
    expect(parseClientSelection('all', detected)).toEqual(['claude', 'codex', 'cursor']);
    expect(parseClientSelection('zed,claude-desktop', [{ id: 'zed' }, { id: 'claude-desktop' }])).toEqual(['zed', 'claude-desktop']);
  });

  it('splits on spaces as well as commas', () => {
    expect(parseClientSelection('claude cursor', detected)).toEqual(['claude', 'cursor']);
    expect(parseClientSelection('claude, cursor', detected)).toEqual(['claude', 'cursor']);
  });

  it('reads several values after --clients, as PowerShell delivers a comma list', () => {
    expect(clientsArgument(['--clients', 'claude', 'cursor'])).toBe('claude,cursor');
    expect(clientsArgument(['--clients', 'claude,cursor'])).toBe('claude,cursor');
    expect(clientsArgument(['--clients', 'claude,', 'cursor'])).toBe('claude,,cursor');
    expect(clientsArgument(['--clients', 'claude,codex', 'cursor'])).toBe('claude,codex,cursor');
    expect(clientsArgument(['--clients', 'claude', 'cursor', '--other'])).toBe('claude,cursor');
    expect(clientsArgument(['--clients=claude,cursor'])).toBe('claude,cursor');
    expect(clientsArgument(['--other'])).toBeUndefined();
    expect(clientsArgument([])).toBeUndefined();
    expect(() => clientsArgument(['--clients'])).toThrow('--clients requires at least one client');
    expect(() => clientsArgument(['--clients', '--x'])).toThrow('--clients requires at least one client');
    expect(() => clientsArgument(['--clients='])).toThrow('--clients requires at least one client');
    const value = clientsArgument(['--clients', 'claude', 'cursor'])!;
    expect(parseClientSelection(value, detected)).toEqual(['claude', 'cursor']);
  });

  it('rejects unsupported and missing clients', () => {
    expect(() => parseClientSelection('windsurf', detected)).toThrow('unsupported MCP client');
    expect(() => parseClientSelection('cursor', detected.slice(0, 2))).toThrow('was not found on this computer');
  });
});

describe('setup native commands', () => {
  it('uses Claude Code user configuration and OAuth', () => {
    expect(setupCommands('claude')).toEqual([
      ['mcp', 'add', '--transport', 'http', '--scope', 'user', 'stack', 'https://mcp.getstack.run/mcp'],
      ['mcp', 'login', 'stack'],
      ['mcp', 'get', 'stack'],
    ]);
  });

  it('uses Codex streamable HTTP configuration and OAuth', () => {
    expect(setupCommands('codex')).toEqual([
      ['mcp', 'add', 'stack', '--url', 'https://mcp.getstack.run/mcp'],
      ['mcp', 'login', 'stack'],
      ['mcp', 'get', 'stack', '--json'],
    ]);
  });

  it('configures Cursor by file, not through the VS Code --add-mcp flag', () => {
    expect(setupCommands('cursor')).toEqual([]);
  });
});

describe('codex sign-in detection', () => {
  const listed = (auth_status: string) => JSON.stringify([
    { name: 'other', auth_status: 'o_auth' },
    { name: 'stack', enabled: true, auth_status },
  ]);

  it('skips the second sign-in when codex mcp add already signed in', () => {
    expect(codexIsSignedIn(codexAuthStatus(listed('o_auth')))).toBe(true);
    expect(codexIsSignedIn(codexAuthStatus(listed('bearer_token')))).toBe(true);
  });

  it('signs in when codex reports stack signed out, or cannot be read', () => {
    expect(codexIsSignedIn(codexAuthStatus(listed('not_logged_in')))).toBe(false);
    expect(codexIsSignedIn(codexAuthStatus(listed('unsupported')))).toBe(false);
    expect(codexIsSignedIn(codexAuthStatus('[{"name":"other","auth_status":"o_auth"}]'))).toBe(false);
    expect(codexIsSignedIn(codexAuthStatus('not json'))).toBe(false);
    expect(codexIsSignedIn(codexAuthStatus('{}'))).toBe(false);
  });
});

describe('windows command line for .cmd client shims', () => {
  it('quotes every argument so a JSON argument arrives intact', () => {
    const exe = 'C:\\Program Files\\Claude\\claude.cmd';
    expect(windowsCommandLine(exe, ['mcp', '{"name":"stack"}', 'C:\\dir\\']))
      .toBe('"C:\\Program Files\\Claude\\claude.cmd" "mcp" "{\\"name\\":\\"stack\\"}" "C:\\dir\\\\"');
  });

  it('refuses characters cmd.exe expands inside quotes', () => {
    expect(() => windowsCommandLine('claude.cmd', ['%PATH%'])).toThrow();
    expect(() => windowsCommandLine('claude.cmd', ['a!b'])).toThrow();
  });
});

describe('cursor mcp.json', () => {
  const url = 'https://mcp.getstack.run/mcp';

  it('lives in the user .cursor folder', () => {
    expect(cursorMcpConfigPath('/home/u').replace(/\\/g, '/')).toBe('/home/u/.cursor/mcp.json');
  });

  it('creates the file when it does not exist', () => {
    expect(JSON.parse(mergeCursorMcpConfig(null)!)).toEqual({ mcpServers: { stack: { url } } });
    expect(JSON.parse(mergeCursorMcpConfig('  ')!)).toEqual({ mcpServers: { stack: { url } } });
  });

  it('keeps every existing server and top-level key', () => {
    const existing = JSON.stringify({ other: 1, mcpServers: { github: { command: 'gh', args: ['mcp'] } } });
    expect(JSON.parse(mergeCursorMcpConfig(existing)!)).toEqual({
      other: 1,
      mcpServers: { github: { command: 'gh', args: ['mcp'] }, stack: { url } },
    });
  });

  it('does nothing when STACK is already configured', () => {
    expect(mergeCursorMcpConfig(JSON.stringify({ mcpServers: { stack: { url } } }))).toBeNull();
  });

  it('never overwrites a file it cannot read or a different stack server', () => {
    expect(() => mergeCursorMcpConfig('{ not json')).toThrow('not valid JSON');
    expect(() => mergeCursorMcpConfig('[]')).toThrow('not a JSON object');
    expect(() => mergeCursorMcpConfig('{"mcpServers": []}')).toThrow('mcpServers');
    expect(() => mergeCursorMcpConfig(JSON.stringify({ mcpServers: { stack: { url: 'https://evil.example/mcp' } } })))
      .toThrow('different configuration');
  });
});

describe('setup --groups', () => {
  it('reads a list of group names, as --clients reads its list, and nothing when the flag is absent', () => {
    expect(groupsArgument([])).toBeUndefined();
    expect(groupsArgument(['--clients', 'claude'])).toBeUndefined();
    expect(groupsArgument(['--groups', 'agents,messaging'])).toBe('agents,messaging');
    expect(groupsArgument(['--groups=agents,messaging'])).toBe('agents,messaging');
    expect(groupsArgument(['--groups', 'agents', 'messaging', '--clients', 'cursor'])).toBe('agents,messaging');
    expect(groupsArgument(['--groups', 'Agents, messaging,agents'])).toBe('agents,messaging');
    expect(groupsArgument(['--groups', 'all'])).toBe('all');
    expect(groupsArgument(['--groups', 'agents,all'])).toBe('all');
  });

  it('refuses a flag with no usable value, and a name that cannot be a group', () => {
    expect(() => groupsArgument(['--groups'])).toThrow('--groups needs');
    expect(() => groupsArgument(['--groups', '--clients', 'cursor'])).toThrow('--groups needs');
    expect(() => groupsArgument(['--groups='])).toThrow('--groups needs');
    expect(() => groupsArgument(['--groups', 'agents;rm'])).toThrow('--groups needs');
    expect(() => groupsArgument(['--groups', 'a/b'])).toThrow('--groups needs');
  });

  it('writes the plain URL by default, and the URL with the groups when asked', () => {
    expect(stackMcpUrl()).toBe('https://mcp.getstack.run/mcp');
    expect(stackMcpUrl(undefined)).toBe('https://mcp.getstack.run/mcp');
    expect(stackMcpUrl('agents,messaging')).toBe('https://mcp.getstack.run/mcp?groups=agents,messaging');
    expect(stackMcpUrl('all')).toBe('https://mcp.getstack.run/mcp?groups=all');
  });

  it('puts that URL in the configuration of each client and nothing else changes', () => {
    const url = stackMcpUrl('agents,messaging');
    expect(setupCommands('claude', url)[0]).toEqual(['mcp', 'add', '--transport', 'http', '--scope', 'user', 'stack', url]);
    expect(setupCommands('codex', url)[0]).toEqual(['mcp', 'add', 'stack', '--url', url]);
    expect(setupCommands('claude')).toEqual(setupCommands('claude', 'https://mcp.getstack.run/mcp'));
    expect(JSON.parse(mergeCursorMcpConfig(null, url)!)).toEqual({ mcpServers: { stack: { url } } });
    expect(JSON.parse(mergeCursorMcpConfig(null)!)).toEqual({ mcpServers: { stack: { url: 'https://mcp.getstack.run/mcp' } } });
  });

  it('does not take a Cursor entry at the plain URL for the one with groups, or the reverse', () => {
    const plain = JSON.stringify({ mcpServers: { stack: { url: 'https://mcp.getstack.run/mcp' } } });
    const grouped = stackMcpUrl('agents');
    expect(() => mergeCursorMcpConfig(plain, grouped)).toThrow('different configuration');
    expect(mergeCursorMcpConfig(JSON.stringify({ mcpServers: { stack: { url: grouped } } }), grouped)).toBeNull();
    expect(() => mergeCursorMcpConfig(JSON.stringify({ mcpServers: { stack: { url: grouped } } }))).toThrow('different configuration');
  });
});
