import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { accessRevokedScan } from './access-revoked.checks.js';

// Every place that ends a credential of an operator other than a Passport, or makes the API refuse a bearer that was valid,
// either announces it on `stack:revoked` (`announceAccessRevoked`, or a Passport revocation that publishes), or is on a list
// below with the reason it needs no announcement of its own. The scans below look for WRITES (a column set, a repository
// method called), not for one spelling of a function, so a new writer fails here until it is announced or listed, and a
// service that remembers a bearer for a few seconds is never left holding one that has ended. This file scans the engine's
// files; a deployment's own files are scanned by the same checks (`access-revoked.checks.ts`) in a test of its own.

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = join(here, '..', '..', '..');
const { read, writersOf, filesWhere, expectAccounted } = accessRevokedScan(repo, (path) => !path.includes('/hosted/'));

describe('every writer of a bearer is accounted for', { timeout: 60_000 }, () => {
  it('OAuth refresh tokens (the family an access token carries) are revoked or deleted only where it is announced', () => {
    expectAccounted('oauth_refresh_tokens', /update\(oauthRefreshTokens\)[\s\S]{0,300}revoked_at|delete\(oauthRefreshTokens\)/, {
      'apps/api/src/services/oauth-grant-state.ts': { by: 'apps/api/src/routes/oauth-flows/revocation.ts', needle: 'announceAccessRevoked(' },
      'packages/vault/src/services/member-service.ts': { by: 'apps/api/src/routes/members.ts', needle: 'announceAccessRevoked(' },
      'packages/vault/src/services/operator-service.ts': { by: 'apps/api/src/routes/operators.ts', needle: 'announceAccessRevoked(' },
      'packages/vault/src/services/email-change-service.ts': { by: 'apps/api/src/routes/operator-email-change-public.ts', needle: 'announceAccessRevoked(' },
      'packages/vault/src/repositories/operator-repo.ts': { by: 'packages/vault/src/services/operator-erasure-service.ts', needle: 'announceInaccessible' },
    });
  });

  it('a replay of a refresh token revokes the family only where the refresh route announces it', () => {
    expect(read(join(repo, 'apps/api/src/routes/oauth-flows/refresh-grant.ts'))).toContain('announceAccessRevoked(');
  });

  it("the owner's session revision is rotated only where it is announced", () => {
    expectAccounted('owner_session_revision', /owner_session_revision\s*:\s*(randomUUID|ids\.|crypto)/, {
      'packages/vault/src/services/email-change-service.ts': { by: 'apps/api/src/routes/operator-email-change-public.ts', needle: 'announceAccessRevoked(' },
    });
  });

  it('no engine file ends a Console session (a dashboard session family): the Console is the hosted deployment\'s', () => {
    expectAccounted('dashboard sessions', /update\(dashboardSessionFamilies\)|delete\(dashboardSessionFamilies\)|dashboardSessions\.revoke\(/, {});
  });

  it("an account's tier, admin flag or platform-staff flag is written only where it is announced or cannot change what a bearer is told", () => {
    expectAccounted('tier, admin and staff flags', /update\(operators\)\s*\.set\(\{[^}]*\b(tier|is_admin|is_platform_staff)\b/, {
      'packages/vault/src/repositories/operator-repo.ts': {
        reason:
          'updateStripeIds keeps the legacy tier with the allowance snapshot: the answer of /v1/auth/context (the principal, the staff flag, the OAuth resource and client) carries no tier, and no meter reads one',
      },
    });
  });

  it("an agent's key is replaced, or its status or Passport block set, only where it is announced (its Passports revoked on the channel, or the announcer called)", () => {
    expectAccounted('agents', /update\((agents|agentRows)\)\s*\.set\(\{[^}]*\b(status|passport_blocked|pubkey)\b|\.updateStatus\(|\bservices\.agent\.update\(/, {
      'apps/api/src/routes/agents.ts': { by: 'apps/api/src/routes/agents.ts', needle: "input.status === 'suspended'" },
      'apps/api/src/config/wiring/missions.ts': { by: 'apps/api/src/config/wiring/missions.ts', needle: "kind: 'agent'" },
      'packages/vault/src/services/agent-service.ts': { by: 'apps/api/src/routes/agents.ts', needle: "revokeAllForAgent(request.params.id, 'Agent deleted')" },
      'packages/vault/src/repositories/agent-repo.ts': { reason: 'the repository the agent service writes through: the service and its callers are listed above' },
      'packages/vault/src/repositories/operator-decision-repo.ts': { by: 'packages/vault/src/services/operator-decision-service.ts', needle: 'agentEnded?.(' },
      'packages/vault/src/repositories/passport-repo.ts': { by: 'packages/vault/src/services/passport/revoke.ts', needle: "type: 'bulk_agent'" },
      'packages/vault/src/services/fleet-service.ts': { reason: 'enrolling a key opens access (a fleet member enrols its public key): nothing that was valid ends' },
    });
  });

  it('the decision that blocks or suspends an agent is announced by the wiring that builds the service', () => {
    expect(read(join(repo, 'apps/api/src/config/wiring/evidence.ts'))).toContain("agentEnded: (operatorId) => announceAccessRevoked(deps.redis, { operatorId, kind: 'agent' })");
  });

  it("no engine file changes an agent account's status: agent accounts are the hosted deployment's", () => {
    expectAccounted('agent accounts', /update\(agentAccounts\)\s*\.set\(\{[^}]*\bstatus\b/, {});
  });

  it('team members change status, role or access only where it is announced, or without ending anything that was valid', () => {
    expectAccounted('team members', /update\(teamMembers\)\s*\.set\(\{[^}]*\b(status|role|allowed_connections|api_key_hash|sso_issuer)\b/, {
      'packages/vault/src/repositories/member-repo.ts': { by: 'apps/api/src/routes/members.ts', needle: 'announceAccessRevoked(' },
      'packages/vault/src/services/member-service.ts': { by: 'apps/api/src/routes/members.ts', needle: 'announceAccessRevoked(' },
    });
  });

  it('every call of a member removal or access change is a route that announces it, or one that ends nothing that was valid', () => {
    const callers = filesWhere((source) => /\bservices\.member\.(revoke|updateAccess)\(/.test(source));
    const accounted: Record<string, string> = {
      'apps/api/src/routes/members.ts': 'announces both (a change of access and a removal)',
      'apps/api/src/routes/partner.ts': 'takes back the invitation of an address whose mail failed: that member never became active',
    };
    expect(callers.filter((c) => !(c in accounted))).toEqual([]);
    expect(read(join(repo, 'apps/api/src/routes/members.ts'))).toContain('announceAccessRevoked(');
  });
});

describe('credentials that end are announced', { timeout: 60_000 }, () => {
  it('announces at every place that ends an OAuth token, an MCP session, an API key, a member, an agent or an account', () => {
    const announcing = [
      'apps/api/src/routes/oauth-flows/refresh-grant.ts',
      'apps/api/src/routes/oauth-flows/revocation.ts',
      'apps/api/src/routes/operators.ts',
      'apps/api/src/routes/members.ts',
      'apps/api/src/routes/partner.ts',
      'apps/api/src/routes/agents.ts',
      'apps/api/src/config/wiring/operators-and-billing.ts',
      'apps/api/src/config/wiring/missions.ts',
      'apps/api/src/config/wiring/evidence.ts',
    ];
    for (const file of announcing) expect(read(join(repo, file)), file).toContain('announceAccessRevoked(');
    // How many kinds each announces: members twice (a change of access and a removal).
    expect(read(join(repo, 'apps/api/src/routes/members.ts')).split('announceAccessRevoked(').length - 1).toBe(2);
    // The announcing sites that matter for an agent say `agent`.
    for (const file of ['apps/api/src/routes/agents.ts', 'apps/api/src/config/wiring/missions.ts', 'apps/api/src/config/wiring/evidence.ts']) {
      expect(read(join(repo, file)), file).toContain("kind: 'agent'");
    }
  });

  it('lists every place that replaces an API key, with why it needs no announcement of its own', () => {
    const writers = filesWhere((source) => /api_key_hash\s*:\s*(?!null\b)hash|set\(\{\s*api_key_hash/.test(source) || /replaceChildApiKey|set\(\{ api_key_hash/.test(source));
    const reasons: Record<string, string> = {
      'apps/api/src/config/self-managed.ts': 'creates an account: nothing earlier to end',
      'packages/vault/src/repositories/operator-repo.ts': 'replaceChildApiKey is announced by the partner route that calls it; the other write only rehashes the same key',
      'packages/vault/src/services/partner-tenant-service.ts': 'create (nothing earlier) and rotateKey (announced by the partner route)',
    };
    expect(writers.filter((w) => !(w in reasons))).toEqual([]);
  });

  it('ends no account (suspended, soft deleted, deleted) except at places that announce it', () => {
    const closers = filesWhere((source) => /status:\s*'(suspended|soft_deleted|deleted)'/.test(source) && /\.update\(operators\)|tx\s*\.update\(operators\)|\.update\(operators\)/.test(source));
    const reasons: Record<string, string> = {
      'packages/vault/src/repositories/operator-repo.ts': 'revokeChild: the partner route revokes every Passport of the account (bulk_operator) in the same call',
      'packages/vault/src/services/operator-erasure-service.ts': 'announceInaccessible after the commit of every erasure attempt',
    };
    expect(closers.filter((c) => !(c in reasons))).toEqual([]);
  });

  it('keeps the helper honest: the engine scan reads engine files only', () => {
    expect(writersOf(/announceAccessRevoked\(/).filter((path) => path.includes('/hosted/'))).toEqual([]);
  });
});
