// The Mission an agent reads with GET /v1/missions/:id, as the route sends it, is the fixture the CLI's runner tests read
// (packages/cli/src/runner-mission.fixture.json): the runner tells a completed Mission from a revoked one by these fields, so
// its tests must use the route's real shape. UPDATE_FIXTURE=1 writes the fixture again.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { errorHandler } from '../middleware/error-handler.js';

vi.mock('../middleware/auth.js', () => ({
  createAuthMiddleware: () => async (request: Record<string, unknown>) => {
    request['operatorId'] = 'op_owner';
    request['operatorTier'] = 'enterprise';
    request['agentId'] = 'agt_runner';
  },
}));
vi.mock('../middleware/meter.js', () => ({ meterAction: vi.fn(async () => {}) }));

import { registerMissionsRoutes } from './missions.js';

const FIXTURE = resolve(dirname(fileURLToPath(import.meta.url)), '../../../../packages/cli/src/runner-mission.fixture.json');

const apps: ReturnType<typeof Fastify>[] = [];
afterEach(async () => { await Promise.all(apps.splice(0).map(app => app.close())); });

/** A Mission the runner opened and its run's command then completed. */
function completedView() {
  return {
    mission_id: 'ms_runner1', assigned_agent_id: 'agt_runner', authorization_digest: null, operator_id: 'op_owner',
    claim_id: 'pc_runner1', passport_jti: 'jti_runner1', intent_summary: 'runner: run for wake wke_1', intent_services: [],
    expected_counterparties: [], max_actions: null, max_dropoff_bytes: null, coverage_cap_cents: null, max_duration_seconds: 4200,
    max_concurrent_intents: null, max_actions_per_service: null, cap_behavior: 'pause', coverage_cap_period: null, cap_time_zone: null,
    paused_at: null, paused_cap: null, paused_service: null, making_orders_up_to_cents: null, baseline_profile: null,
    expected_output_shape: null, recipient_pins: null,
    started_at: new Date('2026-12-20T10:00:00.000Z'), expires_at: new Date('2026-12-20T11:10:00.000Z'),
    completed_at: new Date('2026-12-20T10:20:00.000Z'), revoked_at: null, revoked_reason: null, terminal_state: 'completed_successful',
  };
}

describe('the Mission an agent reads back', () => {
  it('is the shape the runner tests use', async () => {
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(errorHandler);
    registerMissionsRoutes(app, {
      mission: { findById: async () => completedView(), getCapUsage: async () => null, readOutput: async () => null },
      fleetRepo: { missionSummary: async () => null },
      agent: { getById: async () => ({}) },
      audit: { write: async () => {} },
      entitlements: { controlsEnabled: async () => true },
    } as never);
    await app.ready();
    const response = await app.inject({ method: 'GET', url: '/v1/missions/ms_runner1', headers: { authorization: 'Bearer agent' } });
    expect(response.statusCode).toBe(200);
    const body = response.json() as Record<string, unknown>;
    if (process.env['UPDATE_FIXTURE'] === '1') writeFileSync(FIXTURE, `${JSON.stringify(body, null, 2)}\n`);
    expect(body).toEqual(JSON.parse(readFileSync(FIXTURE, 'utf8')));
    // What the runner reads: there is no `status` field.
    expect(body).not.toHaveProperty('status');
    expect(body).toMatchObject({ terminal_state: 'completed_successful', revoked_at: null });
  });
});
