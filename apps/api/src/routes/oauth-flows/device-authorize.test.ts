import { describe, expect, it } from 'vitest';
import Fastify from 'fastify';
import { handleDeviceAuthorize } from './device-authorize.js';
import type { OAuthFlowContext } from './context.js';

// A device code is a sign-in a person approves on STACK's page for a program they cannot see. It is never given to a
// client named by an address (a metadata document), whose borrowed name could make a phished approval look like a
// well-known app's. A registered client gets one whatever grants it listed, as the open OAuth profile says (7.4).

const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';

type Client = { id: string; grant_types: string[]; metadata_url: string | null };

function appFor(client: Client | undefined) {
  const inserted: unknown[] = [];
  const db = {
    query: {
      oauthClients: { findFirst: async () => client },
      oauthDeviceCodes: { findFirst: async () => undefined },
    },
    insert: () => ({ values: async (row: unknown) => { inserted.push(row); } }),
  };
  const app = Fastify();
  app.post('/oauth/device/authorize', (request, reply) => handleDeviceAuthorize({ db } as unknown as OAuthFlowContext, request, reply));
  const call = (clientId: string) => app.inject({ method: 'POST', url: '/oauth/device/authorize', payload: { client_id: clientId } });
  return { app, call, inserted };
}

describe('POST /oauth/device/authorize', () => {
  it('gives a device code to a client registered for the device grant, as the CLI is', async () => {
    const { app, call, inserted } = appFor({ id: 'client_cli', grant_types: [DEVICE, 'refresh_token'], metadata_url: null });
    const response = await call('client_cli');
    expect(response.statusCode).toBe(200);
    expect(response.json()).toHaveProperty('user_code');
    expect(inserted).toHaveLength(1);
    await app.close();
  });

  it('gives one to a client registered with the default grants, as the conformance kit registers (OA40)', async () => {
    const { app, call, inserted } = appFor({ id: 'client_web', grant_types: ['authorization_code', 'refresh_token'], metadata_url: null });
    const response = await call('client_web');
    expect(response.statusCode).toBe(200);
    expect(inserted).toHaveLength(1);
    await app.close();
  });

  it('refuses a client named by a metadata document even when its document lists the device grant', async () => {
    const url = 'https://app.example.com/oauth/client.json';
    const { app, call, inserted } = appFor({ id: url, grant_types: [DEVICE], metadata_url: url });
    const response = await call(url);
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: 'unauthorized_client' });
    expect(inserted).toHaveLength(0);
    await app.close();
  });

  it('answers invalid_client for a client nobody registered', async () => {
    const { app, call } = appFor(undefined);
    expect((await call('client_nobody')).statusCode).toBe(401);
    await app.close();
  });
});
