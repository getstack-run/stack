// The engine's own background runners, started after the server listens. They run on the one machine that holds the
// runner lease (lib/runner-leader.ts); the deployment's runners are started beside them through `ApiExtension.runners`.

import type { JobObserver } from '@stack/shared';
import type { Services } from './services.js';
import type { RunnerLeader } from '../lib/runner-leader.js';
import { startControlEventsRunner } from './control-events-runner.js';
import { startSsoDomainRunner } from './sso-domain-runner.js';
import { startDecisionEndsRunner } from './decision-ends-runner.js';

/** Starts the engine's runners; returns the function that stops them. */
export function startEngineRunners(services: Services, observeJob: JobObserver | undefined, leader: RunnerLeader | undefined): () => Promise<void> {
  // The control socket's record: each customer's events, delivered signed and in order. Not gated: a pass delivers one
  // customer's batch after another, so one machine could not match what every machine did, and its idle cost is one statement.
  const stopControlEvents = startControlEventsRunner(services, observeJob);
  // The verified e-mail domains of single sign-on: their DNS records looked up again, lapsed ones released.
  const stopSsoDomains = startSsoDomainRunner(services, observeJob, leader);
  // Pending items whose time ran out (approvals, held actions' reviews, authority requests, unresolved proxied writes)
  // end, and the agent that waited on each is told.
  const stopDecisionEnds = startDecisionEndsRunner(services, observeJob, leader);
  return async () => {
    await Promise.all([stopControlEvents(), stopSsoDomains(), stopDecisionEnds()]);
  };
}
