// Stage 6: load the calling agent and scan the new tool output of the request
// for prompt injection. The scan labels and records; it never refuses the call.

import type { FastifyRequest } from 'fastify';
import { NotFoundError } from '@stack/shared';
import type { Services } from '../../config/services.js';
import { agentDetectorMode } from '../../lib/agent-detector-mode.js';
import type { LlmHandlerConfig } from './provider-configs.js';
import type { AdmittedCall, GatewayAgent } from './types.js';

export async function scanInboundMessages(
  services: Services,
  request: FastifyRequest,
  config: LlmHandlerConfig,
  call: AdmittedCall,
): Promise<GatewayAgent> {
  const { body, jti, agentId, operatorId, mode } = call;
  // 6. Inbound prompt-injection scan. DetectorService.scanInput runs
  //    the local L1+L2 patterns on the new tool output (role tool, and
  //    Anthropic tool_result blocks). The owner's own words in a user
  //    turn, the system prompt and assistant messages are not read.
  //    A finding is recorded as a security event; the call goes on.
  //
  //    PII redaction is a separate concern that runs at step 8 below
  //    (mutate-then-forward via PiiRedactor). When there is no new
  //    tool output, there is nothing outside to scan.
  const untrusted = services.llmGateway.extractUntrustedText({
    provider: config.provider,
    body,
  });
  // The mutation flags below read the agent row.
  const agent = await services.agent.getById(agentId, operatorId);
  if (!agent) {
    throw new NotFoundError('agent', agentId);
  }
  if (untrusted.untrustedCount > 0) {
    // An account's agent scans in the mode its owner's controls say.
    const detection = await agentDetectorMode(services, operatorId, agentId, mode, 'model.call');
    // No model call is refused for a verdict, so the scan records only: the
    // finding says it blocked nothing. Tool output is content from outside
    // that the agent reads, so a finding never blocks the agent, and the paid
    // classifier never runs on it.
    await services.detector.scanInput({
      ctx: {
        operatorId,
        agentId,
        passportJti: jti,
        tier: request.operatorTier,
        ...detection,
      },
      body: untrusted.text,
      fieldPath: 'messages',
      recordOnly: true,
      thirdPartyContent: true,
      agentReads: true,
      metadata: {
        request_service: config.provider,
        request_method: 'POST',
        model: body.model,
        scanned_roles: untrusted.scannedRoles,
      },
    });
  }
  return agent;
}
