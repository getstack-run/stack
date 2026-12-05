import type { Services } from '../../config/services.js';
import { agentDetectorMode } from '../../lib/agent-detector-mode.js';
import type {
  EarlyInputScan,
  ParsedProxyRequest,
  ProxyHttpRequest,
  VerifiedProxyPassport,
} from './types.js';

/**
 * In enforced mode the scan starts here, while the remaining gates run,
 * so the L3 classifier has the most time before the request ends. The
 * verdict refuses nothing in any mode (`recordOnly`): it is recorded, and
 * the L3 verdict when it lands. The body is final (parsed and bound to
 * this Passport and connection above). Nothing is recorded until the scan
 * is finished at step 6a (input-scan.ts); a request refused before then
 * aborts it (onResponse hook in server.ts), which cancels the classifier
 * call and releases its budget hold.
 */
export async function startEarlyInputScan(
  services: Services,
  request: ProxyHttpRequest,
  parsedRequest: ParsedProxyRequest,
  verified: VerifiedProxyPassport,
): Promise<EarlyInputScan | null> {
  const { input } = parsedRequest;
  const { operatorId, agentId, jti } = verified;
  // An account's agent scans as its owner's controls say, not by its Passport's mode.
  const detection = await agentDetectorMode(services, operatorId, agentId, verified.mode, 'proxy.call');
  const earlyInputScan = detection.mode === 'enforced' && input.body !== undefined && input.body !== null
    ? services.detector.beginInputScan({
        ctx: { operatorId, agentId, passportJti: jti, tier: request.operatorTier, ...detection },
        body: input.body,
        fieldPath: 'body',
        recordOnly: true,
        metadata: {
          request_method: input.method,
          request_service: input.service,
        },
      })
    : null;
  if (earlyInputScan) request.pendingInputScanAbort = () => earlyInputScan.abort();
  return earlyInputScan;
}
