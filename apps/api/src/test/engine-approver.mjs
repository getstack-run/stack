// A person at the machine deciding approvals, kept running: `stack-engine approvals approve` builds every service of the install for
// each approval it decides (seconds each), and a conformance run decides dozens. This process builds them once and decides each
// approval id it reads on stdin the way that command does (the owner of the account decides, `host-<id>` trace), answering one line
// per id: `@approver ok <id>` or `@approver error <id> <reason>` (the services log to stdout too, so the answers are marked). The command itself is still run by the first approval of a conformance run
// (identity-conformance-support.ts), so the command stays under test. Test harness only; the install's environment is this process's.
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = join(fileURLToPath(new URL('../../dist/', import.meta.url)));
const { loadSecretFiles, governanceApprovals } = await import('@stack/shared');
loadSecretFiles();
const { eq } = await import('drizzle-orm');
const { createServices } = await import(pathToFileURL(join(dist, 'config', 'services.js')).href);
const services = await createServices(null);
process.stdout.write('@approver ready\n');

for await (const line of createInterface({ input: process.stdin })) {
  const approvalId = line.trim();
  if (!approvalId) continue;
  try {
    const [row] = await services.db.select().from(governanceApprovals).where(eq(governanceApprovals.id, approvalId)).limit(1);
    if (!row) throw new Error('no such approval');
    await services.operatorDecision.decideGovernance({
      operatorId: row.operator_id,
      approvalId,
      decision: 'approve',
      authoredBy: { kind: 'operator_owner', operator_id: row.operator_id },
      auditContext: { trace_id: `host-${approvalId}`, span_id: approvalId, operator_id: row.operator_id, agent_id: 'host_admin', passport_jti: 'none' },
    });
    process.stdout.write(`@approver ok ${approvalId}\n`);
  } catch (error) {
    process.stdout.write(`@approver error ${approvalId} ${String(error?.message ?? error).replace(/\s+/g, ' ')}\n`);
  }
}
process.exit(0);
