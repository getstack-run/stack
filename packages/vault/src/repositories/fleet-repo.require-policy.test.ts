import { describe, expect, it } from 'vitest';
import { NotFoundError } from '@stack/shared';
import { FleetRepository } from './fleet-repo.js';

// The owner's own reads and changes of a fleet policy answer a missing one as a plain 404 with a message; the runtime's
// refusal of a fleet that is not live stays the bare Forbidden.
function repoHolding(rows: Array<{ id: string }>): FleetRepository {
  const query = { from: () => query, where: async () => rows };
  const db = { select: () => query };
  return new FleetRepository(db as never);
}

describe('FleetRepository.requirePolicy', () => {
  it('answers 404 with the id for a policy the operator does not hold', async () => {
    const error = await repoHolding([]).requirePolicy('op_1', 'flp_missing').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(NotFoundError);
    expect((error as NotFoundError).statusCode).toBe(404);
    expect((error as NotFoundError).message).toBe('Fleet policy not found: flp_missing');
  });

  it('passes for a policy the operator holds', async () => {
    await expect(repoHolding([{ id: 'flp_1' }]).requirePolicy('op_1', 'flp_1')).resolves.toBeUndefined();
  });
});
