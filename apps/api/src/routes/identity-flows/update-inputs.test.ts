import { describe, expect, it } from 'vitest';
import { TrustDomainUpdateInput } from './spiffe.js';
import { WimseIssuerUpdateInput } from './wimse.js';

// An update names only what it changes: a field left out keeps the stored value. The mapping policy has a default
// when a trust domain or issuer is created; an update that leaves it out must not read as "set it to that default",
// or every edit of a display name would wipe who each workload maps to.
describe('identity flow updates leave out what they do not change', () => {
  it('a trust domain update without a mapping policy carries none', () => {
    const input = TrustDomainUpdateInput.parse({ display_name: 'renamed' });
    expect(input).toEqual({ display_name: 'renamed' });
    expect('spiffe_id_mapping_policy_json' in input).toBe(false);
  });

  it('a WIMSE issuer update without a mapping policy carries none', () => {
    const input = WimseIssuerUpdateInput.parse({ display_name: 'renamed' });
    expect(input).toEqual({ display_name: 'renamed' });
    expect('workload_id_mapping_policy_json' in input).toBe(false);
  });

  it('a mapping policy that is given is kept, an empty one included', () => {
    expect(TrustDomainUpdateInput.parse({ spiffe_id_mapping_policy_json: {} })).toEqual({ spiffe_id_mapping_policy_json: {} });
    expect(WimseIssuerUpdateInput.parse({ workload_id_mapping_policy_json: { 'wimse://example.com/w': { agent_id: 'agt_1' } } }))
      .toEqual({ workload_id_mapping_policy_json: { 'wimse://example.com/w': { agent_id: 'agt_1' } } });
  });
});
