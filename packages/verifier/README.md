# @getstackrun/verify

Offline verifier for STACK Signed records. It checks that every signature
chains to a trusted root, and checks hashes, exact claim links, and record
completeness. It has zero STACK runtime dependencies.

## Docs for agents

How-to guides for every STACK service and for controls are published as markdown. The list is at https://getstack.run/llms.txt, and one service's guide is at https://getstack.run/docs/account/<service>.md (for example https://getstack.run/docs/account/email.md).

## Install

```bash
npx @getstackrun/verify pack.json
```

Or as a library:

```bash
npm install @getstackrun/verify
```

## CLI

```
stack-verify <pack.json> [flags]
stack-verify - < pack.json       # stdin

--air-gap                  use embedded material; external trust can stay incomplete
--strict                   fail on any claim_type without an inline schema
--ignore-unknown           skip unknown claim_types with one warning
--trust-anchor <file>      root keys you trust (JWKS, array or one JWK); replaces
                           the pinned roots; repeatable
--include-pinned-roots     keep the pinned roots beside --trust-anchor
--trust-roots <file>       a signed trust root list; repeatable
--fetch-trust-roots <url>  fetch a signed trust root list over https (not with --air-gap)
--activity                 reconstruct mission activity from signed claim envelopes
--replay                   compatibility alias for --activity
--json                     machine-readable output
--help                     this text
```

Exit code: `0` on `valid: true`, `1` on `valid: false` (including any
signature that does not chain to a trusted root), `2` on a usage error or an
unreadable trust file. `--fresh-jwks` was removed in 1.0.0 and exits `2`.

## Trust model

A Signed record carries the keys that signed it, so the record alone proves
only that it agrees with itself: anyone can make a key, sign a record with it
and embed the key. The verifier therefore trusts no key because the record
carries it. Every signature must chain to a **trusted root**
(spec/record/SPEC.md, section 4.9):

- **Roots.** Ed25519 keys built into this package (`PINNED_TRUST_ROOTS`), or
  the keys you pass with `--trust-anchor` / `trustAnchors`, which replace them
  (add `--include-pinned-roots` to keep both). A self-managed deployment passes
  its own deployment key here.
- **Operator key certificates.** A version 2 record carries, for each operator
  key, a certificate signed by a root: operator id, kid, key thumbprint and
  validity window. The record claim and the audit anchor must fall inside the
  window at the export time, each claim at its `issued_at`. Version 2 also
  requires a root co-signature, which attests the export time.
- **Rotation.** A signed trust root list (`--trust-roots`,
  `--fetch-trust-roots`, `trustRootLists`) adds roots when a pinned root or
  trust anchor signed it and it has not expired. Fetching it over HTTPS adds
  no trust; the signature does.
- **Version 1 records** carry no certificates and verify only when the trust
  anchor holds their operator key itself; otherwise they report
  `KEY_NOT_ANCHORED`.

Any signature that does not chain to a root is `KEY_NOT_ANCHORED`, and the
record is not valid. With no root at all (a build with no pinned key and no
`--trust-anchor`) the result is `NO_TRUST_ROOT`.

## Library

```ts
import { verifyPack } from '@getstackrun/verify';
import { readFileSync } from 'node:fs';

const manifest = JSON.parse(readFileSync('pack.json', 'utf8'));
const roots = JSON.parse(readFileSync('trusted-roots.json', 'utf8')).keys;
const result = await verifyPack(manifest, { airGap: true, trustAnchors: roots });

if (result.valid) {
  console.log(`Pack ${result.pack_id} verifies: ${result.claim_count} claims`);
} else {
  for (const err of result.errors) {
    console.error(`[${err.code}] ${err.message}`);
  }
}
```

## What this verifies

The verifier checks the integrity of a Signed record and that every signature
chains to a trusted root. It does not claim that all facts are independently
true. Offline checks use the signed COSE envelopes, the trusted roots, the
operator key certificates, inline schemas, and the audit chain head signature.

Per the producer's threat model, the verifier confirms:

0. **Trust** — the trusted roots and any trust root lists are usable, and
   each operator key certificate is signed by a root for this operator.
1. **Manifest shape** — `pack_version` 1 or 2, required fields present
   (certificates at version 2).
2. **Pack-claim signature** — primary COSE_Sign1 verifies under a
   certified operator key valid at export, or a root.
3. **Co-signatures** — each STACK signature verifies under a root against
   the same payload bytes. Version 2 requires one; at version 1 a missing
   signature makes the result incomplete.
4. **Content hash** — sha256 over the canonical manifest with `claim`
   + `co_signatures` stripped matches `EvidencePackClaim.content_hash`.
5. **Merkle root** — recomputed over ordered claim_hashes matches
   `EvidencePackClaim.merkle_root`.
6. **Per-claim signatures** — every inner envelope verifies under a
   certified operator key valid at its `issued_at`.
7. **Per-claim hashes** — sha256(envelope_cose) matches the row's
   claim_hash.
8. **Schema content hashes** — each entry in `schemas_inline` hashes to
   its own `content_hash` and matches the corresponding
   `schema_versions` pin (`envelope` or `by_claim_type`). A pin that is the
   all-zero placeholder (older packs) or has no inline schema to recompute
   is reported as `SCHEMA_HASH_NOT_ATTESTED` or `SCHEMA_PIN_UNCHECKED`: the
   result stays valid and is marked incomplete. A pin that disagrees with
   its inline schema fails.
9. **Unknown-claim-type handling** — claims whose claim_type lacks an
   inline schema are flagged (default), failed (`--strict`), or
   silently skipped (`--ignore-unknown`).
10. **Audit chain anchor** — `head_signature`, by a certified operator key or
    a root, verifies over the canonical (head_hash + head_at_ms) tuple.
11. **Exact relationships** — claim count, claim IDs, review revisions,
    signed decisions, checkpoints, detector alerts, and prior reviews match.
12. **Completeness** — missing external anchors and placeholder audit proofs
    produce `valid: true` and `complete: false`.
13. **Activity** — `--activity` reconstructs mission activity and reviews
    from the included signed claim envelopes. `--replay` is the same command.

## What this does NOT verify

- **Revocation freshness.** The pack carries a snapshot of revocation
  state at export time. For live revocation, hit the operator's
  passport-verify endpoint with a cached decorator.
- **External anchor availability.** The current verifier does not fetch an
  anchor permalink. It reports the result as incomplete.
- **Placeholder audit proofs.** The producer can include placeholder proof
  rows. The verifier reports the result as incomplete.
- **Operator + STACK collusion.** A coordinated bad actor controlling
  both signing keys can produce a self-consistent false pack. This
  is the same trust model as any two-party attestation.
- **Root compromise.** A compromised root can certify any operator key until
  the verifier stops trusting it. A pinned root is removed only by a new
  release of this package; a root you pass with `--trust-anchor` is your own
  choice and responsibility.

## License

Apache-2.0.
