# Changelog

All notable changes to the STACK Record Format are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versioning

This specification uses [semantic versioning](https://semver.org/). A change that would make a previously valid record invalid, or that changes the meaning of an existing member, is a major version. Added optional members, new claim types and new codes for new conditions are minor versions. Corrections and clarifications are patch versions.

`envelope_version` and `pack_version` are the wire versions, written into the data itself, and the audit `hash_version` is the wire version of the audit chain. Wire changes are additive for at least 24 months from the first release of each wire version: only optional members may be added, and nothing is removed, renamed, retyped or given a new meaning. Breaking a wire version after that period requires a new version number, a published migration window and the re-signing of affected historical claims.

## 3.0.0 - 2026-12-09

Major, because a pack that a 2.x verifier accepts on the strength of the key sets it carries is no longer valid: every accepted signature must now chain to a trusted root.

- Trust anchoring (4.9): trusted roots (pinned in the verifier, supplied by the caller as trust anchors, or added by a signed trust root list), and the rule that a key carried in the pack is never trusted for being there. A signature by a key that does not chain to a root is `KEY_NOT_ANCHORED` and the pack is not valid.
- `pack_version` 2: `verification_material.operator_key_certificates`, one root-signed certificate per operator key with its validity window, checked at the export time for the pack claim and the audit anchor and at `issued_at` for each claim. A version 2 pack requires a co-signature by a trusted root (`COSIGNATURE_REQUIRED`), which attests the export time. Producers write version 2.
- `pack_version` 1 packs verify only when every signing key is itself a trusted root, in practice when the caller supplies the operator key as a trust anchor.
- Signed trust root lists, with an expiry, loaded from a file or fetched over HTTPS; the root's signature, never the transport, makes a list trusted.
- New error codes `NO_TRUST_ROOT`, `TRUST_ANCHOR_INVALID`, `TRUST_ROOT_LIST_INVALID`, `TRUST_ROOT_LIST_EXPIRED`, `KEY_CERTIFICATE_INVALID`, `KEY_NOT_ANCHORED` and `COSIGNATURE_REQUIRED`; new checks `trust-roots`, `operator-key-certificates` and `key-anchoring`; the result's `anchored` member.
- The `fresh_jwks` option and the `--fresh-jwks` flag are removed; the reference command line gains `--trust-anchor`, `--include-pinned-roots`, `--trust-roots` and `--fetch-trust-roots`.
- The conformance fixtures name the trust anchors and lists each is checked against, and add forged, expired, legacy, rotated and tampered-list cases.

## 2.0.0 - 2026-11-22

Major, because version 1.0.0 told a verifier to treat any `hash_version` other than 1 or 2 as a hash mismatch: a 1.x verifier rejects every entry written under version 3, so writing version 3 is a change that makes a conforming 1.x verifier stop conforming.

- Audit hash version 3: every member of version 2 in the same order, then `actor_kind` and `actor_id`, so who acted on an entry is tamper-evident. Entries written under versions 1 and 2 are unchanged and verify exactly as before; entries written from now on are version 3.

## 1.0.0 - 2026-10-21

Initial public release.

- Claim envelope, `envelope_version` 1: members, constraints, the `stack://` subject URI grammar and the receipt slot.
- COSE_Sign1 profile: EdDSA (`alg` `-8`), protected header labels 1 (`alg`), 4 (`kid`, UTF-8 bytes) and 16 (`typ`, `stack/claim+cose`), CBOR payload carrying the envelope, `Sig_structure1` construction and base64url transport.
- Key identifiers and key set resolution: operator claim keys and STACK system keys, the two public JWKS locations, inline key sets in packs, and the rules for which key set may sign which claim.
- `claim_hash` as the SHA-256 of the COSE message bytes; co-signatures and the `operator_attestation`, `agent_self` and `witness` roles.
- Canonical JSON and the encoding rules used for hashes.
- Audit hash chain: entry hash versions 1 and 2 with their exact member order, the genesis value, per-operator `prev_entry_hash` linkage, claim binding, the chain head and the signed head.
- Merkle rule for claim sets: unpaired nodes promoted unchanged, single-leaf root equals the leaf, defined empty root.
- Evidence pack format, `pack_version` 1: manifest, `content_hash`, pack claim, scope kinds, schema pinning and inline schemas, `supersedes`, external anchors, cross-tenant references and review claim identifiers.
- Verifier outcomes: the ordered verification procedure, the full error and warning code lists, the `valid` and `complete` verdicts, the default, strict, ignore-unknown and air-gap modes, and the exit codes of the reference command line.
- Optional activity reconstruction from a verified mission pack.
- Conformance levels 1 to 3 and the conformance kit contract.
- JSON Schemas for the envelope, manifest, pack claim, co-signature, receipt and each claim type.
