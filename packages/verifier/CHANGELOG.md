# Changelog

## 1.0.0 (unreleased)

Breaking. Records are checked against trusted roots, never against the keys
they carry (spec/record/SPEC.md 3.0.0, section 4.9).

- Every signature must chain to a trusted root: a root pinned in this build
  (`PINNED_TRUST_ROOTS`), a key passed with `--trust-anchor` / `trustAnchors`
  (which replace the pinned roots unless `--include-pinned-roots` /
  `includePinnedRoots`), or a key added by a signed trust root list
  (`--trust-roots`, `--fetch-trust-roots`, `trustRootLists`). A signature that
  does not chain is `KEY_NOT_ANCHORED` and the record is not valid; the command
  line exits `1`.
- This build pins STACK's production deployment key `stack-passport-v1`
  (RFC 7638 thumbprint `qS4dK8blaV5aGSFgtAVjIsQb5Kqjwe6aqnXpji3cpt8`).
- Version 2 records: operator key certificates signed by a root, checked at
  the export time and at each claim's `issued_at`, and a required root
  co-signature (`COSIGNATURE_REQUIRED`).
- Version 1 records verify only when the trust anchor holds their operator key.
- New error codes `NO_TRUST_ROOT`, `TRUST_ANCHOR_INVALID`,
  `TRUST_ROOT_LIST_INVALID`, `TRUST_ROOT_LIST_EXPIRED`,
  `KEY_CERTIFICATE_INVALID`, `KEY_NOT_ANCHORED`, `COSIGNATURE_REQUIRED`; the
  result's `anchored` member.
- Removed: `--fresh-jwks` (exits `2`) and the `freshJwks` option (throws).
- New exports: `fetchTrustRootList`, `verifyTrustRootList`,
  `verifyOperatorKeyCertificate`, `jwkThumbprint`, `PINNED_TRUST_ROOTS`.
