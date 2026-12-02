# Changelog: STACK Work Units

This specification follows semantic versioning. A major version changes what a conforming implementation must do with a set, a hash or a lease; a minor version adds optional members, states or answers that an existing implementation can ignore; a patch version corrects wording. The shapes in `schemas/` are generated from the reference implementation, and the vectors in `vectors/` are the expected answers of the rules.

## 1.0.0 - 2026-12-01

Initial public release.

- The unit and the set of units a plan becomes: the members and the rules of each, the closed list of reasons a document is refused, and the limits.
- The states of a unit and of a set, the attempt and its outcomes, and "blocked" as a derived fact.
- The canonical form of a set, the set hash and the check hash, byte for byte, with vectors.
- Signing by a person, which binds every check to the hash that was read, and the rule that a check runs only when its hash is the signed one.
- Handing out under an exclusive lease: the order, what a session that holds a unit is given, and the answers when there is nothing to give.
- The lease: its members, liveness, lazy settlement of a lapse, release and take-over.
- Handing in: the check result, the judge and its steps, a unit with no check that waits for a person, and the acceptance record with its payload hash.
- Split into two to four children, and the rule for a parent that has a check.
- Security considerations: what a check is, first-run approval, clean checkout, environment, redaction, the judge's threat model and untrusted text.
- Informative appendices: repository keys and claim area overlap.
- JSON Schemas for the documents and the bodies, and the `work-units` suite of the conformance kit.
