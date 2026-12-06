# Changelog: STACK OAuth Server Profile

This specification follows semantic versioning. A major version changes what a conforming implementation must accept or reject; a minor version adds optional fields, endpoints or values that existing implementations can ignore; a patch version corrects wording.

## 2.2.0 - 2026-12-05

- Changed: a refresh token lives 90 days from its last use instead of 30. Each refresh still renews it, and rotation, reuse detection and revocation are unchanged.

## 2.1.0 - 2026-11-21

- Changed: a sign-in for the directory resource is granted the directory's whole set of scopes whenever it names any of them, instead of only those it named. The consent page and the token response's `scope` say what was granted.

## 2.0.0 - 2026-10-25

- Removed: the scopes `partner-grants:read` and `partner-grants:write`, with the partner grants they governed. A request that names either is `invalid_scope`.

## 1.0.0 - 2026-10-24

Initial public release.

- The profile of OAuth 2.1 STACK's authorization server implements, and what it leaves out.
- Discovery, client identification by metadata document and by registration, redirect URI rules, resources and scopes.
- Authorization code with PKCE S256, refresh with rotation and reuse detection, the device grant, token exchange for a Passport, token formats and lifetimes, revocation, and the flat OAuth error shape.
