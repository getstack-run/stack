# Configuration

Every setting is an environment variable. A secret may be given as a file instead: set `NAME_FILE=/path` and the file's content (its trailing newline dropped) becomes `NAME`. Setting both is refused. Settings read this way: `API_KEY_PEPPER`, `DATABASE_URL`, `REDIS_URL`, `SESSION_SIGNING_KEY`, `STACK_KEY_ENCRYPTION_KEY`, `STACK_LICENCE_KEY`, `STACK_NETWORK_KEY`, `STACK_INTENT_MODEL_KEY`, `STACK_SIEM_HTTP_TOKEN`, `MCP_ELICITATION_ATTESTATION_KEY`, `SMTP_PASSWORD`, `SMTP_URL`, `RESEND_API_KEY`, `OPENROUTER_API_KEY`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`.

The API, the worker and the MCP server read the same variables; give the API and the worker identical values for everything marked shared.

## Deployment

| Variable | Default | |
|---|---|---|
| `STACK_DEPLOYMENT` | `hosted` | `self_managed` turns this install into a self-managed one: STACK's own hosted features (accounts, billing and the services built on them) are off, and no cloud KMS or mail service is required. The install's own programs (the API, the worker and the MCP server) refuse to start unless it is `self_managed`, in every environment; any other value is refused. |
| `NODE_ENV` | `development` | Set `production`. |
| `STACK_API_BASE_URL` | none | **Required.** https origin, no path (http only for localhost). |
| `STACK_MCP_BASE_URL` | the API origin | Where the MCP server is reached. Its resources are `<origin>/mcp` and `<origin>/directory`. |
| `DASHBOARD_URL` | the API origin | Where people approve things, if you run a page for it. Used in links. |
| `STACK_ISSUER` | the host of `STACK_API_BASE_URL` | The `iss` of passports, sessions and OAuth tokens. Changing it invalidates tokens already issued. |
| `API_PORT` | `3000` (`8080` in the image) | |
| `STACK_SECURITY_CONTACT` | none | An address or link that emails about an account change name for "if this was not you". With none set, those emails send the person to your administrator. |
| `STACK_TRUSTED_PROXIES` | none | The proxies in front of the API whose `X-Forwarded-For` the engine believes: a comma list of addresses and CIDR ranges (or `loopback`, `linklocal`, `uniquelocal`), or a hop count from 1 to 32. Unset, no proxy is trusted and the caller's address is the connection's own. Any other value refuses to start. See [operations](operations.md). |
| `STACK_DB_TIMEOUTS` | off | Puts three clocks on the database so a stuck query or an abandoned transaction ends instead of holding a connection: a statement clock of 30 s, a lock clock of 10 s and an idle-in-transaction clock of 1 min (the worker 10 min statements). `on` sends them as startup parameters on every connection: right for a direct connection, and for a pooler in transaction mode only when it passes them (PgBouncer: `track_extra_parameters`), because one that does not refuses every connection. `pooled` is for a pooler that refuses them: no startup parameter is sent, every transaction sets the three clocks for itself as its first statement, and a statement outside a transaction is cancelled by the process once it has run for the statement clock (so a lock wait outside a transaction is bounded by the statement clock, not the lock clock). `node apps/api/dist/hosted/scripts/check-db-timeouts.js` with `DATABASE_URL` set says which one a connection string takes. `off` or unset sends none. Any other value refuses to start. A one-off script run on a machine that has this set gets the clocks too; run a long one with `STACK_DB_TIMEOUTS=off`. |
| `STACK_DB_STATEMENT_TIMEOUT_MS`, `STACK_DB_LOCK_TIMEOUT_MS`, `STACK_DB_IDLE_IN_TRANSACTION_TIMEOUT_MS` | none | One clock in milliseconds (0 for none), sent whether or not `STACK_DB_TIMEOUTS` is on and winning over its default. A value that is not a whole number of 0 or more refuses to start. |
| `PASSPORT_ROTATION_MODE` | `enforce` | How a Passport refresh is held to its chain. Every refresh records the Passport it came from and marks that one replaced. Under `enforce` a replaced Passport stops working a minute after its refresh; a retry of the same refresh inside that minute gets the same new Passport, sealed by the key service (the refresh fails with 503 when the key service does not answer within 3 seconds); a replaced Passport presented alone to be renewed again after the minute is refused and the owner told, and the chain lives on; the owner's credential or the agent's key renews it as a new Passport in the chain; a Passport bearer renews only itself, and only while it is live; an agent with its own key renews only with that key or the owner's credential; revoking any Passport of a chain revokes the chain's usable members. An agent with no key of its own renews by its Passport for as long as its Mission is live. `observe` answers every refresh and revocation as before rotation and records a quiet note (an `info` security event that notifies no one and never flags a checkout) for each thing `enforce` would refuse. Any other value refuses to start. |
| `PASSPORT_TOKEN_EXCHANGE_EXPIRED` | `refuse` | Whether the OAuth token exchange (`urn:ietf:params:oauth:grant-type:token-exchange` on `/oauth/token`), where the Passport is the only proof, may renew a Passport that has expired. `refuse` sends an expired one to `POST /v1/passports/refresh` with the agent's key or the owner's credential; `allow` is the earlier behaviour. Any other value refuses to start. |
| `STACK_PLATFORM_MONITOR_AGENT_IDS` | none | The agents (comma separated `agt_` ids, of the operator named by `STACK_SYSTEM_OPERATOR_ID`) that may take a platform monitor Passport (`platform_intent` `monitor`, which reaches only `/v1/admin/monitoring/*`) for themselves with their own key. Unset, no agent may: a platform Passport is issued only with a platform-staff operator's own key, owner session or OAuth token with the `admin` scope, never with an agent's key, a fleet session or a Passport, and a staff one never to an agent's own credential. An entry that is not an agent id refuses to start. |
| `STACK_STAGING` | `false` | `true` makes the install a test copy: only the addresses in `STAGING_SIGNIN_ALLOWLIST` can sign in, be given an account or a membership, or be sent email, and every API and MCP answer carries `X-Robots-Tag: noindex, nofollow`. Any value other than `true` or `false` is refused. |
| `STAGING_SIGNIN_ALLOWLIST` | none | With `STACK_STAGING=true`, the exact email addresses allowed in, comma separated and compared lower-cased. Empty, or an entry that is not one address, is refused at boot. |

`STACK_SITE_URL` names the site of STACK's own hosted deployment; a self-managed install that sets it is refused, as its site is `DASHBOARD_URL`.

Nothing a self-managed install signs or links contains `getstack.run`. Two published namespaces remain by design: the claim schema identifiers (`https://getstack.run/schemas/passport-claims/v1/...`) are the public specification's names, and every evidence pack carries an inline copy of the schemas, so verifying one needs no network.

## Keys

| Variable | |
|---|---|
| `STACK_KEY_PROVIDER` | `local` or `aws-kms`. Chosen from what is set when omitted; both set with no choice named is refused. |
| `STACK_KEY_FILE` | Path of a file with the key-encryption key: 64 hex characters or base64 of 32 random bytes. One key per line; the first wraps, every one unwraps (rotation: put the new key first, keep the old below it until nothing is wrapped under it). `#` starts a comment. |
| `STACK_KEY_ENCRYPTION_KEY` | The same, inline. Not both. |
| `AWS_KMS_KEY_ID`, `AWS_REGION`, `STACK_SYSTEM_OPERATOR_ID` | AWS KMS instead. |
| `STACK_LANE_AGENT_ID` | Leave unset. STACK's own deployment names its build agent here; unset, no agent is one. |
| `STACK_PROMOTER_MACHINE_ID`, `STACK_SHIP_NORMAL_PER_DAY`, `STACK_SHIP_NORMAL_GAP_MINUTES` | Leave unset. STACK's own deployment names the machine that ships its releases, how many it starts a day and the time between them. |
| `STACK_LANE_UNIT_SET_ID` | Leave unset. STACK's own deployment names the one unit set its build agent takes units from. |
| `STACK_TEAM_CAPTAIN_AGENT_ID` | Leave unset. STACK's own deployment names the agent that rewrites a work unit that keeps failing. |
| `STACK_SHIP_REVIEWER_AGENT_IDS` | Leave unset. STACK's own deployment names the agents that review its own commits before they are built. |
| `STACK_TEAM_CODE_REVIEWER_AGENT_ID`, `STACK_TEAM_SECURITY_REVIEWER_AGENT_ID` | Leave unset. STACK's own deployment names which of those agents reviews the code and which the security. |
| `SESSION_SIGNING_KEY_FILE` | Path of an Ed25519 PEM. Accepted only by a self-managed install. (`SESSION_SIGNING_KEY_WRAPPED`, wrapped by the key service, also works.) |
| `API_KEY_PEPPER` | 32 or more bytes, **shared** by the API and the worker. Required in production. |
| `MCP_ELICITATION_ATTESTATION_KEY` | 32 or more bytes, shared by the API and the MCP server. Without it, in-chat approval is off. |

`stack-engine keys generate --dir <dir>` writes the key-encryption key, the signing key and the pepper as files (mode 0600, never overwritten). A lost key-encryption key makes every stored credential unreadable: back it up apart from the database.

The base64 stand-in used in development (`STACK_ALLOW_INSECURE_DEV_KMS`) is refused in production whatever else is set.

## Storage

| Variable | |
|---|---|
| `DATABASE_URL`, `REDIS_URL` | Required. |
| `AUDIT_ARCHIVE_BUCKET` | Required in production. |
| `AUDIT_ARCHIVE_ENDPOINT` | Empty for AWS S3; the service URL for an S3-compatible store (path-style). |
| `AUDIT_ARCHIVE_REGION` | |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | The bucket's credentials. |
| `AUDIT_HOT_WINDOW_DAYS` | Days of audit kept in Postgres before the worker archives them. |

## Email

`STACK_EMAIL_TRANSPORT`: `none` (default when nothing is set), `smtp` or `resend`.

- `smtp`: `SMTP_URL` (`smtps://user:pass@host:465`, or `smtp://` for STARTTLS on 587), or `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_SECURE`; and `EMAIL_FROM`. The connection is encrypted and the certificate verified; plain SMTP is accepted only to localhost, or with `SMTP_ALLOW_INSECURE=true`.
- `resend`: `RESEND_API_KEY`, `RESEND_FROM_*`, and optionally `RESEND_REPLY_TO` and `RESEND_LIST_UNSUBSCRIBE`.
- `none`: nothing is sent. A flow that needs mail says so. Inviting a member returns the invitation's token and link to the admin instead of mailing it. Email notification channels are unavailable.

## Features and network

| Variable | |
|---|---|
| `STACK_LICENCE_KEY` / `STACK_LICENCE_KEY_FILE` | See [licence](licence.md). The file is read again every day. |
| `STACK_NETWORK_URL`, `STACK_NETWORK_KEY` | STACK's network services (together or not at all). See [network services](network-services.md). |
| `STACK_NETWORK_RULES` | Live detection rules. Default true when configured. |
| `STACK_NETWORK_CLASSIFIER` | The hosted L3 classifier, the only L3 an install has. Default **false**: it sends content to STACK, and needs `STACK_NETWORK_URL` and a licence or API key. |
| `STACK_INTENT_MODEL_URL`, `STACK_INTENT_MODEL_NAME`, `STACK_INTENT_MODEL_KEY` | A model of your own that grades intent deviation at each checkout: an OpenAI-compatible chat completions endpoint (`<url>/chat/completions`), the model to ask there, and its key (optional, for an endpoint that takes none). URL and name together or not at all. https, or http on this machine. See [network services](network-services.md). |
| `STACK_SIEM_SYSLOG_URL` | `udp://`, `tcp://` or `tls://host:port`. Licensed. |
| `STACK_SIEM_HTTP_URL`, `STACK_SIEM_HTTP_TOKEN` | https collector, bearer token. Licensed. |
| `STACK_SIEM_STREAMS` | `security` (default), `audit`, or both. |
| `STACK_SIEM_TLS_CA_FILE` | An extra CA for the collector. |
| `SSO_DNS_SERVERS` | Name servers (addresses, comma separated) that look up the DNS records proving an e-mail domain for single sign-on. Empty: the machine's own resolver. Needs a name server that answers for your public domains. |
| `MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS`, `MODEL_MONTHLY_CAP_ANTHROPIC_CENTS` | Operators (`op_...`, comma separated) whose own Anthropic key stops at a monthly cap, and the cap in whole cents per calendar month in UTC (45000, $450, when unset). The model gateway reserves each call's worst case before it is sent and counts its real cost after; a call the month has no room for is refused with 402 `PROVIDER_SPEND_CAP_REACHED`. Unset: no Anthropic key is capped. A value that cannot be read stops the boot. |
| `MODEL_BEDROCK_OPERATORS` | Leave unset. STACK's own deployment names here (`op_...`, comma separated) the operators that may use Claude on Amazon Bedrock through the model gateway and connect a Bedrock key; every other operator is answered as if the route and the service did not exist. Unset: nobody can. A value that cannot be read stops the boot. |

## Left as they were

`OAUTH_ENABLED`, `OAUTH_SCOPE_ENFORCEMENT` (must be on when OAuth is on in production), `DEPLOYMENT_SIGNING_KID`, `TRUSTED_HISTORICAL_DEPLOYMENT_JWKS_JSON`, `ALLOWED_ORIGINS`, `PER_OPERATOR_CLAIM_SIGNING_ENABLED`, `SENTRY_DSN` (off unless you set it), `OAUTH_MICROSOFT_TENANT` (the tenant a Microsoft OAuth app signs in against when the app was saved without one, `common` by default; an install connects services by OAuth through the apps its operators save at `/v1/oauth-apps`, one Google app covering every Google service and one Microsoft app Outlook and Teams, and any service with an API key or token connects with no app). `FLY_API_TOKEN` and the runner settings turn on the isolated script runner for installs that have one; nothing else uses them.
