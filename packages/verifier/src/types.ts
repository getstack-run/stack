/**
 * Wire-shape mirrors of the EvidencePackManifest + EvidencePackClaim
 * + CoSignature shapes (producer in `@stack/shared/schemas/passport-
 * claims/evidence-pack.ts`). Duplicated here intentionally — this
 * package is standalone.
 *
 * Types are loose (`Record<string, unknown>` for opaque slots, plain
 * arrays without nominal types for claim bodies) because the
 * verifier validates structure at runtime rather than at the
 * type-system level. The point of the verifier is to ACCEPT
 * arbitrary bytes claiming to be a pack and decide whether they
 * verify — TypeScript types are dev-side helpers, not gates.
 */

export interface CoSignature {
  signer_kid: string;
  signer_role: 'operator_attestation' | 'agent_self' | 'witness' | string;
  cose_sign1: string;
}

export interface InlineJwks {
  keys: Array<Record<string, unknown>>;
}

export interface ManifestClaimEntry {
  claim_id?: string;
  claim_hash: string;
  envelope_cose: string;
  revoked_at_ms: number | null;
}

export interface ManifestAuditChainProof {
  claim_hash: string;
  audit_position: number;
  merkle_path: string[];
}

export interface ManifestVerificationMaterial {
  operator_jwks_url: string;
  operator_jwks_inline: InlineJwks;
  stack_system_jwks_url: string;
  stack_system_jwks_inline: InlineJwks;
  /**
   * Required from pack_version 2: one certificate per operator key in
   * `operator_jwks_inline`, signed by a STACK root. Absent on version 1 packs.
   */
  operator_key_certificates?: OperatorKeyCertificate[];
}

/**
 * The statement a STACK root signs to vouch for one operator key. The
 * signature is a raw Ed25519 signature (base64url) over the UTF-8 bytes of
 * the canonical JSON of `certificate`.
 */
export interface OperatorKeyCertificateBody {
  type: 'stack_operator_key_certificate';
  version: 1;
  operator_id: string;
  kid: string;
  /** RFC 7638 thumbprint (SHA-256, base64url) of the operator's public JWK. */
  jwk_thumbprint: string;
  /** First instant (ms) the key may sign. */
  not_before_ms: number;
  /** Last instant (ms) the key may sign. */
  not_after_ms: number;
  issued_at_ms: number;
}

export interface OperatorKeyCertificate {
  certificate: OperatorKeyCertificateBody;
  /** kid of the STACK root that signed the certificate. */
  signer_kid: string;
  signature: string;
}

/**
 * A list of root keys signed by a key the verifier already trusts (a pinned
 * root or a caller trust anchor). It is how STACK rotates its root without a
 * new verifier release: the outgoing root signs a list naming the incoming
 * one. The signature is a raw Ed25519 signature (base64url) over the UTF-8
 * bytes of the canonical JSON of `list`. An expired list is refused; TLS
 * never makes a list trusted.
 */
export interface SignedTrustRootList {
  list: {
    type: 'stack_trust_root_list';
    version: 1;
    issued_at_ms: number;
    not_after_ms: number;
    keys: Array<Record<string, unknown>>;
  };
  signer_kid: string;
  signature: string;
}

export interface ManifestInlineSchemaEntry {
  $schema: string;
  content_hash: string;
  json_schema: Record<string, unknown>;
}

export interface EvidencePackManifest {
  /** 2 for packs that carry operator key certificates; 1 for older packs. */
  pack_version: 1 | 2;
  claim: string;
  co_signatures: CoSignature[];
  claims: ManifestClaimEntry[];
  audit_chain_proofs: ManifestAuditChainProof[];
  verification_material: ManifestVerificationMaterial;
  schemas_inline: Record<string, ManifestInlineSchemaEntry>;
}

export interface AuditChainAnchor {
  head_hash: string;
  head_signature: string;
  head_at_ms: number;
}

export interface ExternalChainAnchorRef {
  registry: string;
  permalink: string;
  anchored_at_ms: number;
  anchored_chain_head_hash: string;
}

export interface EvidencePackClaim {
  type: 'evidence_pack';
  pack_id: string;
  content_hash: string;
  scope: { kind: 'mission' | 'session' | 'incident' | 'period'; ref: string };
  time_bounds: { t0_ms: number; t1_ms: number };
  claim_count: number;
  /** Absent only on packs created before exact review ids shipped. */
  included_review_claim_ids?: string[];
  merkle_root: string;
  audit_chain_anchor: AuditChainAnchor;
  revocation_snapshot_at_ms: number;
  schema_versions: {
    envelope: { version: number; content_hash: string };
    by_claim_type: Record<string, { version: number; content_hash: string }>;
  };
  canonical_schema_base_url: string;
  supersedes: string | null;
  cross_tenant_refs: Array<Record<string, unknown>>;
  external_chain_anchors: ExternalChainAnchorRef[];
}

// ─── Verifier output ────────────────────────────────────────────────

export type VerifyCheckOutcome = 'pass' | 'fail' | 'skip' | 'warn';

export interface VerifyCheck {
  name: string;
  outcome: VerifyCheckOutcome;
  detail?: string;
}

export interface VerifyResult {
  valid: boolean;
  /**
   * True only when every signature in the pack chains to a trusted root
   * (pinned in this build, a caller trust anchor, or a root a signed trust
   * root list added). `valid` is never true without it.
   */
  anchored: boolean;
  /** True only when every check passes. Warnings and skipped trust checks make it incomplete. */
  complete: boolean;
  pack_id: string | null;
  scope: { kind: string; ref: string } | null;
  claim_count: number;
  timespan: [number, number] | null;
  revoked_at_export: number;
  unknown_claim_types: number;
  external_anchors_verified: number;
  checks: VerifyCheck[];
  errors: Array<{ code: string; message: string }>;
  warnings: Array<{ code: string; message: string }>;
  /** Present when --activity or its --replay compatibility alias is requested. */
  activity?: ReplayedTimeline | null;
}

export type ReplayedEventKind =
  | 'mission_open'
  | 'mission_close'
  | 'intent_submitted'
  | 'intent_outcome'
  | 'intent_denial'
  | 'intent_simulation'
  | 'entity_observation'
  | 'detector_signal'
  | 'checkpoint_approval'
  | 'skill_invocation'
  | 'behavioral_genome'
  | 'operator_decision'
  | 'operator_review'
  | 'dossier'
  | 'twin_divergence';

export interface ReplayedEvent {
  kind: ReplayedEventKind;
  at_ms: number;
  claim_id?: string | null;
  claim_hash?: string | null;
  body: Record<string, unknown>;
}

export interface ReconstructClaimInput {
  type: string;
  body: Record<string, unknown>;
  issued_at_ms: number;
  claim_id?: string | null;
  claim_hash?: string | null;
}

export interface ReplayedTimeline {
  mission: {
    mission_id: string;
    operator_id: string;
    open?: Record<string, unknown>;
    close?: Record<string, unknown>;
    closed: boolean;
  };
  events: ReplayedEvent[];
  behavioral_diff: {
    max_z: number;
    l2_norm: number;
    per_dimension: Record<string, number>;
  } | null;
  cap_usage: {
    max_actions: number | null;
    max_dropoff_bytes: number | null;
    coverage_cap_cents: number | null;
    observed_wallet_cents: number;
    observed_action_count: number;
  };
  dossiers: ReplayedEvent[];
  operator_reviews: ReplayedEvent[];
  twin_divergence: ReplayedEvent | null;
}

export interface VerifyOptions {
  /**
   * Use embedded verification material only. Missing required inline
   * keys or schemas fail. External trust checks that need a network
   * stay incomplete without making an internally valid pack invalid.
   */
  airGap?: boolean;
  /**
   * Fail on any claim_type appearing in `claims[]` whose schema is
   * not present inline. Default flags but continues.
   */
  strict?: boolean;
  /**
   * Silently skip unknown claim types with a single warning instead
   * of flagging them as a top-level concern. Mutually exclusive with
   * `strict` at semantic level — passing both throws.
   */
  ignoreUnknown?: boolean;
  /**
   * Root public keys (Ed25519 JWKs with a `kid`) the caller trusts. They
   * replace the roots pinned in this build unless `includePinnedRoots` is
   * set. A self-managed deployment passes its own deployment key here. A
   * trust anchor may also hold an operator key directly, which is the only
   * way a version 1 pack (no operator key certificates) can verify.
   */
  trustAnchors?: ReadonlyArray<Record<string, unknown>>;
  /** Keep the pinned roots when `trustAnchors` is given. Default false. */
  includePinnedRoots?: boolean;
  /**
   * Signed trust root lists (from a file or `fetchTrustRootList`). A list
   * adds its keys as roots only when a pinned root or a trust anchor signed
   * it and it has not expired; an invalid or expired list makes the result
   * invalid.
   */
  trustRootLists?: ReadonlyArray<unknown>;
  /** The time (ms) trust root list expiry is checked against. Default now. */
  now?: number;
  /**
   * When true, the verifier additionally reconstructs the forensic
   * timeline from the pack's claim envelopes (`reconstructTimeline`
   * helper). The timeline is attached to the result via the optional
   * `timeline` field; it does NOT affect `valid` or `complete`.
   */
  activity?: boolean;
  /** Compatibility alias for activity. */
  replay?: boolean;
}
