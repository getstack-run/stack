
ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS audit_hash_version_binding_check;
--> statement-breakpoint
ALTER TABLE audit_log ADD CONSTRAINT audit_hash_version_binding_check CHECK (
  (hash_version = 1 AND claim_binding_status = 'legacy_unbound') OR
  (hash_version IN (2, 3) AND claim_binding_status IN ('not_applicable', 'no_active_claims', 'bound'))
) NOT VALID;
--> statement-breakpoint
ALTER TABLE audit_log ALTER COLUMN hash_version DROP DEFAULT;
