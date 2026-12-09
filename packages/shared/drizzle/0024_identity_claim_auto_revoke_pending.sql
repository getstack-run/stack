
ALTER TABLE identity_claims ADD COLUMN IF NOT EXISTS auto_revoke_pending_at timestamp with time zone;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS identity_claims_auto_revoke_pending_idx
  ON identity_claims (auto_revoke_pending_at)
  WHERE auto_revoke_pending_at IS NOT NULL;
