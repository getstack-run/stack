
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS actor_kind text;
--> statement-breakpoint
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS actor_id text;
--> statement-breakpoint
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_actor_kind_check') THEN
    ALTER TABLE audit_log ADD CONSTRAINT audit_actor_kind_check CHECK (actor_kind IS NULL OR actor_kind IN ('owner', 'member', 'agent', 'system'));
  END IF;
END $$;
