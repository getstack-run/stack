
ALTER TABLE cmek_migrations ADD COLUMN IF NOT EXISTS attempts integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
ALTER TABLE cmek_migrations ADD COLUMN IF NOT EXISTS next_attempt_at timestamp with time zone;
--> statement-breakpoint
ALTER TABLE cmek_migrations ADD COLUMN IF NOT EXISTS resume_after text;
--> statement-breakpoint
ALTER TABLE cmek_migrations ADD COLUMN IF NOT EXISTS pass_rewritten integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
UPDATE cmek_migrations SET next_attempt_at = now() WHERE status = 'failed' AND next_attempt_at IS NULL AND attempts = 0;
