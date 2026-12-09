
SET LOCAL lock_timeout = '10s';
--> statement-breakpoint
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS dedupe_key text;
--> statement-breakpoint
DO $$
DECLARE
  existing oid := to_regclass(format('%I.%I', current_schema(), 'security_events_dedupe_key_idx'));
BEGIN
  IF existing IS NULL THEN
    CREATE UNIQUE INDEX IF NOT EXISTS security_events_dedupe_key_idx
      ON security_events (dedupe_key)
      WHERE dedupe_key IS NOT NULL;
  ELSIF NOT (SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid = existing) THEN
    RAISE EXCEPTION 'security_events_dedupe_key_idx exists but is invalid: drop it or rebuild it concurrently, then release again';
  END IF;
END
$$;
--> statement-breakpoint
DO $$
DECLARE
  existing oid := to_regclass(format('%I.%I', current_schema(), 'passports_checkpoint_scan_idx'));
BEGIN
  IF existing IS NULL THEN
    CREATE INDEX IF NOT EXISTS passports_checkpoint_scan_idx
      ON passports (expires_at)
      WHERE revoked_at IS NULL AND checked_out_at IS NULL AND checkpoint_interval_seconds > 0;
  ELSIF NOT (SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid = existing) THEN
    RAISE EXCEPTION 'passports_checkpoint_scan_idx exists but is invalid: drop it or rebuild it concurrently, then release again';
  END IF;
END
$$;
--> statement-breakpoint
RESET lock_timeout;
