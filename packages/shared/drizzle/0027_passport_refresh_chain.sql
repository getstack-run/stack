
SET LOCAL lock_timeout = '10s';
--> statement-breakpoint
ALTER TABLE passports ADD COLUMN IF NOT EXISTS chain_id text;
--> statement-breakpoint
ALTER TABLE passports ADD COLUMN IF NOT EXISTS refreshed_from text;
--> statement-breakpoint
ALTER TABLE passports ADD COLUMN IF NOT EXISTS superseded_at timestamp with time zone;
--> statement-breakpoint
ALTER TABLE passports ADD COLUMN IF NOT EXISTS successor_encrypted text;
--> statement-breakpoint
ALTER TABLE passports ADD COLUMN IF NOT EXISTS successor_until timestamp with time zone;
--> statement-breakpoint
DO $$
DECLARE
  existing oid := to_regclass(format('%I.%I', current_schema(), 'passports_chain_idx'));
BEGIN
  IF existing IS NULL THEN
    CREATE INDEX IF NOT EXISTS passports_chain_idx ON passports (chain_id) WHERE chain_id IS NOT NULL;
  ELSIF NOT (SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid = existing) THEN
    RAISE EXCEPTION 'passports_chain_idx exists but is invalid: drop it or rebuild it concurrently, then release again';
  END IF;
END
$$;
--> statement-breakpoint
DO $$
DECLARE
  existing oid := to_regclass(format('%I.%I', current_schema(), 'passports_refreshed_from_idx'));
BEGIN
  IF existing IS NULL THEN
    CREATE UNIQUE INDEX IF NOT EXISTS passports_refreshed_from_idx ON passports (refreshed_from) WHERE refreshed_from IS NOT NULL;
  ELSIF NOT (SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid = existing) THEN
    RAISE EXCEPTION 'passports_refreshed_from_idx exists but is invalid: drop it or rebuild it concurrently, then release again';
  END IF;
END
$$;
--> statement-breakpoint
DO $$
DECLARE
  existing oid := to_regclass(format('%I.%I', current_schema(), 'passports_successor_sweep_idx'));
BEGIN
  IF existing IS NULL THEN
    CREATE INDEX IF NOT EXISTS passports_successor_sweep_idx ON passports (successor_until) WHERE successor_encrypted IS NOT NULL;
  ELSIF NOT (SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid = existing) THEN
    RAISE EXCEPTION 'passports_successor_sweep_idx exists but is invalid: drop it or rebuild it concurrently, then release again';
  END IF;
END
$$;
