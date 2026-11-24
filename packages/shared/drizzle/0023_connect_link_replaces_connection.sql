
ALTER TABLE connect_links ADD COLUMN IF NOT EXISTS replaces_connection_id text;
--> statement-breakpoint
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'connect_links_replaces_connection_fk') THEN
    ALTER TABLE connect_links
      ADD CONSTRAINT connect_links_replaces_connection_fk
      FOREIGN KEY (replaces_connection_id, operator_id) REFERENCES service_connections (id, operator_id) ON DELETE CASCADE;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'connect_links_replaces_key_check') THEN
    ALTER TABLE connect_links
      ADD CONSTRAINT connect_links_replaces_key_check
      CHECK (replaces_connection_id IS NULL OR method = 'key');
  END IF;
END $$;
