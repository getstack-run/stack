SET LOCAL lock_timeout = '10s';
--> statement-breakpoint
ALTER TABLE operators ADD COLUMN IF NOT EXISTS host_deal_since timestamptz;
--> statement-breakpoint
ALTER TABLE operators ADD COLUMN IF NOT EXISTS claimed_from_partner_id text;
