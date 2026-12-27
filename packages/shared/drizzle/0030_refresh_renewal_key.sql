
ALTER TABLE "oauth_refresh_tokens" ADD COLUMN IF NOT EXISTS "renewal_key_hash" text;
--> statement-breakpoint
ALTER TABLE "oauth_refresh_tokens" ADD COLUMN IF NOT EXISTS "renewal_key_expires_at" timestamp with time zone;
