
CREATE TABLE IF NOT EXISTS "llm_spend_caps" (
  "operator_id" text NOT NULL REFERENCES "operators"("id") ON DELETE CASCADE,
  "provider" text NOT NULL,
  "cap_microcents" bigint NOT NULL,
  "spent_microcents" bigint DEFAULT 0 NOT NULL,
  "reserved_microcents" bigint DEFAULT 0 NOT NULL,
  "period" text DEFAULT 'lifetime' NOT NULL,
  "period_start" timestamp with time zone DEFAULT (date_trunc('month', now() at time zone 'UTC') at time zone 'UTC') NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "llm_spend_caps_operator_id_provider_pk" PRIMARY KEY ("operator_id", "provider"),
  CONSTRAINT "llm_spend_caps_provider_check" CHECK ("provider" in ('bedrock', 'anthropic')),
  CONSTRAINT "llm_spend_caps_period_check" CHECK ("period" in ('lifetime', 'month')),
  CONSTRAINT "llm_spend_caps_amounts_check" CHECK ("cap_microcents" >= 0 and "spent_microcents" >= 0 and "reserved_microcents" >= 0)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "llm_spend_holds" (
  "id" text PRIMARY KEY NOT NULL,
  "operator_id" text NOT NULL,
  "provider" text NOT NULL,
  "amount_microcents" bigint NOT NULL,
  "state" text DEFAULT 'held' NOT NULL,
  "settled_microcents" bigint,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "closed_at" timestamp with time zone,
  CONSTRAINT "llm_spend_holds_cap_fk" FOREIGN KEY ("operator_id", "provider") REFERENCES "llm_spend_caps"("operator_id", "provider") ON DELETE CASCADE,
  CONSTRAINT "llm_spend_holds_state_check" CHECK ("state" in ('held', 'settled', 'released')),
  CONSTRAINT "llm_spend_holds_amount_check" CHECK ("amount_microcents" > 0 and ("settled_microcents" is null or "settled_microcents" >= 0))
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "llm_spend_holds_open_idx" ON "llm_spend_holds" ("operator_id", "provider", "state");
