-- Additive notification/observability tables; existing host identity, inventory,
-- customer records and legacy alert markers are not rewritten.
CREATE TABLE "host_availability_incidents" (
  "id" SERIAL NOT NULL,
  "active_agent_id" INTEGER,
  "host_agent_id" INTEGER NOT NULL,
  "host_id" INTEGER NOT NULL,
  "host_name" TEXT NOT NULL,
  "owner_label" TEXT NOT NULL,
  "region_group" TEXT,
  "detected_at" TIMESTAMP(3) NOT NULL,
  "last_heartbeat_before" TIMESTAMP(3),
  "last_heartbeat_at" TIMESTAMP(3),
  "recovery_candidate_at" TIMESTAMP(3),
  "recovery_heartbeat_at" TIMESTAMP(3),
  "instance_count" INTEGER,
  "ended_at" TIMESTAMP(3),
  "end_reason" TEXT,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "host_availability_incidents_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "host_availability_incidents_active_check" CHECK (
    ("ended_at" IS NULL AND "active_agent_id" IS NOT NULL AND "active_agent_id" = "host_agent_id" AND "end_reason" IS NULL) OR
    ("ended_at" IS NOT NULL AND "active_agent_id" IS NULL AND "end_reason" IS NOT NULL AND "end_reason" IN ('recovered','unmonitored','removed'))
  ),
  CONSTRAINT "host_availability_incidents_count_check" CHECK ("instance_count" IS NULL OR "instance_count" >= 0)
);
CREATE UNIQUE INDEX "host_availability_incidents_active_agent_id_key" ON "host_availability_incidents"("active_agent_id");
CREATE INDEX "host_availability_incidents_ended_at_detected_at_idx" ON "host_availability_incidents"("ended_at","detected_at");
CREATE INDEX "host_availability_incidents_host_id_detected_at_idx" ON "host_availability_incidents"("host_id","detected_at");

CREATE TABLE "host_availability_events" (
  "id" SERIAL NOT NULL,
  "incident_id" INTEGER NOT NULL,
  "kind" TEXT NOT NULL,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "host_availability_events_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "host_availability_events_kind_check" CHECK ("kind" IN ('offline','recovered','unmonitored','removed')),
  CONSTRAINT "host_availability_events_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "host_availability_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "host_availability_events_incident_id_id_idx" ON "host_availability_events"("incident_id","id");

CREATE TABLE "host_alert_target_states" (
  "target_key" TEXT NOT NULL,
  "channel_id" INTEGER NOT NULL,
  "channel_name" TEXT NOT NULL,
  "active" BOOLEAN NOT NULL DEFAULT true,
  "last_event_id" INTEGER NOT NULL DEFAULT 0,
  "pending_initial" BOOLEAN NOT NULL DEFAULT false,
  "board_message_id" INTEGER,
  "board_hash" TEXT,
  "last_notice_at" TIMESTAMP(3),
  "last_notice_impact" INTEGER,
  "notice_attempts" INTEGER NOT NULL DEFAULT 0,
  "notice_next_attempt_at" TIMESTAMP(3),
  "notice_error" TEXT,
  "board_attempts" INTEGER NOT NULL DEFAULT 0,
  "board_next_attempt_at" TIMESTAMP(3),
  "board_error" TEXT,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "host_alert_target_states_pkey" PRIMARY KEY ("target_key"),
  CONSTRAINT "host_alert_target_states_attempts_check" CHECK ("last_event_id" >= 0 AND "notice_attempts" >= 0 AND "board_attempts" >= 0)
);
CREATE INDEX "host_alert_target_states_active_notice_next_attempt_at_idx" ON "host_alert_target_states"("active","notice_next_attempt_at");
