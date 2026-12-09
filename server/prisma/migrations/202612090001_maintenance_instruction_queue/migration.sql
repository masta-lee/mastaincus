-- Derived bounded queue only. Does not change host/customer state or credentials.
CREATE TABLE "host_maintenance_instruction_tasks" (
 "host_id" INTEGER NOT NULL,
 "agent_record_id" INTEGER NOT NULL,
 "credential_hash" TEXT NOT NULL,
 "work_hash" TEXT NOT NULL,
 "host_identity" TEXT NOT NULL,
 "report" JSONB NOT NULL,
 "generation" INTEGER NOT NULL DEFAULT 1,
 "status" TEXT NOT NULL DEFAULT 'pending',
 "next_attempt_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
 "started_at" TIMESTAMP(3),
 "lease_token" TEXT,
 "lease_until" TIMESTAMP(3),
 "attempts" INTEGER NOT NULL DEFAULT 0,
 "requested_at" TIMESTAMP(3) NOT NULL,
 "instruction" JSONB,
 "expires_at" TIMESTAMP(3),
 "error" TEXT,
 "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
 "updated_at" TIMESTAMP(3) NOT NULL,
 CONSTRAINT "host_maintenance_instruction_tasks_pkey" PRIMARY KEY ("host_id"),
 CONSTRAINT "host_maintenance_instruction_tasks_status_check" CHECK ("status" IN ('pending','processing','completed','blocked')),
 CONSTRAINT "host_maintenance_instruction_tasks_generation_check" CHECK ("generation" > 0)
);
CREATE INDEX "host_maintenance_instruction_tasks_status_next_attempt_at_idx" ON "host_maintenance_instruction_tasks"("status","next_attempt_at");
