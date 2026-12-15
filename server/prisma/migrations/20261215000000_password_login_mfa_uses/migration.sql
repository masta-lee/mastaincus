CREATE TABLE "password_login_mfa_uses" (
    "user_id" INTEGER NOT NULL,
    "secret_version" TEXT NOT NULL,
    "step" INTEGER NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "password_login_mfa_uses_pkey" PRIMARY KEY ("user_id", "secret_version")
);
ALTER TABLE "password_login_mfa_uses" ADD CONSTRAINT "password_login_mfa_uses_user_id_fkey"
    FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;
