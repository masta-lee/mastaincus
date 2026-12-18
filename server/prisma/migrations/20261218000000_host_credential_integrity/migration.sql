ALTER TABLE "hosts" ADD COLUMN "install_token_hash" TEXT;
ALTER TABLE "hosts" ADD COLUMN "credential_seal" TEXT;
CREATE UNIQUE INDEX "hosts_install_token_hash_key" ON "hosts"("install_token_hash");
