# Alpine OpenSSH regression baselines

These are the original Alpine-signed **vulnerable** OpenSSH APKs used only in
disposable CI containers to verify the updater. They are never copied into the
panel release or installed on a host or customer instance.

Alpine 3.19, 3.23 and then 3.24 CDN requests repeatedly returned 404 on GitHub runners.
All seven tested branch/architecture combinations now use fixed official baselines.
The exact official objects were downloaded on 2026-11-11; `manifest.json` records
their official URLs, revisions, sizes and SHA-256 digests. The native test checks
these bytes and then `apk add` verifies their signatures using the container's
original Alpine trust keys. Neither an unsigned package nor a newer baseline may
replace these files. No branch depends on continued CDN retention of retired revisions.

Alpine 3.25 stable is additionally tested on x86_64 and aarch64 using its first
fixed stable OpenSSH release, 10.6_p2-r0. These six original signed APKs were
downloaded from the v3.25 stable repository on 2026-12-18. This is a new stable
branch baseline, not a replacement for any older regression input. Its native
test verifies the stable branch, signatures, original password and host keys,
continuous SSH/SFTP and repeated update inspection without using edge packages.

OpenSSH is distributed under the BSD and related permissive licenses recorded in
the upstream source: <https://github.com/openssh/openssh-portable/blob/master/LICENCE>.
The APK package metadata identifies its upstream and declared license.
