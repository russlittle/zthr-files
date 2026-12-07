# Files Administrator Guide

## Configuration & Environment Variables
- `PORT`: HTTP listen port (default `8080`, set by Cloud Run).
- `FILES_STORE`: `disk` (default), `memory`, or `gcs`.
- `FILES_DIR`: Directory for objects and WAL state when `FILES_STORE=disk`.
- `FILES_BUCKET`: Cloud Storage bucket when `FILES_STORE=gcs`.
- `FILES_ORIGIN`: Public origin URL (for example `https://files.example.org`).
- `FILES_ADMIN` / `FILES_ADMIN_PASSWORD`: Initial admin login and password (first start only).
- `FILES_QUOTA`: Default quota for new accounts (e.g. `50 GB`, `none`).
- `FILES_MAX_CHUNK`: Maximum upload chunk size (e.g. `30 MB`).
- `FILES_PROXY_HOPS`: Number of trusted reverse proxies (`1` on Cloud Run).
- `FILES_CORS_ORIGINS`: Comma-separated allowed origins (or `*`) for cross-origin WebDAV and OCS requests (`/remote.php/`, `/ocs/`).
- `FILES_DISABLE_ZIP`: Set `true` to disable `/apps/files/zip` folder-as-ZIP downloads.

## User, Group & Security Operations
- **User provisioning:** `GET/POST /ocs/v2.php/cloud/users`, `PUT` quota/email/display/password, `PUT disable/enable`, `DELETE` user (automatically reclaims blobs, old versions, and unfinished uploads).
- **Atomic login-name rename:** `POST /ocs/v2.php/cloud/users/<id>/rename` with `newid=<new>` updates ownership, grants, devices, and trash without breaking file IDs or sync.
- **Delegated group-admin management:** Grant or revoke group-admin rights with `POST/DELETE /ocs/v2.php/cloud/users/<id>/groupadmin` (`groupid=<name>`). Group admins can manage membership for their assigned groups via OCS and view them at `/apps/files/groups`.
- **Incremental change-feed:** Clients can poll `GET /ocs/v2.php/apps/files/api/v1/changes?since=<seq>` instead of walking the full tree.
- **Remote wipe:** Admins can wipe all devices for a user via `POST /ocs/v2.php/cloud/users/<id>/wipe` or per device at `/apps/files/devices?user=<id>`.
- **Durability & retention:** The write-ahead log flushes before acknowledging writes; nightly sweeps purge expired trash, old versions, idle uploads, and expired links with zero orphaned blobs.

## Deploying to Cloud Run
See [../deploy/README.md](../deploy/README.md) and [../deploy/build.yaml](../deploy/build.yaml) for Cloud Storage bucket setup, Secret Manager, and `gcloud run deploy`.


## Storage Deduplication, Share Guardrails & Flow Webhooks

- **Content-Addressed Blob Deduplication:** Identical `SHA-256` uploads and copy-on-write copies reuse immutable blobs automatically; query savings via `GET /ocs/v2.php/apps/files/api/v1/storage` or `/apps/files/activity`.
- **Enforced Share Password & Expiry Policy:** Set `FILES_ENFORCE_LINK_PASSWORD=true` to require passwords on all new public links, and `FILES_MAX_LINK_EXPIRY_DAYS=<days>` to cap link lifetimes automatically.
- **Signed Flow Event Webhooks:** Set `FILES_WEBHOOK_URL` and `FILES_WEBHOOK_SECRET`, or manage hooks via `/ocs/v2.php/apps/files/api/v1/webhooks` (`X-ZTHR-Signature: sha256=...`).
- **Measured Superiority Scorecard:** Run `node tools/superiority.ts` to verify measured bandwidth, integrity, search, deduplication, and runtime wins against stock Nextcloud.
