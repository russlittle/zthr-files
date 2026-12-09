# ZTHR Files Administrator Guide

Complete reference for deploying, configuring, securing, operating, and verifying ZTHR Files across local disk, Docker, and Google Cloud Run + Cloud Storage.

---

## 1. Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8080` | HTTP listen port (automatically injected by Cloud Run). |
| `FILES_STORE` | `disk` | Storage backend: `disk` (local filesystem), `gcs` (Google Cloud Storage), or `memory` (ephemeral/testing). |
| `FILES_DIR` | `./data` | Root directory for content-addressed blobs and WAL state when `FILES_STORE=disk`. |
| `FILES_BUCKET` | *(unset)* | Cloud Storage bucket name when `FILES_STORE=gcs` (e.g., `zthr-ai-files`). |
| `FILES_ORIGIN` | *(auto)* | Public origin URL (e.g., `https://files.example.org`) used for Login Flow v2 callbacks and CORS checks. |
| `FILES_ADMIN` | *(unset)* | Initial administrator username created on first boot if no users exist yet. |
| `FILES_ADMIN_PASSWORD` | *(unset)* | Initial administrator password on first boot (must be 10–256 characters). |
| `FILES_QUOTA` | `none` | Default quota for newly provisioned users (e.g., `10 GB`, `50 GB`, or `none`). |
| `FILES_MAX_CHUNK` | `30 MB` | Maximum single upload chunk size for Chunked Upload v2. |
| `FILES_PROXY_HOPS` | `0` | Number of trusted reverse proxies (`1` on Cloud Run / nginx / Caddy) for accurate client IP rate limiting. |
| `FILES_CORS_ORIGINS` | *(unset)* | Comma-separated allowed origins (or `*`) for cross-origin WebDAV/OCS browser tools (e.g., Obsidian, Zotero). |
| `FILES_DISABLE_ZIP` | `false` | Set `true` to disable `/apps/files/zip` and bulk ZIP downloads. |
| `FILES_ENFORCE_LINK_PASSWORD` | `false` | Set `true` to require a password on every newly created public share link. |
| `FILES_MAX_LINK_EXPIRY_DAYS` | *(unset)* | Integer day cap (e.g., `30`) automatically clamping public link lifetimes. |
| `FILES_WEBHOOK_URL` | *(unset)* | HTTPS endpoint to receive real-time signed Flow Event Webhooks. |
| `FILES_WEBHOOK_SECRET` | *(unset)* | Shared secret used to compute `X-ZTHR-Signature: sha256=<hmac>` on webhook payloads. |
| `FILES_DEMO` | `false` | Set `true` only on public demo instances to show the 1-click demo credential helper on `/login`. |

---

## 2. Deployment Playbooks

### Option A: Local Disk (Zero Dependencies)
```bash
FILES_STORE=disk FILES_DIR=./data FILES_ADMIN=admin FILES_ADMIN_PASSWORD='change-this-long-password' node src/main.ts
```

### Option B: Docker Compose (`docker-compose.yml`)
```bash
FILES_ADMIN=admin FILES_ADMIN_PASSWORD='change-this-long-password' docker compose up -d --build
```
Mounts a persistent volume to `/data` and listens on port `8080`.

### Option C: Google Cloud Run + Cloud Storage (Scale-to-Zero)
See [../deploy/README.md](../deploy/README.md) and [../deploy/build.yaml](../deploy/build.yaml) for bucket IAM and Secret Manager setup:
```bash
gcloud run deploy files \
  --source . \
  --region us-central1 \
  --min-instances 0 \
  --set-env-vars "FILES_STORE=gcs,FILES_BUCKET=your-bucket,FILES_PROXY_HOPS=1,FILES_ADMIN=admin" \
  --set-secrets "FILES_ADMIN_PASSWORD=files-admin-password:latest"
```
**Durability Note:** Because Cloud Run runs with `FILES_STORE=gcs`, use `--max-instances=1` (or single-writer routing) so the append-only WAL state log remains linearizable, while Cloud Storage holds both objects and state snapshots durably across container restarts.

---

## 3. User, Group & Security Operations (OCS Provisioning API)

All OCS provisioning endpoints require admin Basic Auth and the `OCS-APIRequest: true` header.

### Create & Manage Users
```bash
# Create user with 10 GB quota
curl -u "admin:$PASS" -H "OCS-APIRequest: true" \
  -d "userid=alice&password=strong-user-pass-123&quota=10GB" \
  "https://files.example.org/ocs/v2.php/cloud/users?format=json"

# Update quota or disable user (immediately ends active web sessions)
curl -X PUT -u "admin:$PASS" -H "OCS-APIRequest: true" \
  -d "key=quota&value=25GB" \
  "https://files.example.org/ocs/v2.php/cloud/users/alice?format=json"

curl -X PUT -u "admin:$PASS" -H "OCS-APIRequest: true" \
  "https://files.example.org/ocs/v2.php/cloud/users/alice/disable?format=json"
```

### Atomic Login-Name Rename
Safely rename a login ID without breaking file IDs, versions, shares, or active sync roots:
```bash
curl -u "admin:$PASS" -H "OCS-APIRequest: true" \
  -d "newid=alice.smith" \
  "https://files.example.org/ocs/v2.php/cloud/users/alice/rename?format=json"
```

### Delegated Group-Admin Management
Grant or revoke group-admin rights so team leads can manage their own group membership (`/apps/files/groups`):
```bash
curl -u "admin:$PASS" -H "OCS-APIRequest: true" \
  -d "groupid=engineering" \
  "https://files.example.org/ocs/v2.php/cloud/users/alice/groupadmin?format=json"
```

### Remote Wipe
Wipe all connected devices for a user via OCS (`POST /ocs/v2.php/cloud/users/<id>/wipe`) or per device in the UI at `/apps/files/devices?user=<id>` (requires admin password confirmation).

---

## 4. Storage Deduplication, Share Guardrails & Flow Webhooks

- **Content-Addressed Blob Deduplication:** Identical `SHA-256` uploads and copy-on-write copies reuse immutable blobs automatically. Inspect live savings via `GET /ocs/v2.php/apps/files/api/v1/storage?format=json` or `/apps/files/activity`.
- **Enforced Share Policies:** Combine `FILES_ENFORCE_LINK_PASSWORD=true` and `FILES_MAX_LINK_EXPIRY_DAYS=30` to prevent unencrypted or permanent public links.
- **Signed Flow Event Webhooks:** Set `FILES_WEBHOOK_URL` and `FILES_WEBHOOK_SECRET` (or manage hooks dynamically via `/ocs/v2.php/apps/files/api/v1/webhooks`). Every payload includes `X-ZTHR-Signature: sha256=<hmac>` over the JSON body.
- **Incremental Change-Feed:** Integration services can poll `GET /ocs/v2.php/apps/files/api/v1/changes?since=<seq>` instead of crawling WebDAV folders.
- **Nightly Retention & Crash-Safe WAL:** The write-ahead log flushes before acknowledging writes; nightly sweeps purge expired trash (30 days), expired links, and orphaned chunks with zero leaked blobs.

---

## 5. Verification, Benchmarks & Troubleshooting

Run these built-in tools from the repository root to verify any deployment or code change:

| Command | What It Verifies |
| :--- | :--- |
| `node --test "test/**/*.test.ts"` | Full automated test suite (107+ tests covering WebDAV, OCS, auth, sessions, sharing, dedup, webhooks). |
| `node tools/docs-check.ts` | Verifies every shipped feature in `src/features.ts` is documented across `README.md` and `docs/`. |
| `node tools/superiority.ts` | Runs the 9-point measured superiority scorecard (bandwidth, integrity, search, dedup, runtime) vs. Nextcloud. |
| `node tools/load.ts 25000 disk` | Benchmarks 25,000 small-file uploads, folder listing, and root ETag no-op sync checks. |
| `node tools/oracle.ts` | Replays protocol steps side-by-side against a live Nextcloud 32.0.15 Docker container. |

### Common Troubleshooting
- **`403` on WebDAV/OCS from browser JS tools:** Set `FILES_CORS_ORIGINS` to include the exact origin (e.g., `https://app.obsidian.md`) and confirm `OCS-APIRequest: true` is sent on OCS calls.
- **`429 Too Many Requests` on sign-in:** Adaptive rate limiting slowed repeated failed password attempts; wait for the `Retry-After` interval or verify `FILES_PROXY_HOPS=1` is set behind Cloud Run / reverse proxy so clients don't share one proxy IP bucket.
- **`401` on WebDAV with browser session cookie:** Browser-cookie WebDAV reads require both `requesttoken` and matching `Origin` header; sync apps should use Login Flow v2 app passwords via HTTP Basic Auth instead.
