# ZTHR Files

**Website:** [zthr-files-site (Cloud Run)](https://zthr-files-site-567326777025.us-central1.run.app/) · **Live Demo:** [Cloud Run Demo](https://files-567326777025.us-central1.run.app/login) · **License:** Fair Source (`FSL-1.1-ALv2`, converts to Apache 2.0 after 2 years; see [CONTRIBUTING.md](CONTRIBUTING.md) for CLA)

A zero-PHP, zero-runtime-dependency file server that standard Nextcloud desktop, mobile, and WebDAV clients connect to and sync with unchanged. It runs on Docker, local disk, or serverless Cloud Run + Google Cloud Storage, scales to zero, and ships 25 community-requested features out of the box.

Clean-room implementation written from the published WebDAV/OCS client protocols and observed server behaviour, with no Nextcloud code.

## Architecture Overview

```mermaid
flowchart TB
  subgraph Clients["Unchanged Nextcloud & WebDAV clients"]
    D[Desktop sync]
    M[Phone apps]
    W[Any WebDAV client]
  end
  subgraph Files["Protocol & Web Layer (src/)"]
    R[Router and sign-in]
    DAV[WebDAV: files, uploads, trash, versions, locks]
    OCS[OCS: capabilities, sharing, people, app passwords]
    P[Pages: login flow v2, public links, status]
    WEB[Web interface: browse, upload, search, share, audit]
    V[Per-user view: own files, mounted shares, permissions, quota]
  end
  subgraph Core["Core Security, Protocol & Storage Modules"]
    T[Tree, versioning & Unicode NFC]
    O[Content-addressed object store]
    U[Chunked upload & quota guard]
    G[Grants, OCS share API & retention]
    SEC[Auth, scrypt, sessions, CSP, rate limiting & upload safety]
  end
  subgraph Store["Storage Backend"]
    B[(Cloud Storage / Disk\nbytes)]
    S[(Cloud Storage / Disk\nstate log & snapshots)]
  end
  B2[Browser] --> R
  Clients --> R --> DAV & OCS & P & WEB
  DAV & OCS & P --> V
  V --> T & O & U & G & SEC
  O --> B
  T & G & U --> S
```

### Core Capabilities
- **Tree & Versioning:** Stable file/folder IDs across moves between shared trees, Unicode NFC normalization, parent folder ETag propagation, automatic overwrite versioning with restore/label/delete, and trash with nightly retention sweeps.
- **Content-Addressed Object Storage:** Streaming SHA-256 deduplication, HTTP byte ranges, bucket-side chunk assembly, and jittered retries with timeouts.
- **Chunked Upload v2:** Resumable out-of-order chunked uploads with upfront quota verification and idle-upload cleanup.
- **Sharing & Permissions (OCS v1/v2):** User, group, and public-link shares with strict permission attenuation (reshares never exceed the grantor's current access), password-protected links, expiry policies, File Drop anonymous uploads, and view-only (hide-download) previews.
- **Auth & Security Defaults:** `scrypt` password hashing, Login Flow v2 + per-device app passwords with remote wipe, 30-minute idle / 12-hour absolute sessions, `__Host-` `HttpOnly` `Secure` cookies, strict CSP + origin checks, adaptive per-IP/per-login rate limiting, and safe-filename enforcement.

## Storage Model

File bytes are stored as content-addressed objects named by key rather than user filenames. Metadata, shares, versions, trash, and audit events are recorded in an append-only state log with periodic snapshots.

```mermaid
erDiagram
  PERSON ||--o{ NODE : owns
  PERSON ||--o{ DEVICE : signs-in
  NODE ||--o{ VERSION : keeps
  NODE ||--o{ GRANT : shares
  NODE {
    string id
    string name
    string etag
  }
  GRANT {
    string kind
    int permissions
    string expires
  }
  PERSON {
    string login
    int quota
  }
```

## Performance Benchmarks

| Journey | Result | Where |
| --- | --- | --- |
| 25,000 small files, six at a time, as the desktop app sends them | 14.1 s (1,779/sec; p95 7.3 ms) | Local disk store, in-process (`node tools/load.ts 25000 disk`) |
| Listing all 100 folders of those files | 0.4 s | Same run |
| Checking that nothing changed | 0.7 ms (single root ETag) | Same run |
| One small file write, logged | Under 2 KB regardless of tree size | `test/state.test.ts` |

## What Works & Scope Boundaries

| Included & Verified | Out of Scope / Not Included |
| --- | --- |
| Login Flow v2, scoped app passwords, revoke, remote wipe (web UI & provisioning API) | Nextcloud's PHP web UI (Files ships its own lightweight web workspace) |
| Web workspace: browse, drag-and-drop multi-file upload, preview, search, tags, favorites, version diff, bulk ZIP/delete/tag, and edit/revoke share links (`/apps/files/shares`) | Nextcloud's PHP web UI (Files ships its own lightweight web workspace) |
| Full WebDAV: `PROPFIND`, `PROPPATCH`, `GET` (ranges), `PUT`, `MKCOL`, `COPY`, `MOVE`, `DELETE`, `LOCK`/`UNLOCK` | Legacy chunking v1 |
| Chunked upload v2, resumable, upfront quota check, `If-Match` / `If-None-Match` / `If` lock headers | CalDAV / CardDAV (calendars & contacts) |
| Versions (keep on overwrite, restore, label, delete) & Trash (list, restore, purge, nightly sweep) | Push notifications (clients poll via root ETag) |
| User, group & link shares, permissions, passwords, expiry, File Drop, View-Only (`hideDownload`), leave & revoke shares | Federation, end-to-end encryption, group folders, PHP app store |
| Content-addressed SHA-256 deduplication, unified/content search, signed flow webhooks, activity/audit feed | Federation, end-to-end encryption, group folders, PHP app store |
| Cloud Storage + Cloud Run scale-to-zero deployment | Multi-instance document database for active-active horizontal writes |

## Documentation, Training & In-App Help

- **In-app pages:** `/apps/files/about` (live feature catalog and version), `/apps/files/help` (training & quickstart), and `/apps/files/activity` (audit & deduplication stats).
- **Repo guides (verified by `node tools/docs-check.ts` and `test/docs.test.ts`):**
  - [User Guide](docs/USER_GUIDE.md) — client setup, WebDAV & chunked sync, delta-sync `PATCH`, checksums, upload-date sorting, tags, ZIP downloads, previews, Instant Unified & Content Search, Starred Favorites, Multi-Select Bulk ZIP/Tag/Delete, Side-by-Side Version & Conflict Diff, Anonymous File Drop Links, View-Only Share Links, and Real-Time Activity Feed.
  - [Admin Guide](docs/ADMIN_GUIDE.md) — environment variables (`FILES_CORS_ORIGINS`, `FILES_DISABLE_ZIP`, `FILES_ENFORCE_LINK_PASSWORD`, `FILES_MAX_LINK_EXPIRY_DAYS`, `FILES_WEBHOOK_URL`), deduplication, share policies, webhooks, scoped app passwords, atomic login rename, delegated group-admin management, change-feed, and Cloud Run deployment.
  - [Training Guide](docs/TRAINING.md) — hands-on onboarding modules for users, sync clients, collaborators, and administrators.

## Run Locally & Verify

```bash
FILES_STORE=disk FILES_DIR=./data FILES_ADMIN=admin FILES_ADMIN_PASSWORD='a-long-admin-password' node src/main.ts
node --test "test/**/*.test.ts"
node tools/docs-check.ts
node tools/superiority.ts
node tools/load.ts 25000 disk
```
