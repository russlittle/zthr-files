# ZTHR Files

**Website:** [zthr-files-site (Cloud Run)](https://zthr-files-site-567326777025.us-central1.run.app/) · **Built with ZTHR:** [zthr.ai](https://zthr.ai) · **License:** Fair Source (`FSL-1.1-ALv2`, converts to Apache 2.0 after 2 years; see [CONTRIBUTING.md](CONTRIBUTING.md) for CLA)

A zero-PHP, zero-runtime-dependency file server that the Nextcloud apps you already have connect to and sync with, unchanged. It runs on Docker, local disk, or serverless Cloud Run and Cloud Storage, scales to zero, and ships 25 community-requested features out of the box.

It is the first product of the ZTHR factory's line, assembled from the factory's standard blocks, with the Nextcloud protocol layer on top. One part of that layer is still hand-written where a block exists: the WebDAV property side (PROPFIND, PROPPATCH, COPY, MOVE), which the webdav-props block answers only for one owner's tree. Other small parts have no block to stand on; both are listed in [What is not yet a block](#what-is-not-yet-a-block). Clean-room: written from the published client protocols and the observed behaviour of a running server, with no Nextcloud code. Functional Source License (FSL-1.1-ALv2).

## How it fits together

```mermaid
flowchart TB
  subgraph Clients["Unchanged Nextcloud clients"]
    D[Desktop sync]
    M[Phone apps]
    W[Any WebDAV client]
  end
  subgraph Files["Files: the protocol layer"]
    R[Router and sign-in]
    DAV[WebDAV: files, uploads, trash, versions, locks]
    OCS[OCS: capabilities, sharing, people, app passwords]
    P[Pages: login flow, public links, status]
    WEB[Web interface: browse, upload, share]
    V[Each person's view: own files plus shares, permission letters, quota]
  end
  subgraph Blocks["Standard blocks"]
    T[tree]
    O[objects]
    U[uploads]
    L[leases]
    G[grants]
    DV[devices]
    X[dav]
    RT[retention]
    RS[resilience]
    RL[ratelimit]
    US[uploadsafe]
    OS[ocs-share-api]
    PH[password-hash]
    SE[sessions]
    SH[secheaders]
    CC[cors-cookies]
    CR[crypto]
  end
  subgraph Store["Google Cloud"]
    B[(Cloud Storage\nbytes)]
    S[(Cloud Storage\nstate log and snapshots)]
  end
  B2[Browser] --> R
  Clients --> R --> DAV & OCS & P & WEB
  DAV & OCS & P --> V
  V --> T & O & U & L & G & DV
  DAV --> X
  V --> RT
  O --> B
  T & G & DV & U --> S
  O -. retries .-> RS
  R --> RL
  V --> US
  OCS --> OS --> G
  R --> PH
  WEB --> SE & SH & CC
  P --> CR & SH
  R --> SH
```

| Block | What it does in Files |
| --- | --- |
| tree | Folders and files with stable ids, kept through moves between people's trees; names in Unicode NFC; a change re-tags every folder above it, so an app skips unchanged folders in one comparison |
| objects | Bytes streamed once with checksums computed on the way; byte ranges; joins done in the bucket |
| uploads | Chunked uploads in any order, resumable, quota checked before the first byte, each chunk cut off at what may still arrive, chunks kept until the file is saved, idle uploads swept |
| leases | WebDAV locks that end on their own |
| grants | Shares with people, groups and links: never more than the giver has, and a reshare never more than its giver still has (a public link a person made of something shared with them stops when that share is taken back or left, where Nextcloud would hand it to the owner); leaving a share for yourself alone; link passwords hashed and throttled; expiry |
| ocs-share-api | Nextcloud's sharing API (OCS v1 and v2, JSON or XML) over grants: each share shown as the asker sees it; the OCS-APIRequest header required, as Nextcloud does against cross-site requests |
| password-hash | People's login passwords: hashed with scrypt in a self-describing form, upgraded on sign-in when the settings rise, and a login that does not exist checked at the same cost as one that does |
| sessions | Web-interface sessions: ended after 30 minutes unused, after 12 hours in all, and on a new password or disabling |
| secheaders | The security headers on every answer (pages load only what they name, everything else loads nothing, no referrer is sent), the session cookie (__Host-, HttpOnly, Secure, SameSite=Lax), and request tokens checked together with the request's origin, for WebDAV reads with the cookie too |
| cors-cookies | Reading the Cookie header, and writing the public-link cookie with its path and expiry |
| password-policy | What a login password must be: 10 to 256 characters of plain text, refused in the block's own words |
| crypto | The signed token that remembers a public link opened with its password: for that link only, honoured for 12 hours, sent back only under the link's own path |
| devices | The browser sign-in for a new app, an app password per device, revoke one, wipe one or all |
| dav | The XML reader (no DTDs, so no external entities; every name an XML name), the multistatus writer, and the WebDAV headers, If included |
| retention | Plans what the trash and old versions give up each night |
| resilience | Timeouts and jittered retries on every call to Cloud Storage |
| ratelimit | Wrong passwords slow an address down, per login and over all logins, with a Retry-After the apps can wait on; a right password clears only that login's mistakes |
| uploadsafe | Names the apps cannot hold (.part, .htaccess, Windows-reserved names) refused before any bytes are kept |
| oracle | Checks Files against a real Nextcloud, request by request |

## What it keeps

Bytes are objects in the bucket, named by random keys, never by file names. Everything else is records in one state, kept as a log.

```mermaid
erDiagram
  PERSON ||--o{ NODE : owns
  PERSON ||--o{ DEVICE : "signs in with"
  NODE ||--o{ NODE : contains
  NODE ||--o{ GRANT : "shared by"
  NODE ||--o{ VERSION : "earlier copies"
  PERSON ||--o{ TRASHED : deleted
  PERSON ||--o{ SESSION : uploading
  PERSON {
    string id
    string display
    string passwordHash "password-hash block: zthr1, scrypt"
    int quota "null is no limit"
    bool admin
    string[] groups
    bool disabled
    int[] favorites "node ids; each person's own"
  }
  NODE {
    int id "stable; kept through moves and restores"
    int parent
    string name "Unicode NFC"
    string kind "file or folder"
    int size "a folder's is everything inside"
    string etag "changes with it and every folder above"
    int mtime
    string blob "object key, for a file"
    string[] checksums
  }
  GRANT {
    int id
    int resource
    string kind "person, group or link"
    string[] left "members who left a group grant"
    int permissions "read 1, update 2, create 4, delete 8, share 16"
    string token "for a link"
    string passwordHash "for a link, optional"
    int expires
  }
  DEVICE {
    int id
    string name
    string hash "sha256 of the app password"
    bool wipe
  }
  VERSION {
    string id
    string blob
    int size
    int closedAt
  }
  TRASHED {
    string id
    string original
    int deletedAt
  }
  SESSION {
    string id
    string destination
    map chunks
  }
```

The state is a write-ahead log: each change appends only the records it touched, a snapshot every 2,000 entries lets the older ones go, and a restart replays the snapshot and what follows it. A request that changes anything is answered only after its entry is written and forced to disk (and on a disk store, the file's bytes too), so nothing a client was told is saved can be lost, even when the machine crashes. A line torn by a crash mid-write is the last one and was never acknowledged: it is reported and cut off. A damaged line anywhere else is corruption, and Files refuses to start on it. A second writer is refused rather than interleaved.

## How an app signs in

```mermaid
sequenceDiagram
  participant A as Desktop app
  participant F as Files
  participant B as Browser
  A->>F: POST /index.php/login/v2
  F-->>A: poll token, and a sign-in page address
  A->>B: opens the sign-in page
  loop until approved
    A->>F: POST /login/v2/poll (token)
    F-->>A: 404 not yet
  end
  B->>F: login name and password
  F->>F: issue an app password for this device, keep only its hash
  A->>F: POST /login/v2/poll (token)
  F-->>A: server, login name, app password (once)
  A->>F: every request after: Basic login name : app password
```

## How a large file arrives

```mermaid
sequenceDiagram
  participant A as App
  participant F as Files
  participant S as Cloud Storage
  A->>F: MKCOL /uploads/ana/id (Destination, total length)
  F->>F: quota checked now, before any bytes
  par chunks, in any order
    A->>F: PUT /uploads/ana/id/00002
    F->>S: one object
  and
    A->>F: PUT /uploads/ana/id/00001
    F->>S: one object
  end
  A->>F: MOVE /uploads/ana/id/.file
  F->>S: compose (32 at a time)
  F->>F: one log entry, forced to disk: the file node and its folders
  F->>S: delete the chunks, now that the file is saved
  F-->>A: 201, etag, file id
```

## Measured

| Journey | Result | Where |
| --- | --- | --- |
| 25,000 small files, six at a time, as the desktop app sends them | 14.1 s (1,779 a second; p95 7.3 ms) | This machine, disk store, server in process (`node tools/load.ts 25000 disk`) |
| Listing all 100 folders of those files | 0.4 s | Same run |
| Checking that nothing changed | 0.7 ms: one root etag | Same run |
| One small file write, logged | under 2 KB, whatever the tree's size | `test/state.test.ts` |

On Cloud Run each write adds an object upload and a log entry to the bucket; those numbers come from the first deployed run, and the CI job records the in-process run on every change.

## What works, and what does not yet

| Works | Not yet |
| --- | --- |
| Login flow v2 (the sign-in page names the app asking), app passwords, revoke, remote wipe by the person or an admin in the web interface (confirmed with their own password), or by an admin over the provisioning API | The Nextcloud web interface itself (it is server-rendered PHP); Files has its own, simpler one |
| A web interface: sign in, browse, upload, download, make folders, delete to the trash, share by link | Editing share passwords and expiry in the web interface (the apps do it) |
| Files over WebDAV: list, read, ranges, write, folders, move, copy, delete | Thumbnails and previews (`has-preview` is false) |
| Chunked upload v2, resumable, with quota up front | Bulk upload, and the older chunking v1 |
| If-Match, If-None-Match and WebDAV If headers (lock tokens and etags): no silent overwrite | Downloading a whole folder as a ZIP |
| Versions: every overwrite kept, restore keeps the replaced copy, label one, delete one | Calendars and contacts (CalDAV, CardDAV: the dav block is ready for them) |
| Trash: delete, list, restore with the same id, purge, nightly sweep | Push notifications of changes (apps poll instead) |
| Shares with people, groups and links; permissions; passwords; expiry; leaving a share made with you or your group, for yourself alone | Federation, end-to-end encryption, group folders, the app store |
| Favourites that are each person's own, on shared files too; other properties on a shared file need the right to change it | |
| Quotas counting old versions and the trash; admins adding, disabling and removing people (disabling or a new password ends web sessions) | Comments and tags beyond favourites |
| WebDAV locks with time limits, checked on every change | |
| Names in Unicode NFC, as Nextcloud keeps them: é typed on a Mac and on Windows is one file | |
| Moves into and out of folders shared with you keep the file id and its versions | |
| Cloud Storage for bytes and state, on Cloud Run | A document database for state at more than one instance |

## What is not yet a block

| Hand-written here | Why no block answers it yet |
| --- | --- |
| WebDAV properties, PROPPATCH, COPY and MOVE (`src/webdav.ts`) | The webdav-props block answers them over one owner's tree. Files answers over each person's view: their own files plus folders mounted from other people's trees, with Nextcloud's permission letters, share types, per-person favourites, lock properties, quota that counts versions and the trash, Sabre-shaped errors, and moves across mounts that keep ids and versions. The block needs a view, a property registry and lock and permission hooks before Files can stand on it. |
| Provisioning, capabilities and app-password endpoints (`src/ocs.ts`) | Nextcloud's own wire for them; no block covers it. Their envelope uses the ocs-share-api block's XML writer. |
| Each person's view, permission letters, trash, versions (`src/app.ts`) | Nextcloud-specific behaviour assembled over tree, grants and retention. |
| Reading HTTP Basic credentials (`basicCredentials` in `src/http.ts`, used by sign-in and by password links) | The only block that reads Basic, client-registry, form-decodes both parts for OAuth clients (RFC 6749), which would change a password holding + or %. |
| The error-to-status mapping (`statusOf` in `src/http.ts`) | It maps each block's own error classes to the statuses Nextcloud's clients expect; no block holds that table. |
| The public-link cookie's name, key and life (`src/pages.ts`) | Composed from crypto (sign and verify) and cors-cookies (the Set-Cookie); no block holds a signed, path-scoped cookie as one piece. |
| The login flow v2 pages (`src/pages.ts`) | Nextcloud's page wire over the devices block, which holds the flow itself. |

## Documentation, Training & In-App Help

- **In-app pages:** [About Files](/apps/files/about) (live feature catalog and version), [Training & Help](/apps/files/help), and [Activity & Dedup](/apps/files/activity).
- **Repo guides (enforced by `node tools/docs-check.ts` and `test/docs.test.ts`):**
  - [User Guide](docs/USER_GUIDE.md) — client setup, WebDAV & chunked sync, delta-sync `PATCH`, checksums, upload-date sorting, tags, ZIP downloads, previews, Instant Unified & Content Search, Starred Favorites & Filter, Multi-Select Bulk ZIP, Tag & Delete, Side-by-Side Version & Conflict Diff, Anonymous File Drop Upload Links, View-Only Share Links (Hide Download), and Real-Time Activity & Audit Feed.
  - [Admin Guide](docs/ADMIN_GUIDE.md) — environment variables (`FILES_CORS_ORIGINS`, `FILES_DISABLE_ZIP`, `FILES_ENFORCE_LINK_PASSWORD`, `FILES_MAX_LINK_EXPIRY_DAYS`, `FILES_WEBHOOK_URL`), Content-Addressed Blob Deduplication, Enforced Share Password & Expiry Policy, Signed Flow Event Webhooks, scoped app passwords, atomic login-name rename, delegated group-admin management, incremental change-feed, and Cloud Run deployment.
  - [Training Guide](docs/TRAINING.md) — hands-on onboarding modules for users, sync clients, collaborators, and administrators.

## Run it

```bash
cd files
FILES_STORE=disk FILES_DIR=./data FILES_ADMIN=admin FILES_ADMIN_PASSWORD='a long password' node src/main.ts
node --test "test/**/*.test.ts"
node tools/docs-check.ts
node tools/load.ts 25000 disk
```

Node 22.18 or later runs it directly: there is no build step and no dependency. Deploying: [deploy/README.md](deploy/README.md).
