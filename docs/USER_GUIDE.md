# ZTHR Files User Guide

This guide covers everyday file management, connecting desktop/mobile/WebDAV sync apps, sharing securely, recovering versions, and using power-user workflows.

---

## 1. Signing In & Navigating the Web Workspace

ZTHR Files does not allow open public sign-ups. Your administrator provisions your account (or sets `FILES_ADMIN` / `FILES_ADMIN_PASSWORD` on first boot).

1. Open `/login` and enter your username and password (minimum 10 characters).
2. After sign-in, you land on `/apps/files` (`Your files`):
   - **Files:** Browse folders, sort by **Name**, **Size**, **Modified (UTC)**, or **Uploaded (UTC)**, upload in bulk, or create folders.
   - **Favorites (`/apps/files?fav=1`):** Filtered view of items you starred (`★`).
   - **Shares & Links (`/apps/files/shares`):** View, edit passwords/expiry/permissions, or revoke every active share and public link you created.
   - **Activity & Dedup (`/apps/files/activity`):** Real-time audit feed of uploads, edits, tags, shares, and File Drops plus SHA-256 deduplication savings.
   - **Devices (`/apps/files/devices`):** Manage connected desktop/mobile sync clients, issue app passwords, or remotely wipe a lost device.
   - **Training & Help (`/apps/files/help`)** and **About (`/apps/files/about`):** Built-in quickstart and live feature catalog.

---

## 2. Uploading, Organizing & Searching Files

### Drag-and-Drop Multi-File Upload & Web Upload
- Select multiple files with **Upload files** or **drag and drop one or many files** anywhere onto the folder view (`/apps/files`).
- Each file streams straight to `/remote.php/dav/files/<user>/<path>` with your session `requesttoken` and original `x-oc-mtime` timestamp.
- Server-enforced filename safety (`uploadsafe`) rejects temporary/unsafe names such as `.part`, `.filepart`, `.htaccess`, or Windows-reserved names (`CON`, `PRN`, `NUL`) before storing bytes.

### Tags, Instant Unified & Content Search
- **Add or edit tags:** Enter comma-separated tags (e.g. `finance, tax`) in any row's tag box and click **Tag**, or select multiple rows and use **Bulk Tag**.
- **Filter by tag:** Click any `#tag` badge or enter a tag in **Filter by tag** (`/apps/files?tag=tax`).
- **Instant Unified & Content Search:** Search filenames, tags, MIME types, and text/markdown/JSON file content from the **Search** bar (`/apps/files?q=invoice`) or via `GET /ocs/v2.php/search/providers/files/search?term=invoice`. Matching text files display a highlighted snippet directly in the list.

### Starred Favorites & Multi-Select Bulk Actions
- Click `☆` / `★` on any file or folder (`POST /apps/files/favorite`) or set WebDAV `oc:favorite`.
- Check multiple rows and use the **Bulk Action** bar (`POST /apps/files/bulk`):
  - **Bulk ZIP (`op=zip`):** Downloads all selected files and subfolders as a single `zthr-files-bulk.zip` archive.
  - **Bulk Tag (`op=tag`):** Applies comma-separated tags across all selected items.
  - **Bulk Delete (`op=delete`):** Moves all selected items to the 30-day trash.

### Inline Previews & Folder-as-ZIP Downloads
- Click **Preview** (`/apps/files/preview?path=...`) on supported images (`png`, `jpg`, `webp`, `gif`) or text/code files (`txt`, `md`, `json`, `csv`, `ts`, `js`, `log`, `yaml`).
- Click **Download folder ZIP** (`/apps/files/zip?dir=...`) on any folder to download its full tree as a standard store-mode ZIP (unless disabled by `FILES_DISABLE_ZIP=true`).

---

## 3. Versions, Side-by-Side Diffs & Trash Recovery

- **Automatic Versioning:** Every overwrite preserves the previous copy under `/remote.php/dav/versions/<user>/fileid/<id>`.
- **Side-by-Side Version & Conflict Diff:** Click **Diff** on any versioned file (`/apps/files/diff?path=...`) to compare line-by-line against prior versions or conflict copies, then restore any prior version in one click (`POST /apps/files/diff/restore`). Restoring a version keeps the replaced current copy as a new version so nothing is lost.
- **30-Day Trash:** Deleting a file or folder moves it to `/remote.php/dav/trashbin/<user>`. Restoring from trash preserves the item's original file ID and version history; expired trash is purged automatically after 30 days.

---

## 4. Sharing & External Collaboration

### Public Link Shares & `/apps/files/shares` Management
1. Click **Share link** on any file or folder (`POST /apps/files/share`).
2. Right in the confirmation banner—or anytime later at **Shares & Links (`/apps/files/shares`)**—you can:
   - Set or change the **Link password** (`POST /apps/files/share/update`). Changing a link password immediately invalidates existing share cookies in all browsers.
   - Set or update the **UTC Expiry (`YYYY-MM-DD`)**.
   - Toggle **View-only (hide download)** (`hideDownload=true`): renders inline sandboxed previews while blocking raw downloads (`403`).
   - Toggle **File Drop (allow upload)** (`publicUpload=true` / `permissions=4`): lets external recipients upload deliverables at `/s/<token>/upload` without creating an account or seeing existing files in the folder.
   - Click **Revoke** (`POST /apps/files/share/delete`) to terminate a link immediately.

### Person & Group Shares (Permission Attenuation)
- Share with specific users or groups via `POST /ocs/v2.php/apps/files_sharing/api/v1/shares`.
- **Reshare Safety:** A recipient can never reshare more permissions than they hold, and if an upstream share is revoked or left, any downstream public links created from that share stop working automatically.

---

## 5. Connecting Desktop, Mobile & WebDAV Clients

### Nextcloud Desktop, Android & iOS Apps
1. Install the official Nextcloud client on Windows, macOS, Linux, Android, or iOS.
2. Enter your ZTHR Files server URL (e.g., `https://files.example.org`).
3. Sign in via **Login Flow v2** in your browser—the approval screen names the requesting app and issues a dedicated per-device app password automatically.
4. View connected devices, revoke a single app password, or trigger a **Remote Wipe** (confirmed with your account password) at `/apps/files/devices`.

### Direct WebDAV Mounts & CLI Sync (`Finder`, `Explorer`, `Obsidian`, `Zotero`, `rclone`)
- **WebDAV Root:** `https://<host>/remote.php/dav/files/<login>/`
- **Scoped App Passwords:** Issue read-only or folder-scoped credentials via `GET /ocs/v2.php/core/getapppassword?scope=read&prefix=/docs` so third-party integrations cannot touch the rest of your drive.
- **Delta-Sync `PATCH` & Checksums (`OC-Checksum`):** Clients can apply byte-range `PATCH` deltas directly to existing files and verify integrity with `OC-Checksum` (`SHA256:...`).
- **Incremental Polling:** Clients can query `/ocs/v2.php/apps/files/api/v1/changes?since=<seq>` or check the root folder `ETag` instead of walking the full tree.

---

## 6. Complete Feature Reference (All 25 Capabilities)

- **WebDAV & Chunked Upload v2** (`/remote.php/dav/files/<user>/`, `/remote.php/dav/uploads/<user>/`)
- **Binary Delta-Sync Patching** (`PATCH` byte-range delta writes)
- **End-to-End File Checksums** (`OC-Checksum` `SHA256:...` verification)
- **Upload Date Tracking & Sorting** (sort by Name, Size, Modified UTC, Uploaded UTC)
- **File & Folder Tags** (`#tag` filtering and `PROPPATCH oc:tags`)
- **Folder-as-ZIP Downloads** (`/apps/files/zip`)
- **Safe Image & Text Previews** (`/apps/files/preview`)
- **Configurable WebDAV & OCS CORS** (`FILES_CORS_ORIGINS`)
- **Incremental Change-Feed Cursor** (`/ocs/v2.php/apps/files/api/v1/changes?since=<seq>`)
- **Labelled Versions & Trash Retention** (`/remote.php/dav/versions/<user>`, `/remote.php/dav/trashbin/<user>`)
- **Person, Group & Public Link Shares** (`/ocs/v2.php/apps/files_sharing/api/v1/shares`, `/apps/files/shares`)
- **Scoped App Passwords & Remote Wipe** (`/ocs/v2.php/core/getapppassword`, `/apps/files/devices`)
- **Atomic Login-Name Rename** (`POST /ocs/v2.php/cloud/users/<id>/rename`)
- **Delegated Group-Admin Management** (`/apps/files/groups`)
- **Crash-Safe WAL & Zero Orphaned Blobs** (`disk` / Cloud Storage `gcs`)
- **Instant Unified & Content Search** (`/apps/files?q=...`)
- **Anonymous File Drop Upload Links** (`/s/<token>/upload`)
- **View-Only Share Links (Hide Download)** (`hideDownload=true`)
- **Content-Addressed Blob Deduplication** (`GET /ocs/v2.php/apps/files/api/v1/storage`)
- **Real-Time Activity & Audit Feed** (`/apps/files/activity`)
- **Starred Favorites & Filter** (`/apps/files?fav=1`)
- **Multi-Select Bulk ZIP, Tag & Delete** (`POST /apps/files/bulk`)
- **Side-by-Side Version & Conflict Diff** (`/apps/files/diff`)
- **Enforced Share Password & Expiry Policy** (`FILES_ENFORCE_LINK_PASSWORD`, `FILES_MAX_LINK_EXPIRY_DAYS`)
- **Signed Flow Event Webhooks** (`FILES_WEBHOOK_URL`, `X-ZTHR-Signature`)
