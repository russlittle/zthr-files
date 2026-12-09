# Files User Guide

## Signing in & Connecting Apps
- **Web interface:** Open `/apps/files` and sign in with your login name and password.
- **Desktop, Android, iOS & WebDAV sync apps:** Enter the server URL in your sync client (compatible with Nextcloud Desktop/mobile and standard WebDAV clients) and complete the browser approval flow (**Login Flow v2**). Each device gets its own app password.
- **Scoped app passwords:** Request `/ocs/v2.php/core/getapppassword?scope=read&prefix=/docs` for read-only or folder-scoped tokens.
- **Lost devices:** Open **Devices** (`/apps/files/devices`) to **Sign out** or **Wipe** a device (confirmed with your account password).

## Managing Files & Folders
- **Upload & chunked sync:** Upload files in the browser or via WebDAV (`/remote.php/dav/files/<user>`). Large uploads use resumable **Chunked Upload v2** (`/remote.php/dav/uploads/<user>`) with up-front quota checks.
- **Delta-sync patching:** Clients can patch changed byte ranges in-place with `PATCH /remote.php/dav/files/<user>/<path>` while keeping the previous copy as a version.
- **Checksums:** `OC-Checksum` and `<oc:checksums>` verify `SHA256`, `SHA1`, `MD5`, and `ADLER32` end-to-end.
- **Upload Date & Sorting:** The web UI tracks both **Modified (UTC)** and **Uploaded (UTC)** (`<nc:upload_time>`). Click any column header (`Name`, `Size`, `Modified`, `Uploaded`) to sort.
- **Tags:** Add comma-separated tags in the web UI, via WebDAV (`PROPPATCH oc:tags`), or via OCS (`/ocs/v2.php/apps/files/api/v1/tags`), and filter with `?tag=<name>`.
- **Folder-as-ZIP Download:** Click **Download folder ZIP** or **ZIP** on any folder (`/apps/files/zip?dir=...`).
- **Previews:** Open `/apps/files/preview?path=...` or `/index.php/core/preview?fileId=...` for sandboxed text SVG and image previews.
- **Versions & Trash:** Overwrites keep labelled versions (`/remote.php/dav/versions/<user>`); deletes go to trash (`/remote.php/dav/trashbin/<user>`) with same-ID restore.

## Sharing & Collaboration
- **Share Links:** Click **Share link** on any item, then set an optional password and UTC expiry date directly in the banner (`/apps/files/share/update`).
- **Person & Group Shares:** Share via OCS (`/ocs/v2.php/apps/files_sharing/api/v1/shares`). Reshares never exceed what you hold, and revoking/leaving a share automatically stops downstream public links.

## In-App Help & Feature Catalog
- Open **About** (`/apps/files/about`) for the live feature catalog and version.
- Open **Training & Help** (`/apps/files/help`) for quick reference inside the app.

## Complete Feature Catalog
- **WebDAV & Chunked Upload v2** (`/remote.php/dav/files/<user>`, `/remote.php/dav/uploads/<user>`)
- **Binary Delta-Sync Patching** (`PATCH /remote.php/dav/files/<user>/<path>`)
- **End-to-End File Checksums** (`OC-Checksum` header & `<oc:checksums>`)
- **Upload Date Tracking & Sorting** (`/apps/files?sort=uploaded`, `<nc:upload_time>`)
- **File & Folder Tags** (`/apps/files?tag=...`, `/ocs/v2.php/apps/files/api/v1/tags`)
- **Folder-as-ZIP Download** (`/apps/files/zip?dir=...`)
- **Safe Image & Text Previews** (`/apps/files/preview`, `/index.php/core/preview`)
- **Configurable WebDAV & OCS CORS** (`FILES_CORS_ORIGINS`)
- **Incremental Change-Feed Cursor** (`/ocs/v2.php/apps/files/api/v1/changes?since=<seq>`)
- **Labelled Versions & Trash Retention** (`/remote.php/dav/versions/<user>`, `/remote.php/dav/trashbin/<user>`)
- **Person, Group & Public Link Shares** (`/ocs/v2.php/apps/files_sharing/api/v1/shares`, `/apps/files/shares`, `/apps/files/share/update`, `/apps/files/share/delete`)
- **Drag-and-Drop Multi-File Web Upload** (select multiple files or drag and drop directly onto `/apps/files`)
- **Scoped App Passwords & Remote Wipe** (`/ocs/v2.php/core/getapppassword`, `/apps/files/devices`)
- **Atomic Login-Name Rename** (`POST /ocs/v2.php/cloud/users/<id>/rename`)
- **Delegated Group-Admin Management** (`/apps/files/groups`, `/ocs/v2.php/cloud/users/<id>/groupadmin`)
- **Crash-Safe WAL & Zero Orphaned Blobs** (`disk` / Cloud Storage `gcs`)


## Additional User Features

- **Instant Unified & Content Search:** Search filenames, tags, MIME types, and text/markdown/JSON content via `/apps/files?q=...` or `GET /ocs/v2.php/search/providers/files/search?term=...`.
- **Anonymous File Drop Upload Links:** Share a folder with `File Drop` (`publicUpload=true` or `permissions=4`) so external recipients can drop files via `/s/<token>/upload` without an account.
- **View-Only Share Links (Hide Download):** Enable `hideDownload=true` (or check *View-only (hide download)* in the web UI) to render inline sandboxed previews while blocking raw downloads (`403`).
- **Real-Time Activity & Audit Feed:** Inspect uploads, edits, tags, shares, and file drops in `/apps/files/activity` or `GET /ocs/v2.php/apps/activity/api/v2/activity`.
- **Starred Favorites & Filter:** Click `☆` / `★` in any row (`POST /apps/files/favorite`), use WebDAV `oc:favorite`, and filter with `/apps/files?fav=1`.
- **Multi-Select Bulk ZIP, Tag & Delete:** Select multiple checkboxes and use `POST /apps/files/bulk` (`op=zip`, `op=tag`, `op=delete`) to act on batches at once.
- **Side-by-Side Version & Conflict Diff:** Click `Diff` on any versioned file (`/apps/files/diff?path=...`) to compare line-by-line against prior versions or conflict copies and restore with one click.
