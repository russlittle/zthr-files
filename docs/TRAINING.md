# Files Training Guide

Hands-on walkthroughs for onboarding new users, team collaborators, and administrators.

## Module 1: Everyday User Onboarding (10 minutes)
1. **Sign in** at `/apps/files` and tour the **Files**, **Devices**, **Groups**, **Training & Help** (`/apps/files/help`), and **About** (`/apps/files/about`) navigation.
2. **Upload & organize:** Create a folder, upload files, and sort by **Name**, **Size**, **Modified (UTC)**, and **Uploaded (UTC)**.
3. **Tag & find:** Add tags (for example `finance, tax`) to a file and filter by `#tax`.
4. **Preview & ZIP:** Open a text/image preview (`/apps/files/preview`) and download a folder as ZIP (`/apps/files/zip`).
5. **Version & trash recovery:** Overwrite a file, inspect its version history, delete to trash, and restore it with its file ID intact.

## Module 2: Connecting Desktop & Mobile Sync (10 minutes)
1. Point your desktop, mobile, or WebDAV sync client (Nextcloud-compatible) to the server URL and approve via **Login Flow v2**.
2. Issue a **scoped app password** (`/ocs/v2.php/core/getapppassword?scope=read&prefix=/docs`) for a read-only integration.
3. Verify checksums (`OC-Checksum`), test incremental polling (`/ocs/v2.php/apps/files/api/v1/changes?since=0`), and practice revoking/wiping a device in `/apps/files/devices`.

## Module 3: Sharing & Collaboration (10 minutes)
1. Create a public link via **Share link**, then set a password and UTC expiry date in the banner (`/apps/files/share/update`).
2. Share a folder with a teammate or group and verify permission boundaries (reshares never exceed giver permissions).

## Module 4: Administrator & Group-Admin Operations (15 minutes)
1. Configure `FILES_CORS_ORIGINS` for browser WebDAV tools and `FILES_DISABLE_ZIP` if needed.
2. Delegate a group admin with `POST /ocs/v2.php/cloud/users/<id>/groupadmin` and verify they can add/remove members in their managed group only (`/apps/files/groups`).
3. Rename a user login with `POST /ocs/v2.php/cloud/users/<id>/rename` and confirm file IDs and shares remain intact.
4. Review WAL durability, `node tools/docs-check.ts`, and `node --test "test/**/*.test.ts"`.


## Module 5: Power-User Productivity, File Drop & Flow Automation
1. **Search & Favorites:** Use the Search bar (`/apps/files?q=...`) to match filenames, tags, or file text, and star key items with `★` (`/apps/files?fav=1`).
2. **Bulk Actions & Diffs:** Select multiple rows to download a **Bulk ZIP**, batch-tag, or batch-delete; click **Diff** on versioned files to inspect line-by-line changes before restoring.
3. **File Drop & View-Only Links:** Create a **File Drop** folder link for external submissions or a **View-only (hide download)** link for preview-only distribution.
4. **Activity, Dedup & Webhooks:** Review the **Activity & Dedup** page (`/apps/files/activity`) and configure signed **Flow Event Webhooks** (`FILES_WEBHOOK_URL`) for downstream automation.
