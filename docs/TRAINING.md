# ZTHR Files Training Curriculum

Role-based, hands-on training modules with concrete exercises and verification checkpoints. Built-in quickstart guidance is also available inside every running server at `/apps/files/help`.

---

## Module 1: Everyday User Onboarding (10 Minutes)
**Audience:** All end users transitioning from Google Drive, Dropbox, or Nextcloud.  
**Goal:** Sign in, organize folders, upload in bulk, search, tag, and recover deleted or overwritten files.

### Hands-On Exercises
1. **Sign In & Tour:** Open `/login` and sign in. Tour **Files** (`/apps/files`), **Favorites** (`/apps/files?fav=1`), **Shares & Links** (`/apps/files/shares`), **Activity & Dedup** (`/apps/files/activity`), and **Devices** (`/apps/files/devices`).
2. **Create & Upload in Bulk:** Click **Make it** to create a `Projects` folder, open it, and drag-and-drop 3–5 files onto the page (or pick multiple files via **Upload files**).
3. **Sort & Tag:** Click column headers to sort by **Name**, **Size**, **Modified (UTC)**, and **Uploaded (UTC)**. Add `finance, tax` to a file's tag box, click **Tag**, then click `#tax` to filter.
4. **Inline Preview & ZIP:** Open a text/image preview (`/apps/files/preview`) and click **Download folder ZIP** (`/apps/files/zip`) to verify standard ZIP export.
5. **Trash & Version Recovery:** Upload a second copy of an existing `.txt` file, click **Diff** (`/apps/files/diff`) to compare versions side-by-side and restore the previous copy, then delete a test file and restore it from trash.

**Checkpoint:** You can upload multiple files, find any file by tag or content search, inspect a version diff, and restore a deleted item with its file ID intact.

---

## Module 2: Connecting Desktop, Mobile & WebDAV Clients (10 Minutes)
**Audience:** Users syncing folders to laptops/phones or integrating tools like Obsidian and Zotero.  
**Goal:** Pair unchanged Nextcloud/WebDAV clients using Login Flow v2 and scoped app passwords.

### Hands-On Exercises
1. **Pair Official Nextcloud Client:** Open the Nextcloud Desktop, Android, or iOS app, enter your ZTHR Files server URL, and approve the browser **Login Flow v2** prompt.
2. **Verify Device Listing:** Open `/apps/files/devices` and confirm the newly paired device appears with its own scoped app password.
3. **Issue a Folder-Scoped Read-Only Password:** Request a restricted credential (`GET /ocs/v2.php/core/getapppassword?scope=read&prefix=/docs`) for an automated backup or read-only viewer.
4. **Practice Revoke & Remote Wipe:** Revoke a test device, and verify that triggering **Remote Wipe** prompts for your account password confirmation before queuing wipe.

**Checkpoint:** Your desktop/mobile client syncs cleanly over WebDAV (`/remote.php/dav/files/<login>/`), and you know how to revoke or wipe a lost device.

---

## Module 3: Secure Sharing & External Collaboration (10 Minutes)
**Audience:** Team members sharing deliverables with clients or external partners.  
**Goal:** Share password-protected links, View-Only previews, and anonymous File Drop folders safely.

### Hands-On Exercises
1. **Create a Public Link:** Click **Share link** on any file, copy the `/s/<token>` URL, and test opening it in a private/incognito window.
2. **Manage in `/apps/files/shares`:** Open **Shares & Links** (`/apps/files/shares`), set a password and UTC expiry (`YYYY-MM-DD`), check **View-only (hide download)**, and click **Save**.
3. **Verify View-Only Protection:** Open the updated link in incognito, unlock with the password, and confirm inline preview works while raw `/download` returns `403`.
4. **Create a File Drop Folder:** Create a `Client Uploads` folder, click **Share link**, enable **File Drop (allow upload)** (`permissions=4` / `publicUpload=true`), and drop a test file via `/s/<token>/upload` without logging in.
5. **Test Permission Attenuation:** Share a read-only folder with a teammate and confirm any downstream public link they create cannot grant write access and stops working if you revoke the parent share.

**Checkpoint:** You can manage passwords, expiry, View-Only mode, File Drop, and link revocation from `/apps/files/shares`.

---

## Module 4: Power-User Search, Bulk Actions & Flow Automation (10 Minutes)
**Audience:** Operations leads, project managers, and automation engineers.  
**Goal:** Master unified content search, bulk actions, deduplication visibility, and webhooks.

### Hands-On Exercises
1. **Unified Content Search:** Type a word that appears *inside* a `.txt`/`.md`/`.json` file into the Search box (`/apps/files?q=...`) and verify the highlighted content snippet appears.
2. **Favorites & Bulk Actions:** Star 2 files (`★`), filter `/apps/files?fav=1`, then check multiple rows to run **Bulk ZIP**, **Bulk Tag**, and **Bulk Delete** (`POST /apps/files/bulk`).
3. **Inspect Deduplication Savings:** Upload the exact same file twice under different names, then open **Activity & Dedup** (`/apps/files/activity`) to see physical vs. logical bytes saved.
4. **Test Flow Event Webhooks:** Configure `FILES_WEBHOOK_URL` and `FILES_WEBHOOK_SECRET` (or register via `/ocs/v2.php/apps/files/api/v1/webhooks`) and verify `X-ZTHR-Signature: sha256=...` fires on upload/share events.

**Checkpoint:** You can locate content inside files in under a second, batch-manage selections, and verify deduplication and webhook events.

---

## Module 5: Administrator & Group-Admin Operations (15 Minutes)
**Audience:** System administrators and delegated team leads.  
**Goal:** Provision users, delegate group admins, rename logins safely, enforce policies, and run verification tools.

### Hands-On Exercises
1. **Provision & Configure Quotas:** Create user `alice` with a `10 GB` quota via `POST /ocs/v2.php/cloud/users`, then update her quota via `PUT`.
2. **Delegate a Group Admin:** Run `POST /ocs/v2.php/cloud/users/alice/groupadmin` with `groupid=engineering`, sign in as `alice`, and verify `/apps/files/groups` shows only `engineering`.
3. **Atomic Login Rename:** Rename `alice` to `alice.smith` via `POST /ocs/v2.php/cloud/users/alice/rename` (`newid=alice.smith`) and verify all files, versions, and shares stay intact.
4. **Enforce Share Guardrails & CORS:** Set `FILES_ENFORCE_LINK_PASSWORD=true`, `FILES_MAX_LINK_EXPIRY_DAYS=30`, `FILES_CORS_ORIGINS`, and `FILES_DISABLE_ZIP` as needed for your org.
5. **Run Verification Suite:** Execute `node tools/docs-check.ts`, `node tools/superiority.ts`, and `node --test "test/**/*.test.ts"` to confirm all 25 features and durability invariants pass.

**Checkpoint:** You can deploy, provision, audit, and verify a production ZTHR Files instance on Docker, local disk, or Cloud Run + GCS.
