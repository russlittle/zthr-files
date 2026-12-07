/**
 * Single source of truth for Files' feature catalog.
 * Rendered in-app at /apps/files/about and verified against repo docs by tools/docs-check.ts and test/docs.test.ts.
 */
export interface Feature {
  readonly id: string;
  readonly category: 'Core Sync & Storage' | 'Sharing & Collaboration' | 'Community Features' | 'Security & Admin';
  readonly title: string;
  readonly summary: string;
  readonly surface: string;
}

export const FEATURES: readonly Feature[] = [
  {
    id: 'webdav-chunked',
    category: 'Core Sync & Storage',
    title: 'WebDAV & Chunked Upload v2',
    summary: 'Compatible with unchanged Nextcloud Desktop, Android, iOS, and WebDAV clients; resumable out-of-order chunks with up-front quota checks.',
    surface: '/remote.php/dav/files/<user>, /remote.php/dav/uploads/<user>',
  },
  {
    id: 'delta-sync',
    category: 'Community Features',
    title: 'Binary Delta-Sync Patching',
    summary: 'Partial byte-range PATCH splices changed bytes into existing files while keeping the prior copy as a version.',
    surface: 'PATCH /remote.php/dav/files/<user>/<path>',
  },
  {
    id: 'checksums',
    category: 'Community Features',
    title: 'End-to-End File Checksums',
    summary: 'Computes, verifies, and returns SHA256, SHA1, MD5, and ADLER32 checksums via OC-Checksum.',
    surface: 'OC-Checksum header & <oc:checksums>',
  },
  {
    id: 'upload-date',
    category: 'Community Features',
    title: 'Upload Date Tracking & Sorting',
    summary: 'Records uploadedAt separately from mtime, exposes nc:upload_time, and sorts by Name, Size, Modified, or Uploaded.',
    surface: '/apps/files?sort=uploaded, <nc:upload_time>',
  },
  {
    id: 'tags',
    category: 'Community Features',
    title: 'File & Folder Tags',
    summary: 'Tag items in the web UI, WebDAV (oc:tags PROPFIND/PROPPATCH), or OCS API and filter by tag.',
    surface: '/apps/files?tag=..., /ocs/v2.php/apps/files/api/v1/tags',
  },
  {
    id: 'folder-zip',
    category: 'Community Features',
    title: 'Folder-as-ZIP Download',
    summary: 'Stream any folder as a ZIP archive with admin toggle (FILES_DISABLE_ZIP) and configurable size cap.',
    surface: '/apps/files/zip?dir=...',
  },
  {
    id: 'previews',
    category: 'Community Features',
    title: 'Safe Image & Text Previews',
    summary: 'Sandboxed SVG text previews and nosniff image thumbnails for common formats.',
    surface: '/apps/files/preview, /index.php/core/preview',
  },
  {
    id: 'cors-webdav',
    category: 'Community Features',
    title: 'Configurable WebDAV & OCS CORS',
    summary: 'Origin-scoped CORS headers for browser WebDAV tools via FILES_CORS_ORIGINS.',
    surface: 'FILES_CORS_ORIGINS',
  },
  {
    id: 'change-feed',
    category: 'Community Features',
    title: 'Incremental Change-Feed Cursor',
    summary: 'Lightweight change polling endpoint returning only nodes touched since a sequence cursor.',
    surface: '/ocs/v2.php/apps/files/api/v1/changes?since=<seq>',
  },
  {
    id: 'versions-trash',
    category: 'Core Sync & Storage',
    title: 'Labelled Versions & Trash Retention',
    summary: 'Overwrites keep labelled versions; deletes move to trash with same-ID restore and automatic retention sweeps.',
    surface: '/remote.php/dav/versions/<user>, /remote.php/dav/trashbin/<user>',
  },
  {
    id: 'sharing-ocs',
    category: 'Sharing & Collaboration',
    title: 'Person, Group & Public Link Shares',
    summary: 'OCS v1/v2 sharing where reshares never exceed giver permissions; edit link passwords and expiry in the web UI.',
    surface: '/ocs/v2.php/apps/files_sharing/api/v1/shares, /apps/files/share/update',
  },
  {
    id: 'scoped-tokens',
    category: 'Security & Admin',
    title: 'Scoped App Passwords & Remote Wipe',
    summary: 'Issue per-device app passwords with optional read-only or folder-prefix scope, and remotely wipe lost devices.',
    surface: '/ocs/v2.php/core/getapppassword, /apps/files/devices',
  },
  {
    id: 'login-rename',
    category: 'Security & Admin',
    title: 'Atomic Login-Name Rename',
    summary: 'Rename a user login without breaking file IDs, shares, versions, or device tokens.',
    surface: 'POST /ocs/v2.php/cloud/users/<id>/rename',
  },
  {
    id: 'group-admins',
    category: 'Security & Admin',
    title: 'Delegated Group-Admin Management',
    summary: 'Delegate group membership management to non-admin group admins.',
    surface: '/apps/files/groups, /ocs/v2.php/cloud/users/<id>/groupadmin',
  },
  {
    id: 'durability',
    category: 'Security & Admin',
    title: 'Crash-Safe WAL & Zero Orphaned Blobs',
    summary: 'Write-ahead log flushed before acknowledgements, scrypt passwords, strict CSP/CSRF, and full blob cleanup on purge.',
    surface: 'disk / Cloud Storage (GCS)',
  },
  {
    id: 'unified-search',
    category: 'Community Features',
    title: 'Instant Unified & Content Search',
    summary: 'Zero-config search across filenames, tags, MIME types, and text/markdown/JSON content.',
    surface: '/ocs/v2.php/search/providers/files/search, /apps/files?q=...',
  },
  {
    id: 'file-requests',
    category: 'Sharing & Collaboration',
    title: 'Anonymous File Drop Upload Links',
    summary: 'Share a folder with publicUpload/File Drop so external senders can upload without an account.',
    surface: '/s/<token>/upload, publicUpload=true',
  },
  {
    id: 'hide-download',
    category: 'Sharing & Collaboration',
    title: 'View-Only Share Links (Hide Download)',
    summary: 'Block raw downloads on public links while rendering sandboxed inline previews.',
    surface: 'hideDownload=true, /s/<token>/preview',
  },
  {
    id: 'content-dedup',
    category: 'Core Sync & Storage',
    title: 'Content-Addressed Blob Deduplication',
    summary: 'Deduplicates identical SHA-256 uploads and copy-on-write copies with real-time savings metrics.',
    surface: '/ocs/v2.php/apps/files/api/v1/storage',
  },
  {
    id: 'activity-audit',
    category: 'Community Features',
    title: 'Real-Time Activity & Audit Feed',
    summary: 'Persisted timeline of uploads, edits, tags, shares, and drops via OCS Activity API v2 and Web UI.',
    surface: '/ocs/v2.php/apps/activity/api/v2/activity, /apps/files/activity',
  },
  {
    id: 'favorites-api',
    category: 'Community Features',
    title: 'Starred Favorites & Filter',
    summary: 'Per-user favorites across own and shared files via Web UI, WebDAV oc:favorite, and ?fav=1.',
    surface: '/apps/files/favorite, /apps/files?fav=1',
  },
  {
    id: 'bulk-actions',
    category: 'Community Features',
    title: 'Multi-Select Bulk ZIP, Tag & Delete',
    summary: 'Select multiple files or folders to download as a single ZIP, batch-tag, or batch-delete.',
    surface: 'POST /apps/files/bulk',
  },
  {
    id: 'conflict-diff',
    category: 'Community Features',
    title: 'Side-by-Side Version & Conflict Diff',
    summary: 'Inspect line-by-line diffs between current files, saved versions, or conflict copies and restore.',
    surface: '/apps/files/diff, POST /apps/files/diff/restore',
  },
  {
    id: 'share-policy',
    category: 'Security & Admin',
    title: 'Enforced Share Password & Expiry Policy',
    summary: 'Admin guardrails requiring passwords and capping link lifetimes on all external shares.',
    surface: 'FILES_ENFORCE_LINK_PASSWORD, FILES_MAX_LINK_EXPIRY_DAYS',
  },
  {
    id: 'webhook-flows',
    category: 'Security & Admin',
    title: 'Signed Flow Event Webhooks',
    summary: 'HMAC-SHA256 signed JSON webhooks on file and share events with delivery tracking.',
    surface: 'FILES_WEBHOOK_URL, /ocs/v2.php/apps/files/api/v1/webhooks',
  },
];
