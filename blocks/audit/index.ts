/**
 * Write-only hash-chained append-only audit ledger, user agreement tracking, and SOC 2 posture evaluation.
 * Zero runtime dependencies (uses Node built-in node:crypto SHA-256).
 */
import { createHash } from 'node:crypto';

export interface AuditEntry {
  readonly seq: number;
  readonly at: number;
  readonly prevHash: string;
  readonly actor: string;
  readonly owner: string;
  readonly action: string;
  readonly target: string;
  readonly detail?: string;
  readonly hash: string;
}

export interface AuditVerifyResult {
  readonly ok: boolean;
  readonly count: number;
  readonly headHash: string;
  readonly brokenAt?: number;
  readonly reason?: string;
}

export interface CompliancePolicy {
  readonly auditEnabled: boolean;
  readonly agreementRequired: boolean;
  readonly agreementVersion: string;
  readonly agreementTitle: string;
  readonly agreementText: string;
  readonly updatedAt: number;
  readonly updatedBy: string;
}

export interface AgreementAcceptance {
  readonly user: string;
  readonly version: string;
  readonly textHash: string;
  readonly acceptedAt: number;
}

export interface CompartmentRule {
  readonly path: string;
  readonly compartment: string;
  readonly noAccess: boolean;
  readonly notifyOnAccess: boolean;
  readonly updatedAt: number;
  readonly updatedBy: string;
}

export interface GcpCostEstimate {
  readonly physicalGb: number;
  readonly logicalGb: number;
  readonly dedupSavedGb: number;
  readonly gcsMonthlyUsd: number;
  readonly cloudRunMonthlyUsd: number;
  readonly totalMonthlyUsd: number;
  readonly opsRecorded: number;
}

export interface ComplianceControl {
  readonly id: string;
  readonly framework: 'SOC 2';
  readonly criterion: string;
  readonly title: string;
  readonly status: 'pass' | 'warn';
  readonly detail: string;
}

export const GENESIS_HASH = '0'.repeat(64);

export const DEFAULT_AGREEMENT_TITLE = 'Acceptable Use & Data Handling Agreement';
export const DEFAULT_AGREEMENT_TEXT =
  'By accessing this ZTHR Files workspace, you agree to handle stored files in accordance with organizational data-classification policies, protect your scoped device app passwords, and refrain from uploading unauthorized or unlawful material. File uploads, downloads, shares, and policy acknowledgments may be recorded in the tamper-evident audit ledger when enabled by your administrator.';

export function hashAgreementText(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

export function computeEntryHash(e: Omit<AuditEntry, 'hash'>): string {
  const canonical = JSON.stringify([
    e.seq,
    e.at,
    e.prevHash,
    e.actor,
    e.owner,
    e.action,
    e.target,
    e.detail ?? null,
  ]);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function sortedAuditEntries(entries: Record<string, AuditEntry> | undefined): readonly AuditEntry[] {
  if (!entries) return [];
  return Object.values(entries).sort((a, b) => a.seq - b.seq);
}

/** Appends one immutable entry to the hash-chained audit ledger. */
export function appendAuditEntry(
  entries: Record<string, AuditEntry>,
  input: Omit<AuditEntry, 'seq' | 'prevHash' | 'hash'>,
): AuditEntry {
  const existing = sortedAuditEntries(entries);
  const last = existing.at(-1);
  const seq = last ? last.seq + 1 : 1;
  const prevHash = last ? last.hash : GENESIS_HASH;
  const base: Omit<AuditEntry, 'hash'> = {
    seq,
    at: input.at,
    prevHash,
    actor: input.actor,
    owner: input.owner,
    action: input.action,
    target: input.target,
    ...(input.detail !== undefined ? { detail: input.detail } : {}),
  };
  const created: AuditEntry = { ...base, hash: computeEntryHash(base) };
  entries[String(seq)] = created;
  return created;
}

/** Verifies sequence continuity, prevHash linkage, and SHA-256 digest of every entry in the ledger. */
export function verifyAuditChain(entries: Record<string, AuditEntry> | undefined): AuditVerifyResult {
  const list = sortedAuditEntries(entries);
  let prev = GENESIS_HASH;
  for (let i = 0; i < list.length; i++) {
    const e = list[i]!;
    const expectedSeq = i + 1;
    if (e.seq !== expectedSeq) {
      return { ok: false, count: list.length, headHash: prev, brokenAt: e.seq, reason: `Expected seq ${expectedSeq}, found ${e.seq}` };
    }
    if (e.prevHash !== prev) {
      return { ok: false, count: list.length, headHash: prev, brokenAt: e.seq, reason: `prevHash mismatch at seq ${e.seq}` };
    }
    const recomputed = computeEntryHash({
      seq: e.seq,
      at: e.at,
      prevHash: e.prevHash,
      actor: e.actor,
      owner: e.owner,
      action: e.action,
      target: e.target,
      ...(e.detail !== undefined ? { detail: e.detail } : {}),
    });
    if (recomputed !== e.hash) {
      return { ok: false, count: list.length, headHash: prev, brokenAt: e.seq, reason: `Digest mismatch at seq ${e.seq}` };
    }
    prev = e.hash;
  }
  return { ok: true, count: list.length, headHash: prev };
}

export function evaluateSoc2Controls(input: {
  readonly auditEnabled: boolean;
  readonly verify: AuditVerifyResult;
  readonly agreementRequired: boolean;
  readonly agreementAcceptedCount: number;
  readonly totalUsers: number;
  readonly enforceLinkPassword: boolean;
  readonly maxLinkExpiryDays: number | null;
}): readonly ComplianceControl[] {
  return [
    {
      id: 'CC6.1',
      framework: 'SOC 2',
      criterion: 'CC6.1 · Logical Access',
      title: 'scrypt Password Hashing & Scoped Device Tokens',
      status: 'pass',
      detail: 'All account passwords use scrypt (N=2^14, r=8, p=1); WebDAV/sync clients use revocable Login Flow v2 tokens.',
    },
    {
      id: 'CC6.6',
      framework: 'SOC 2',
      criterion: 'CC6.6 · Boundary Protection',
      title: 'CSRF Token, Same-Origin & Strict CSP Headers',
      status: 'pass',
      detail: "__Host-files_session cookie (HttpOnly, Secure, SameSite=Lax), Origin check on writes/WebDAV, script-src 'self'.",
    },
    {
      id: 'CC6.7',
      framework: 'SOC 2',
      criterion: 'CC6.7 · External Sharing Guardrails',
      title: 'Link Password & Expiry Policy Enforcement',
      status: input.enforceLinkPassword || input.maxLinkExpiryDays !== null ? 'pass' : 'warn',
      detail: input.enforceLinkPassword
        ? `Mandatory link passwords active${input.maxLinkExpiryDays ? `; max expiry ${input.maxLinkExpiryDays}d` : ''}.`
        : 'Mandatory link passwords optional (set FILES_ENFORCE_LINK_PASSWORD=true to enforce).',
    },
    {
      id: 'CC7.2',
      framework: 'SOC 2',
      criterion: 'CC7.2 · Tamper-Evident Audit Trail',
      title: 'Hash-Chained Append-Only Audit Ledger',
      status: input.auditEnabled && input.verify.ok ? 'pass' : 'warn',
      detail: !input.auditEnabled
        ? 'Audit logging is currently toggled OFF by administrator policy.'
        : input.verify.ok
          ? `Enabled · ${input.verify.count} chained entries verified (head ${input.verify.headHash.slice(0, 12)}…).`
          : `Chain verification failed at seq ${input.verify.brokenAt}: ${input.verify.reason}.`,
    },
    {
      id: 'P1.1',
      framework: 'SOC 2',
      criterion: 'P1.1 · Notice & Acknowledgment',
      title: 'User Agreement Acknowledgment Gate',
      status: input.agreementRequired ? 'pass' : 'warn',
      detail: input.agreementRequired
        ? `Required · ${input.agreementAcceptedCount} of ${input.totalUsers} users have accepted the current version.`
        : 'User Agreement gate is currently toggled OFF (can be enabled in Compliance Settings).',
    },
    {
      id: 'A1.2',
      framework: 'SOC 2',
      criterion: 'A1.2 · Durability & Recovery',
      title: 'fsync Write-Ahead Log & SHA-256 Dedup Blobs',
      status: 'pass',
      detail: 'Metadata mutations flush to WAL/GCS before 2xx responses; blobs are content-addressed with reference-safe GC.',
    },
  ];
}

export function estimateGcpCost(logicalBytes: number, physicalBytes: number, opsRecorded: number): GcpCostEstimate {
  const GiB = 1024 ** 3;
  const physicalGb = physicalBytes / GiB;
  const logicalGb = logicalBytes / GiB;
  const dedupSavedGb = Math.max(0, logicalGb - physicalGb);
  const gcsMonthlyUsd = physicalGb * 0.02;
  // Cloud Run free tier covers 2M requests & 180k vCPU-s/mo; beyond that ~$0.40/M requests
  const cloudRunMonthlyUsd = opsRecorded > 2_000_000 ? ((opsRecorded - 2_000_000) / 1_000_000) * 0.4 : 0;
  return {
    physicalGb,
    logicalGb,
    dedupSavedGb,
    gcsMonthlyUsd,
    cloudRunMonthlyUsd,
    totalMonthlyUsd: gcsMonthlyUsd + cloudRunMonthlyUsd,
    opsRecorded,
  };
}
