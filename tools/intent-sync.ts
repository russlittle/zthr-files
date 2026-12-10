/**
 * Non-retroactive, approval-gated reverse-sync hook between the live ZTHR Files build
 * and the upstream ZTHR Factory intent/spec (https://zthr.ai/files/intake).
 *
 * Usage:
 *   node tools/intent-sync.ts --check     # Fails (exit 1) and writes docs/PROPOSED_INTENT_UPDATE.md on unapproved drift
 *   node tools/intent-sync.ts --approve   # Records explicit human approval into docs/INTENT_SYNC.json
 *
 * Never mutates the canonical intent retroactively without explicit approval.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { FEATURES } from '../src/features.ts';

export interface IntentSnapshot {
  readonly schema: 'zthr-intent-sync/1';
  readonly intentUrl: string;
  readonly approvedAt: string;
  readonly featureIds: readonly string[];
  readonly routes: readonly string[];
  readonly buildDigest: string;
}

const TRACKED_ROUTES = [
  '/apps/files',
  '/apps/files/about',
  '/apps/files/help',
  '/apps/files/shares',
  '/apps/files/activity',
  '/apps/files/devices',
  '/apps/files/groups',
  '/apps/files/compliance',
  '/apps/files/admin',
] as const;

export function currentBuildState(rootDir: string): {
  featureIds: string[];
  routes: string[];
  buildDigest: string;
} {
  const webSrc = readFileSync(join(rootDir, 'src/web.ts'), 'utf8');
  const routes = TRACKED_ROUTES.filter((r) => webSrc.includes(r));
  const featureIds = FEATURES.map((f) => f.id);
  const digest = createHash('sha256')
    .update(JSON.stringify({ features: FEATURES, routes }))
    .digest('hex');
  return { featureIds, routes, buildDigest: digest };
}

export function checkIntentSync(
  rootDir: string,
  options: { approve?: boolean; now?: () => string } = {},
): { ok: boolean; addedFeatures: string[]; removedFeatures: string[]; addedRoutes: string[]; removedRoutes: string[]; proposalPath?: string } {
  const syncPath = join(rootDir, 'docs/INTENT_SYNC.json');
  const proposalPath = join(rootDir, 'docs/PROPOSED_INTENT_UPDATE.md');
  const cur = currentBuildState(rootDir);

  if (options.approve) {
    const snap: IntentSnapshot = {
      schema: 'zthr-intent-sync/1',
      intentUrl: 'https://zthr.ai/files/intake',
      approvedAt: (options.now ?? (() => new Date().toISOString()))(),
      featureIds: cur.featureIds,
      routes: cur.routes,
      buildDigest: cur.buildDigest,
    };
    writeFileSync(syncPath, JSON.stringify(snap, null, 2) + '\n', 'utf8');
    if (existsSync(proposalPath)) rmSync(proposalPath);
    return { ok: true, addedFeatures: [], removedFeatures: [], addedRoutes: [], removedRoutes: [] };
  }

  const prev: IntentSnapshot = existsSync(syncPath)
    ? (JSON.parse(readFileSync(syncPath, 'utf8')) as IntentSnapshot)
    : { schema: 'zthr-intent-sync/1', intentUrl: 'https://zthr.ai/files/intake', approvedAt: '', featureIds: [], routes: [], buildDigest: '' };

  const prevF = new Set(prev.featureIds);
  const curF = new Set(cur.featureIds);
  const prevR = new Set(prev.routes);
  const curR = new Set(cur.routes);

  const addedFeatures = cur.featureIds.filter((id) => !prevF.has(id));
  const removedFeatures = prev.featureIds.filter((id) => !curF.has(id));
  const addedRoutes = cur.routes.filter((r) => !prevR.has(r));
  const removedRoutes = prev.routes.filter((r) => !curR.has(r));
  const ok =
    addedFeatures.length === 0 &&
    removedFeatures.length === 0 &&
    addedRoutes.length === 0 &&
    removedRoutes.length === 0 &&
    prev.buildDigest === cur.buildDigest;

  if (!ok) {
    const lines = [
      '# Proposed Intent & Spec Update (Approval Required)',
      '',
      'IDE or chat changes modified the live build without yet recording approval in `docs/INTENT_SYNC.json`.',
      'Review these changes, update `intent/factory/walks/files/intent.md` + `intake/overlay.json` as needed, then run:',
      '',
      '```bash',
      'node tools/intent-sync.ts --approve',
      '```',
      '',
      `- **Added features:** ${addedFeatures.length ? addedFeatures.join(', ') : 'none'}`,
      `- **Removed features:** ${removedFeatures.length ? removedFeatures.join(', ') : 'none'}`,
      `- **Added routes:** ${addedRoutes.length ? addedRoutes.join(', ') : 'none'}`,
      `- **Removed routes:** ${removedRoutes.length ? removedRoutes.join(', ') : 'none'}`,
      `- **Build digest:** \`${cur.buildDigest}\``,
      '',
    ];
    writeFileSync(proposalPath, lines.join('\n'), 'utf8');
    return { ok: false, addedFeatures, removedFeatures, addedRoutes, removedRoutes, proposalPath };
  }
  return { ok: true, addedFeatures, removedFeatures, addedRoutes, removedRoutes };
}

if (import.meta.main) {
  const rootDir = resolve(import.meta.dirname, '..');
  const approve = process.argv.includes('--approve');
  const res = checkIntentSync(rootDir, { approve });
  if (!res.ok) {
    console.error(`Intent sync drift detected. Proposal written to ${res.proposalPath}. Run "node tools/intent-sync.ts --approve" after updating the intent.`);
    process.exit(1);
  }
  console.log(approve ? 'Intent sync snapshot approved and updated (docs/INTENT_SYNC.json).' : 'Intent sync check passed (build matches approved docs/INTENT_SYNC.json).');
}
