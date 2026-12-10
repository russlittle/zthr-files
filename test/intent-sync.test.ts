import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { checkIntentSync } from '../tools/intent-sync.ts';

test('intent-sync: detects unapproved drift into a proposal without mutating approved snapshot until --approve', () => {
  const realRoot = resolve(import.meta.dirname, '..');
  const tmp = mkdtempSync(join(tmpdir(), 'zthr-intent-sync-'));
  try {
    mkdirSync(join(tmp, 'src'), { recursive: true });
    mkdirSync(join(tmp, 'docs'), { recursive: true });
    writeFileSync(join(tmp, 'src/web.ts'), readFileSync(join(realRoot, 'src/web.ts'), 'utf8'), 'utf8');
    // Seed an empty/stale approved snapshot
    writeFileSync(
      join(tmp, 'docs/INTENT_SYNC.json'),
      JSON.stringify({ schema: 'zthr-intent-sync/1', intentUrl: 'https://zthr.ai/files/intake', approvedAt: '2026-12-04T00:00:00Z', featureIds: [], routes: [], buildDigest: 'stale' }),
      'utf8',
    );

    const drift = checkIntentSync(tmp);
    assert.equal(drift.ok, false);
    assert.ok(drift.addedFeatures.length > 0);
    assert.ok(drift.addedRoutes.includes('/apps/files/admin'));
    assert.equal(existsSync(join(tmp, 'docs/PROPOSED_INTENT_UPDATE.md')), true);
    // Snapshot was NOT mutated without approval
    const stillStale = JSON.parse(readFileSync(join(tmp, 'docs/INTENT_SYNC.json'), 'utf8')) as { buildDigest: string };
    assert.equal(stillStale.buildDigest, 'stale');

    // Explicit approval updates snapshot and clears proposal
    const approved = checkIntentSync(tmp, { approve: true, now: () => '2026-12-10T18:00:00Z' });
    assert.equal(approved.ok, true);
    assert.equal(existsSync(join(tmp, 'docs/PROPOSED_INTENT_UPDATE.md')), false);
    assert.equal(checkIntentSync(tmp).ok, true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
