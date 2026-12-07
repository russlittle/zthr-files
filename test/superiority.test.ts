import test from 'node:test';
import assert from 'node:assert/strict';
import { runSuperioritySuite } from '../tools/superiority.ts';

test('ZTHR Files exceeds stock Nextcloud across all measured superiority capabilities', async () => {
  const rows = await runSuperioritySuite();
  assert.ok(rows.length >= 5);
  for (const r of rows) {
    assert.equal(r.passed, true, `${r.id}: ${r.zthrFilesMeasured}`);
  }
});
