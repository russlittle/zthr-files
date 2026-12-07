/**
 * Documentation freshness hook for Files.
 * Verifies that every feature in src/features.ts is documented in README.md and docs/,
 * and that the user guide, admin guide, and training guide are present and current.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FEATURES } from '../src/features.ts';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

export function checkDocs(): string[] {
  const problems: string[] = [];
  const required = ['README.md', 'docs/USER_GUIDE.md', 'docs/ADMIN_GUIDE.md', 'docs/TRAINING.md'];
  const contents: string[] = [];
  for (const rel of required) {
    const p = join(ROOT, rel);
    if (!existsSync(p)) {
      problems.push(`missing required doc: ${rel}`);
      continue;
    }
    const text = readFileSync(p, 'utf8');
    if (text.trim().length < 100) problems.push(`doc is too short: ${rel}`);
    contents.push(text);
  }
  const combined = contents.join('\n').toLowerCase();
  const readme = contents[0]?.toLowerCase() ?? '';
  for (const f of FEATURES) {
    if (!combined.includes(f.title.toLowerCase())) {
      problems.push(`feature "${f.title}" (${f.id}) is not documented in README.md or docs/`);
    }
  }
  for (const docRef of ['docs/USER_GUIDE.md', 'docs/ADMIN_GUIDE.md', 'docs/TRAINING.md', '/apps/files/about', '/apps/files/help']) {
    if (!readme.includes(docRef.toLowerCase())) {
      problems.push(`README.md must link ${docRef}`);
    }
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const problems = checkDocs();
  if (problems.length) {
    console.error('Files docs check failed:\n- ' + problems.join('\n- '));
    process.exit(1);
  }
  console.log(`Files docs check passed (${FEATURES.length} features verified across README.md and docs/).`);
}
