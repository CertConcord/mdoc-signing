import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const saved = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url)));
const temporary = mkdtempSync(join(tmpdir(), 'mdoc-v2-deferred-s2-'));
try {
  const output = join(temporary, 'regenerated.json');
  execFileSync(process.execPath,
    [fileURLToPath(new URL('./build-v2-deferred-s2.mjs', import.meta.url)), output],
    { stdio: 'pipe' });
  const generated = JSON.parse(readFileSync(output));
  const contract = item => [item.id, item.expected,
    item.componentDocumentExpected, item.componentPresentationExpected,
    item.derivedRoles ?? []];
  assert.deepEqual(generated.cases.map(contract), saved.cases.map(contract));
  assert.equal(new Set(generated.cases.map(item => item.id)).size, generated.cases.length);
  execFileSync(process.execPath,
    ['--test', fileURLToPath(new URL('../reference/historical-v2-deferred-s2.test.mjs', import.meta.url))],
    { env: { ...process.env, MDOC_V2_DEFERRED_VECTOR: output }, stdio: 'pipe' });
  console.log('Historical v2 deferred S2 generator and both complete-entry replays passed');
} finally {
  assert(realpathSync(temporary).startsWith(realpathSync(tmpdir()) + sep));
  rmSync(temporary, { recursive: true, force: true });
}
