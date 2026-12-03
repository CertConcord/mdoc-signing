import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, lstatSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const builders = readdirSync(join(root, 'tools'))
  .filter(name => /^build-pqc-.*\.mjs$/.test(name)).sort();
const catalog = JSON.parse(readFileSync(join(root, 'cases.json'), 'utf8')).cases;
const replay = new Map([
  ['build-pqc-vectors.mjs', 'pqc-profile.test.mjs'],
  ['build-pqc-status-binding.mjs', 'pqc-status-binding.test.mjs'],
  ['build-pqc-presented-document.mjs', 'pqc-presented-document.test.mjs'],
]);
const scratch = mkdtempSync(join(tmpdir(), 'mdoc-pqc-generators-'));
const failures = [];

try {
  cpSync(join(root, 'package.json'), join(scratch, 'package.json'));
  for (const directory of ['reference', 'tools', 'vectors']) {
    cpSync(join(root, directory), join(scratch, directory), { recursive: true });
  }
  for (const builder of builders) {
    const script = readFileSync(join(root, 'tools', builder), 'utf8');
    const targets = [...script.matchAll(/writeFileSync\(new URL\('\.\.\/vectors\/([a-z0-9-]+\.json)'/g)];
    assert.equal(targets.length, 1, `${builder}: one vector output required`);
    const name = targets[0][1];
    const original = JSON.parse(readFileSync(join(root, 'vectors', name), 'utf8'));
    const generatedPath = join(scratch, 'vectors', name);
    try {
      execFileSync(process.execPath, [join(scratch, 'tools', builder)],
        { cwd: scratch, timeout: 120_000, stdio: 'pipe' });
      const regenerated = JSON.parse(readFileSync(generatedPath, 'utf8'));
      const ids = vector => vector.cases.map(entry => entry.id);
      const savedIDs = ids(original), rebuiltIDs = ids(regenerated);
      assert.equal(new Set(savedIDs).size, savedIDs.length, `${name}: saved case IDs`);
      assert.equal(new Set(rebuiltIDs).size, rebuiltIDs.length, `${name}: regenerated case IDs`);
      assert.deepEqual(rebuiltIDs, savedIDs, `${builder}: case IDs`);
      const listed = catalog.filter(entry => entry.vector === `vectors/${name}`);
      assert.deepEqual(listed.map(entry => entry.id).sort(), [...savedIDs].sort(),
        `${name}: case catalog`);
      const byID = new Map(listed.map(entry => [entry.id, entry]));
      for (let index = 0; index < original.cases.length; index++) {
        const saved = original.cases[index], rebuilt = regenerated.cases[index];
        for (const key of ['expected', 'documentExpected']) {
          if (!isDeepStrictEqual(rebuilt[key], saved[key])) {
            failures.push(`${builder}/${saved.id}: ${key} differs`);
          }
        }
        const expected = rebuilt.expected;
        const overall = expected.overall ?? (expected.outcome === 'RETURNED' ? 'VALID' : undefined);
        const listedCase = byID.get(rebuilt.id);
        if (overall !== listedCase.overall || expected.reason !== listedCase.reason) {
          failures.push(`${builder}/${rebuilt.id}: case catalog result differs`);
        }
      }
      if (replay.has(builder)) {
        const result = spawnSync(process.execPath,
          ['--test', join(scratch, 'reference', replay.get(builder))],
          { cwd: scratch, encoding: 'utf8', timeout: 120_000 });
        if (result.status !== 0) {
          failures.push(`${builder}: regenerated ${replay.get(builder)} failed`);
        }
      }
    } catch (error) {
      failures.push(`${builder}: ${error.message.split('\n')[0]}`);
    } finally {
      writeFileSync(generatedPath, readFileSync(join(root, 'vectors', name)));
    }
  }
} finally {
  const target = realpathSync(scratch);
  assert.equal(dirname(target), realpathSync(tmpdir()));
  assert.match(basename(target), /^mdoc-pqc-generators-/);
  assert.equal(lstatSync(scratch).isSymbolicLink(), false);
  rmSync(scratch, { recursive: true });
}

assert.deepEqual(failures, [], 'regenerated PQ vector case contracts');
console.log(`${builders.length} PQ vector generators preserve saved case contracts; ${replay.size} regenerated proof suites passed`);
