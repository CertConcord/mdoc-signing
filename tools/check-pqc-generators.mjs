import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync,
  realpathSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const registry = new Map([
  ['build-pqc-ca-key-role.mjs', ['pqc-ca-key-role.json']],
  ['build-pqc-certificate-encoding.mjs', ['pqc-certificate-encoding.json']],
  ['build-pqc-device-response-rules.mjs', ['pqc-device-response-rules.json']],
  ['build-pqc-json-depth.mjs', ['pqc-json-depth.json']],
  ['build-pqc-status-trust-point-usage.mjs', ['pqc-status-trust-point-usage.json']],
  ['build-pqc-status-critical-extension.mjs', ['pqc-status-critical-extension.json']],
  ['build-pqc-status-list-streams.mjs', ['pqc-status-list-streams.json']],
  ['build-pqc-check-order.mjs', ['pqc-check-order.json']],
  ['build-pqc-no-revocation-available.mjs', ['pqc-no-revocation-available.json']],
  ['build-pqc-algorithm-parameters.mjs', ['pqc-algorithm-parameters.json']],
  ['build-pqc-empty-names.mjs', ['pqc-empty-names.json']],
  ['build-pqc-path-constraints.mjs', ['pqc-path-constraints.json']],
  ['build-pqc-extension-forms.mjs', ['pqc-extension-forms.json']],
  ['build-pqc-certificate-extensions.mjs', ['pqc-certificate-extensions.json']],
  ['build-pqc-certificate-form.mjs', ['pqc-certificate-form.json']],
  ['build-pqc-certificate-key-usage.mjs', ['pqc-certificate-key-usage.json']],
  ['build-pqc-certificate-path-policy.mjs', ['pqc-certificate-path-policy.json']],
  ['build-pqc-device-key-algorithm.mjs', ['pqc-device-key-algorithm.json']],
  ['build-pqc-device-key-kid.mjs', ['pqc-device-key-kid.json']],
  ['build-pqc-document-hash-envelope.mjs', ['pqc-document-hash-envelope.json']],
  ['build-pqc-document-headers.mjs', ['pqc-document-headers.json']],
  ['build-pqc-document-map-order.mjs', ['pqc-document-map-order.json']],
  ['build-pqc-external-status-nbf.mjs', ['pqc-external-status-nbf.json']],
  ['build-pqc-holder-approval.mjs', ['pqc-holder-approval.json']],
  ['build-pqc-holder-ca-key-role.mjs', ['pqc-holder-ca-key-role.json']],
  ['build-pqc-holder-document-relation.mjs', ['pqc-holder-document-relation.json']],
  ['build-pqc-holder-parameter-set.mjs', ['pqc-holder-parameter-set.json']],
  ['build-pqc-identifiers.mjs', ['pqc-identifiers.json']],
  ['build-pqc-intermediate-parameter-set.mjs', ['pqc-intermediate-parameter-set.json']],
  ['build-pqc-issuer-authority-times.mjs', ['pqc-issuer-authority-times.json']],
  ['build-pqc-issuer-ca-key-role.mjs', ['pqc-root-issuer-key-role.json',
    'pqc-intermediate-issuer-key-role.json']],
  ['build-pqc-issuer-certificate-headers.mjs', ['pqc-issuer-certificate-headers.json']],
  ['build-pqc-issuer-headers.mjs', ['pqc-issuer-headers.json']],
  ['build-pqc-large-critical.mjs', ['pqc-document-large-critical.json']],
  ['build-pqc-issuer-items.mjs', ['pqc-issuer-items.json']],
  ['build-pqc-issuer-preparation.mjs', ['pqc-issuer-preparation.json']],
  ['build-pqc-issuer-profile.mjs', ['pqc-issuer-profile.json']],
  ['build-pqc-document-preparation.mjs', ['pqc-document-preparation.json']],
  ['build-pqc-holder-preparation.mjs', ['pqc-holder-preparation.json']],
  ['build-pqc-device-response.mjs', ['pqc-device-response.json']],
  ['build-pqc-openid4vp-session.mjs', ['pqc-openid4vp-session.json']],
  ['build-pqc-openid4vp-transaction.mjs', ['pqc-openid4vp-transaction.json']],
  ['build-pqc-openid4vp-flow.mjs', ['pqc-openid4vp-flow.json']],
  ['build-pqc-mso-extensions.mjs', ['pqc-mso-extensions.json']],
  ['build-pqc-mso-identifier-list.mjs', ['pqc-mso-identifier-list.json']],
  ['build-pqc-mso-reference-forms.mjs', ['pqc-mso-reference-forms.json']],
  ['build-pqc-mso-status.mjs', ['pqc-mso-status.json']],
  ['build-pqc-mso-trust-point.mjs', ['pqc-mso-trust-point.json']],
  ['build-pqc-namespace-status-order.mjs', ['pqc-namespace-status-order.json']],
  ['build-pqc-parameter-sets.mjs', ['pqc-parameter-sets.json']],
  ['build-pqc-presented-document.mjs', ['pqc-presented-document.json']],
  ['build-pqc-presented-grant.mjs', ['pqc-presented-grant.json']],
  ['build-pqc-profile-87.mjs', ['pqc-profile-87.json']],
  ['build-pqc-refused-credentials.mjs', ['pqc-refused-credentials.json']],
  ['build-pqc-refused-proofs.mjs', ['pqc-refused-proofs.json']],
  ['build-pqc-refused-status.mjs', ['pqc-refused-status.json']],
  ['build-pqc-credential-forms.mjs', ['pqc-credential-forms.json']],
  ['build-pqc-status-limits.mjs', ['pqc-status-limits.json']],
  ['build-pqc-status-conditions.mjs', ['pqc-status-conditions.json']],
  ['build-pqc-credential-conditions.mjs', ['pqc-credential-conditions.json']],
  ['build-pqc-status-boundaries.mjs', ['pqc-status-boundaries.json']],
  ['build-pqc-credential-boundaries.mjs', ['pqc-credential-boundaries.json']],
  ['build-pqc-comparison-sides.mjs', ['pqc-comparison-sides.json']],
  ['build-pqc-closed-forms.mjs', ['pqc-closed-forms.json']],
  ['build-pqc-value-forms.mjs', ['pqc-value-forms.json']],
  ['build-pqc-certificate-keys.mjs', ['pqc-certificate-keys.json']],
  ['build-pqc-certificate-times.mjs', ['pqc-certificate-times.json']],
  ['build-pqc-certificate-forms.mjs', ['pqc-certificate-forms.json']],
  ['build-pqc-holder-key-types.mjs', ['pqc-holder-key-types.json']],
  ['build-pqc-unsupported-order.mjs', ['pqc-unsupported-order.json']],
  ['build-pqc-issuer-check-order.mjs', ['pqc-issuer-check-order.json']],
  ['build-pqc-shared-intermediate-status.mjs',
    ['pqc-shared-intermediate-status.json', 'pqc-status-authority-times.json']],
  ['build-pqc-status-binding.mjs', ['pqc-status-binding.json']],
  ['build-pqc-status-history.mjs', ['pqc-status-history.json']],
  ['build-pqc-status-list-info.mjs', ['pqc-status-list-info.json']],
  ['build-pqc-status-types.mjs', ['pqc-status-types.json']],
  ['build-pqc-status-uri-forms.mjs', ['pqc-status-uri-forms.json']],
  ['build-pqc-vectors.mjs', ['pqc-base.json']],
  ['build-pq-status-token.mjs', ['pq-status-token.json', 'pq-status-zlib.json',
    'pq-status-nbf-exp.json']],
  ['build-pq-status-cwt.mjs', ['pq-status-cwt.json']],
  ['build-pq-status-x5chain.mjs', ['pq-status-x5chain.json']],
  ['build-pq-status-leaf-iat.mjs', ['pq-status-leaf-iat.json']],
  ['build-pq-status-validity-priority.mjs', ['pq-status-validity-priority.json']],
  // Historical v2 corpora: classical signatures come from tools/legacy-classical.mjs.
  ['build-vectors.mjs', ['base.json']],
  ['build-holder-vectors.mjs', ['holder-auth.json']],
  ['build-legacy-classical-selection.mjs', ['legacy-classical-selection.json']],
]);
const legacyBuilders = ['build-holder-vectors.mjs', 'build-legacy-classical-selection.mjs', 'build-vectors.mjs'];
const builders = readdirSync(join(root, 'tools'))
  .filter(name => /^build-(?:pqc|pq-status)-.*\.mjs$/.test(name) || legacyBuilders.includes(name)).sort();
assert.deepEqual(builders, [...registry.keys()].sort(), 'required PQ vector generators');
const outputs = [...registry.values()].flat();
assert.equal(new Set(outputs).size, outputs.length, 'unique PQ vector outputs');
const catalog = JSON.parse(readFileSync(join(root, 'cases.json'), 'utf8')).cases;
// The catalog has the result of superseded.json where a later rule changed the one in the vector.
const superseded = JSON.parse(readFileSync(join(root, 'superseded.json'), 'utf8')).entries;
const replay = new Map([
  ['build-pqc-ca-key-role.mjs', 'pqc-ca-key-role.test.mjs'],
  ['build-pqc-certificate-encoding.mjs', 'pqc-certificate-encoding.test.mjs'],
  ['build-pqc-device-response-rules.mjs', 'pqc-device-response-rules.test.mjs'],
  ['build-pqc-json-depth.mjs', 'pqc-json-depth.test.mjs'],
  ['build-pqc-status-trust-point-usage.mjs', 'pqc-status-trust-point-usage.test.mjs'],
  ['build-pqc-status-critical-extension.mjs', 'pqc-status-critical-extension.test.mjs'],
  ['build-pqc-status-list-streams.mjs', 'pqc-status-list-streams.test.mjs'],
  ['build-pqc-check-order.mjs', 'pqc-check-order.test.mjs'],
  ['build-pqc-no-revocation-available.mjs', 'pqc-no-revocation-available.test.mjs'],
  ['build-pqc-algorithm-parameters.mjs', 'pqc-algorithm-parameters.test.mjs'],
  ['build-pqc-empty-names.mjs', 'pqc-empty-names.test.mjs'],
  ['build-pqc-path-constraints.mjs', 'pqc-path-constraints.test.mjs'],
  ['build-pqc-extension-forms.mjs', 'pqc-extension-forms.test.mjs'],
  ['build-pqc-certificate-extensions.mjs', 'pqc-certificate-extensions.test.mjs'],
  ['build-pqc-certificate-form.mjs', 'pqc-certificate-extensions.test.mjs'],
  ['build-pqc-certificate-key-usage.mjs', 'pqc-certificate-extensions.test.mjs'],
  ['build-pqc-certificate-path-policy.mjs', 'pqc-certificate-path-policy.test.mjs'],
  ['build-pqc-device-key-algorithm.mjs', 'pqc-device-key-algorithm.test.mjs'],
  ['build-pqc-device-key-kid.mjs', 'pqc-device-key-kid.test.mjs'],
  ['build-pqc-document-hash-envelope.mjs', 'pqc-document-hash-envelope.test.mjs'],
  ['build-pqc-document-headers.mjs', 'pqc-document-headers.test.mjs'],
  ['build-pqc-document-map-order.mjs', 'pqc-document-map-order.test.mjs'],
  ['build-pqc-external-status-nbf.mjs', 'pqc-external-status-nbf.test.mjs'],
  ['build-pqc-holder-approval.mjs', 'pqc-holder-approval.test.mjs'],
  ['build-pqc-holder-ca-key-role.mjs', 'pqc-holder-ca-key-role.test.mjs'],
  ['build-pqc-holder-document-relation.mjs', 'pqc-holder-document-relation.test.mjs'],
  ['build-pqc-holder-parameter-set.mjs', 'pqc-holder-parameter-set.test.mjs'],
  ['build-pqc-identifiers.mjs', 'pqc-identifiers.test.mjs'],
  ['build-pqc-intermediate-parameter-set.mjs', 'pqc-intermediate-parameter-set.test.mjs'],
  ['build-pqc-issuer-authority-times.mjs', 'pqc-issuer-authority-times.test.mjs'],
  ['build-pqc-issuer-ca-key-role.mjs', 'pqc-root-issuer-key-role.test.mjs'],
  ['build-pqc-issuer-certificate-headers.mjs', 'pqc-issuer-certificate-headers.test.mjs'],
  ['build-pqc-issuer-headers.mjs', 'pqc-issuer-headers.test.mjs'],
  ['build-pqc-large-critical.mjs', 'document-large-critical.test.mjs'],
  ['build-pqc-issuer-items.mjs', 'pqc-issuer-items.test.mjs'],
  ['build-pqc-issuer-preparation.mjs', 'pqc-issuer-preparation.test.mjs'],
  ['build-pqc-issuer-profile.mjs', 'pqc-issuer-profile.test.mjs'],
  ['build-pqc-document-preparation.mjs', 'pqc-document-preparation.test.mjs'],
  ['build-pqc-holder-preparation.mjs', 'pqc-holder-preparation.test.mjs'],
  ['build-pqc-device-response.mjs', 'pqc-device-response.test.mjs'],
  ['build-pqc-openid4vp-session.mjs', 'pqc-openid4vp-session.test.mjs'],
  ['build-pqc-openid4vp-transaction.mjs', 'pqc-openid4vp-transaction.test.mjs'],
  ['build-pqc-openid4vp-flow.mjs', 'pqc-openid4vp-flow.test.mjs'],
  ['build-pqc-mso-extensions.mjs', 'pqc-mso-extensions.test.mjs'],
  ['build-pqc-mso-identifier-list.mjs', 'pqc-mso-identifier-list.test.mjs'],
  ['build-pqc-mso-reference-forms.mjs', 'pqc-mso-reference-forms.test.mjs'],
  ['build-pqc-mso-status.mjs', 'pqc-mso-status.test.mjs'],
  ['build-pqc-mso-trust-point.mjs', 'pqc-mso-trust-point.test.mjs'],
  ['build-pqc-namespace-status-order.mjs', 'pqc-namespace-status-order.test.mjs'],
  ['build-pqc-parameter-sets.mjs', 'pqc-parameter-sets.test.mjs'],
  ['build-pqc-presented-document.mjs', 'pqc-presented-document.test.mjs'],
  ['build-pqc-presented-grant.mjs', 'granted-element.test.mjs'],
  ['build-pqc-profile-87.mjs', 'pqc-profile-87.test.mjs'],
  ['build-pqc-refused-credentials.mjs', 'pqc-refused-credentials.test.mjs'],
  ['build-pqc-refused-proofs.mjs', 'pqc-refused-proofs.test.mjs'],
  ['build-pqc-refused-status.mjs', 'pqc-refused-status.test.mjs'],
  ['build-pqc-credential-forms.mjs', 'pqc-credential-forms.test.mjs'],
  ['build-pqc-status-limits.mjs', 'pqc-status-limits.test.mjs'],
  ['build-pqc-status-conditions.mjs', 'pqc-status-conditions.test.mjs'],
  ['build-pqc-credential-conditions.mjs', 'pqc-credential-conditions.test.mjs'],
  ['build-pqc-status-boundaries.mjs', 'pqc-status-boundaries.test.mjs'],
  ['build-pqc-credential-boundaries.mjs', 'pqc-credential-boundaries.test.mjs'],
  ['build-pqc-comparison-sides.mjs', 'pqc-comparison-sides.test.mjs'],
  ['build-pqc-closed-forms.mjs', 'pqc-closed-forms.test.mjs'],
  ['build-pqc-value-forms.mjs', 'pqc-value-forms.test.mjs'],
  ['build-pqc-certificate-keys.mjs', 'pqc-certificate-keys.test.mjs'],
  ['build-pqc-certificate-times.mjs', 'pqc-certificate-times.test.mjs'],
  ['build-pqc-certificate-forms.mjs', 'pqc-certificate-forms.test.mjs'],
  ['build-pqc-holder-key-types.mjs', 'pqc-holder-key-types.test.mjs'],
  ['build-pqc-unsupported-order.mjs', 'pqc-unsupported-order.test.mjs'],
  ['build-pqc-issuer-check-order.mjs', 'pqc-issuer-check-order.test.mjs'],
  ['build-pqc-shared-intermediate-status.mjs', 'pqc-shared-intermediate-status.test.mjs'],
  ['build-pqc-status-binding.mjs', 'pqc-status-binding.test.mjs'],
  ['build-pqc-status-history.mjs', 'pqc-profile.test.mjs'],
  ['build-pqc-status-list-info.mjs', 'pqc-status-list-info.test.mjs'],
  ['build-pqc-status-types.mjs', 'pqc-status-types.test.mjs'],
  ['build-pqc-status-uri-forms.mjs', 'pqc-status-uri-forms.test.mjs'],
  ['build-pqc-vectors.mjs', 'pqc-profile.test.mjs'],
  ['build-pq-status-cwt.mjs', 'pq-status-cwt.test.mjs'],
  ['build-pq-status-x5chain.mjs', 'pq-status-x5chain.test.mjs'],
  ['build-pq-status-leaf-iat.mjs', 'pq-status-leaf-iat.test.mjs'],
  ['build-vectors.mjs', 'base.test.mjs'],
  ['build-holder-vectors.mjs', 'holder-auth.test.mjs'],
  ['build-legacy-classical-selection.mjs', 'legacy-classical-selection.test.mjs'],
]);
const statusBuilders = ['build-pq-status-token.mjs', 'build-pq-status-validity-priority.mjs'];
for (const builder of statusBuilders) assert(registry.has(builder), `${builder}: required status generator`);
assert.deepEqual([...replay.keys()].sort(),
  builders.filter(builder => !statusBuilders.includes(builder)),
  'every independently regenerated PQ vector group has a proof replay');
const groups = [
  ...[...registry.keys()].filter(builder => !statusBuilders.includes(builder))
    .map(builder => ({ builders: [builder], proof: replay.get(builder) })),
  { builders: statusBuilders, proof: 'pq-status-token.test.mjs' },
];
assert.deepEqual(groups.flatMap(group => group.builders).sort(), builders,
  'each PQ vector generator has one regeneration group');
assert(groups.every(group => typeof group.proof === 'string' && group.proof.length > 0),
  'every regeneration group has a proof test file');
const proofFileCount = new Set(groups.map(group => group.proof)).size;
const scratch = mkdtempSync(join(tmpdir(), 'mdoc-pqc-generators-'));
const savedEntries = mkdtempSync(join(scratch, 'saved-'));
const failures = [];
let replayPassed = 0;

try {
  for (const file of ['package.json', 'superseded.json']) cpSync(join(root, file), join(scratch, file));
  for (const directory of ['reference', 'tools', 'vectors']) {
    cpSync(join(root, directory), join(scratch, directory), { recursive: true });
  }
  for (const group of groups) {
    for (const builder of group.builders) {
      const script = readFileSync(join(root, 'tools', builder), 'utf8');
      const targets = [...script.matchAll(/writeFileSync\(new URL\('\.\.\/vectors\/([a-z0-9-]+\.json)'/g)]
        .map(match => match[1]);
      const names = registry.get(builder);
      assert.deepEqual(targets, names, `${builder}: registered vector outputs`);
      for (const name of names) unlinkSync(join(scratch, 'vectors', name));
      try {
        execFileSync(process.execPath, [join(scratch, 'tools', builder)],
          { cwd: scratch, timeout: 120_000, stdio: 'pipe' });
        for (const name of names) {
          const generatedPath = join(scratch, 'vectors', name);
          assert(existsSync(generatedPath), `${builder}/${name}: output not written`);
          const output = lstatSync(generatedPath);
          assert(output.isFile() && !output.isSymbolicLink(),
            `${builder}/${name}: ordinary output file required`);
          const original = JSON.parse(readFileSync(join(root, 'vectors', name), 'utf8'));
          const regenerated = JSON.parse(readFileSync(generatedPath, 'utf8'));
          const ids = vector => vector.cases.map(entry => entry.id);
          const savedIDs = ids(original), rebuiltIDs = ids(regenerated);
          assert.equal(new Set(savedIDs).size, savedIDs.length, `${name}: saved case IDs`);
          assert.equal(new Set(rebuiltIDs).size, rebuiltIDs.length, `${name}: regenerated case IDs`);
          assert.deepEqual(rebuiltIDs, savedIDs, `${builder}/${name}: case IDs`);
          if (regenerated.profile !== original.profile) failures.push(`${builder}/${name}: profile label differs`);
          if (name === 'pqc-issuer-authority-times.json' &&
            !isDeepStrictEqual(regenerated.trust.issuerAuthorityWindow,
              original.trust.issuerAuthorityWindow))
            failures.push(`${builder}/${name}: issuer authority window differs`);
          if (name === 'pqc-issuer-authority-times.json')
            for (const key of ['stateTime', 'knowledgeTime'])
              if (!isDeepStrictEqual(regenerated.base[key], original.base[key]))
                failures.push(`${builder}/${name}: ${key} differs`);
          if (original.fixtures !== undefined || regenerated.fixtures !== undefined) {
            for (const [label, vector] of [['saved', original], ['regenerated', regenerated]]) {
              assert(Array.isArray(vector.fixtures), `${name}: ${label} fixtures`);
              const fixtureIDs = vector.fixtures.map(fixture => fixture.id);
              assert.equal(new Set(fixtureIDs).size, fixtureIDs.length,
                `${name}: ${label} fixture IDs`);
              for (const entry of vector.cases)
                assert(fixtureIDs.includes(entry.fixture),
                  `${name}/${entry.id}: ${label} fixture exists`);
            }
            assert.deepEqual(regenerated.cases.map(entry => entry.fixture),
              original.cases.map(entry => entry.fixture),
              `${builder}/${name}: selected case fixtures`);
          }
          const listed = catalog.filter(entry => entry.vector === `vectors/${name}`);
          assert.deepEqual(listed.map(entry => entry.id).sort(), [...savedIDs].sort(),
            `${name}: case catalog`);
          const byID = new Map(listed.map(entry => [entry.id, entry]));
          for (let index = 0; index < original.cases.length; index++) {
            const saved = original.cases[index], rebuilt = regenerated.cases[index];
            for (const key of ['expected', 'documentExpected', 'completeExpected', 'profileID', 'holder', 'pinned', 'inspected',
              'inspection', 'revoked', 'documentRevoked']) {
              if (!isDeepStrictEqual(rebuilt[key], saved[key])) {
                failures.push(`${builder}/${saved.id}: ${key} differs`);
              }
            }
            if (name === 'pqc-issuer-authority-times.json' &&
              !isDeepStrictEqual(rebuilt.msoValidity, saved.msoValidity))
              failures.push(`${builder}/${saved.id}: msoValidity differs`);
            const changed = superseded.find(entry => entry.file === `vectors/${name}` && entry.array === '/cases' && entry.id === rebuilt.id);
            const expected = changed?.now.expected ?? rebuilt.expected;
            const overall = expected.overall ?? (expected.outcome === 'RETURNED' ? 'VALID' : undefined);
            const listedCase = byID.get(rebuilt.id);
            if (overall !== listedCase.overall || expected.reason !== listedCase.reason) {
              failures.push(`${builder}/${rebuilt.id}: case catalog result differs`);
            }
          }
        }
      } catch (error) {
        throw new Error(`${builder}: ${error.message.split('\n')[0]}`, { cause: error });
      }
    }
    const result = spawnSync(process.execPath,
      ['--test', join(scratch, 'reference', group.proof)],
      { cwd: scratch, encoding: 'utf8', timeout: 120_000 });
    if (result.status !== 0) {
      failures.push(`${group.builders.join('+')}: regenerated ${group.proof} failed`);
    } else {
      replayPassed++;
    }
    for (const name of group.builders.flatMap(builder => registry.get(builder))) {
      const savedEntry = join(savedEntries, name);
      writeFileSync(savedEntry, readFileSync(join(root, 'vectors', name)));
      renameSync(savedEntry, join(scratch, 'vectors', name));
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
assert.equal(replayPassed, groups.length, 'required regenerated proof replays');
console.log(`${builders.length} registered vector generators preserve case contracts across ${outputs.length} saved vectors; ${replayPassed} regenerated proof replays across ${proofFileCount} distinct test files passed`);
