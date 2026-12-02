import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import { types } from 'node:util';
import { issueIssuerSigned, verifyIssuerSigned } from './base.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/issuer-native-map.json', import.meta.url)));
const certificate = Buffer.from(vectors.fixture.certificate, 'hex');
const privateKey = createPrivateKey({ key: vectors.fixture.issuerPrivateJWK, format: 'jwk' });
const issuerKey = createPublicKey(privateKey);
const holderJWK = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ format: 'jwk' });
const signed = Math.ceil(new X509Certificate(certificate).validFromDate.getTime() / 1000) + 1;
const validFrom = signed + 1;
const validUntil = signed + 1000;
const base = new Map([['test', new Map([['claim', 'value']])]]);
const taggedRecord = (entries, tag) => Object.defineProperty(
  Object.assign(Object.create(null), entries), Symbol.toStringTag,
  { value: tag, enumerable: false });
const foreignSpoof = (fields, mask = false) => runInNewContext(
  '(() => { const fake = Object.assign(Object.create(Map.prototype), fields); ' +
  'if (mask) Object.defineProperty(fake, Symbol.toStringTag, { value: "Object" }); return fake; })()',
  { fields, mask });

for (const row of vectors.cases) test('issuer native Map: ' + row.id, () => {
  const duplicate = new Map();
  duplicate[Symbol.iterator] = function* () {
    yield ['test', base.get('test')];
    yield ['test', new Map([['claim', row.kind === 'duplicate-namespace-same' ? 'value' : 'replacement']])];
  };
  const namespaces = row.kind === 'foreign-outer'
    ? runInNewContext('new Map([["test", nested]])', { nested: base.get('test') })
    : row.kind === 'foreign-inner'
      ? new Map([['test', runInNewContext('new Map([["claim", "value"]])')]])
      : row.kind === 'foreign-prototype-spoof-inner'
        ? new Map([['test', foreignSpoof({ claim: 'value' }, true)]])
      : row.kind === 'foreign-prototype-spoof-outer'
        ? foreignSpoof({ test: base.get('test') })
      : row.kind === 'foreign-prototype-spoof-outer-masked'
        ? foreignSpoof({ test: base.get('test') }, true)
      : row.kind.startsWith('duplicate-namespace') ? duplicate
      : row.kind === 'prototype-spoof' ? Object.assign(Object.create(Map.prototype), { test: base.get('test') })
      : row.kind === 'foreign-plain-object' ? runInNewContext('({ test: { claim: "value" } })')
      : row.kind === 'null-prototype-object' ? Object.assign(Object.create(null), { test: { claim: 'value' } })
      : row.kind === 'null-prototype-tagged-inner'
        ? new Map([['test', taggedRecord({ claim: 'value' }, 'TaggedClaims')]])
      : row.kind === 'null-prototype-tagged-outer'
        ? taggedRecord({ test: { claim: 'value' } }, 'TaggedNamespaces')
      : row.kind === 'plain-object' ? { test: { claim: 'value' } } : base;
  assert.equal(types.isMap(namespaces), !['prototype-spoof', 'plain-object',
    'foreign-plain-object', 'null-prototype-object', 'null-prototype-tagged-outer',
    'foreign-prototype-spoof-outer',
    'foreign-prototype-spoof-outer-masked'].includes(row.kind));
  if (row.kind === 'null-prototype-tagged-inner')
    assert.deepEqual(Object.entries(namespaces.get('test')), [['claim', 'value']]);
  if (row.kind === 'null-prototype-tagged-outer')
    assert.deepEqual(Object.keys(namespaces), ['test']);
  if (row.kind === 'foreign-prototype-spoof-inner') assert.equal(types.isMap(namespaces.get('test')), false);
  if (row.expected.overall === 'INVALID') {
    assert.throws(() => issueIssuerSigned({ namespaces, holderJWK, certificate, privateKey,
      signed, validFrom, validUntil }), { code: row.expected.reason });
    return;
  }
  const credential = issueIssuerSigned({ namespaces, holderJWK, certificate, privateKey,
    signed, validFrom, validUntil });
  const facts = verifyIssuerSigned(credential, { issuerKey, certificate, at: validFrom });
  assert.equal(facts.claims.get('test').get('claim'), 'value');
  assert.equal(facts.issuerAlgorithm, -7);
});
