import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import { types } from 'node:util';
import { prepareDocumentSignature, verifyDocumentSignature } from './base.mjs';
import { decode, encode } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-document-native-map.json', import.meta.url)));
const fixture = JSON.parse(readFileSync(new URL('../vectors/pqc-document-headers.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const selected = fixture.cases.find(row => row.id === vectors.fixture.signatureCase);
const document = bytes(fixture.document), credential = bytes(fixture.credential);
const signature = bytes(selected.signature), cose = decode(signature);
const publicKey = createPublicKey({ key: bytes(fixture.publicKeyDER), format: 'der', type: 'spki' });
const headers = decode(bytes(fixture.requiredProtectedHeaders));
const tbs = encode(['Signature1', cose[0], Buffer.alloc(0), document]);
const headerInput = kind => {
  if (kind === 'foreign') return runInNewContext('new Map(entries)', { entries: [...headers] });
  if (kind === 'foreign-prototype-spoof' || kind === 'foreign-prototype-spoof-masked')
    return runInNewContext('(() => { const fake = Object.assign(Object.create(Map.prototype), ' +
      '{ [Symbol.iterator]: function* () { yield* entries; } }); ' +
      'if (mask) Object.defineProperty(fake, Symbol.toStringTag, { value: "Map" }); return fake; })()',
    { entries: [...headers], mask: kind.endsWith('masked') });
  if (kind === 'prototype-spoof')
    return Object.assign(Object.create(Map.prototype), { [Symbol.iterator]: function* () { yield* headers; } });
  return headers;
};

for (const row of vectors.cases) test('PQ document native Map: ' + row.id, () => {
  assert.equal(verify(null, tbs, publicKey, cose[3]), true);
  const requiredProtectedHeaders = headerInput(row.kind);
  assert.equal(types.isMap(requiredProtectedHeaders), !row.kind.includes('prototype-spoof'));
  const options = { credential, publicKey, requiredProtectedHeaders };
  if (row.expected.overall === 'INVALID') {
    assert.throws(() => prepareDocumentSignature(document, options), { code: row.expected.reason });
    assert.throws(() => verifyDocumentSignature(signature, document, options), { code: row.expected.reason });
  } else {
    assert.deepEqual(prepareDocumentSignature(document, { ...options, credentialCheck: 'NOT_CHECKED' }).finish(cose[3]), signature);
    assert.deepEqual(verifyDocumentSignature(signature, document, options).signature, cose[3]);
  }
});
