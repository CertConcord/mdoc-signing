import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { CREDENTIAL_HEADER, prepareDocumentSignature,
  verifyDocumentSignature } from './base.mjs';
import { decode } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-document-prepare-snapshot.json', import.meta.url)));
const original = readFileSync(new URL('../vectors/pqc-document-headers.json', import.meta.url));
const fixture = JSON.parse(original);
const source = fixture.cases.find(value => value.id === vectors.source.caseID);
const bytes = hex => Buffer.from(hex, 'hex');
const originalDocument = bytes(fixture.document);
const originalCredential = bytes(fixture.credential);
const signature = bytes(source.signature);
const wireSignature = decode(signature)[3];
const publicKey = createPublicKey({ key: bytes(fixture.publicKeyDER),
  type: 'spki', format: 'der' });
const headers = decode(bytes(fixture.requiredProtectedHeaders));
const options = { credential: originalCredential, publicKey,
  requiredProtectedHeaders: headers };

class MutatingHeaders extends Map {
  constructor(entries, mutate) {
    super(entries);
    this.mutate = mutate;
  }
  [Symbol.iterator]() {
    const iterator = Map.prototype[Symbol.iterator].call(this);
    let first = true;
    return {
      next: () => {
        if (first) {
          first = false;
          this.mutate();
        }
        return iterator.next();
      },
      [Symbol.iterator]() { return this; },
    };
  }
}

test('the original document signature and vector source are fixed', () => {
  assert.equal(createHash('sha256').update(original).digest('hex'), vectors.source.sha256);
  assert(source && source.nativeMath && source.expected.overall === 'VALID');
  assert.equal(verifyDocumentSignature(signature, originalDocument, options).signature.equals(wireSignature), true);
});

for (const row of vectors.cases) test('document preparation snapshot: ' + row.id, () => {
  assert.deepEqual(row.expected, { overall: 'VALID' });
  const document = Buffer.from(originalDocument);
  const credential = Buffer.from(originalCredential);
  let iterations = 0;
  const mutate = () => {
    iterations++;
    if (row.mutateDuringHeaderIteration.includes('document')) document[0] ^= 1;
    if (row.mutateDuringHeaderIteration.includes('credential')) credential[0] ^= 1;
  };
  const selectedHeaders = new MutatingHeaders(headers, mutate);
  const prepared = prepareDocumentSignature(document,
    { credential, publicKey, requiredProtectedHeaders: selectedHeaders });
  assert.equal(iterations, 1);
  assert.equal(document.equals(originalDocument),
    !row.mutateDuringHeaderIteration.includes('document'));
  assert.equal(credential.equals(originalCredential),
    !row.mutateDuringHeaderIteration.includes('credential'));
  const tbs = decode(prepared.tbs);
  assert.deepEqual(tbs[3], originalDocument);
  assert.deepEqual(decode(tbs[1]).get(CREDENTIAL_HEADER),
    createHash('sha512').update(originalCredential).digest());
  assert(verify(null, prepared.tbs, publicKey, wireSignature));
  const completed = prepared.finish(wireSignature);
  assert.deepEqual(completed, signature);
  assert.deepEqual(verifyDocumentSignature(completed, originalDocument, options).signature,
    wireSignature);
});
