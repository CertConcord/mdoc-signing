import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { CREDENTIAL_HEADER, prepareDocumentSignature,
  verifyDocumentSignature } from './base.mjs';
import { decode } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-document-prepare-snapshot.json', import.meta.url)));
assert.match(vectors.source.vector, /^vectors\/[a-z0-9-]+\.json$/);
const original = readFileSync(new URL('../' + vectors.source.vector, import.meta.url));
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
  let getterReads = 0;
  const mutate = fields => {
    if (fields.includes('document')) document[0] ^= 1;
    if (fields.includes('credential')) credential[0] ^= 1;
  };
  const selectedHeaders = new MutatingHeaders(headers, () => {
    iterations++;
    mutate(row.mutateDuringHeaderIteration ?? []);
  });
  const selectedOptions = { credential, publicKey, credentialCheck: 'NOT_CHECKED',
    get requiredProtectedHeaders() {
      getterReads++;
      mutate(row.mutateDuringHeaderGetter ?? []);
      return selectedHeaders;
    } };
  const prepared = prepareDocumentSignature(document,
    selectedOptions);
  assert.equal(getterReads, 1);
  assert.equal(iterations, 1);
  const mutated = [...(row.mutateDuringHeaderGetter ?? []),
    ...(row.mutateDuringHeaderIteration ?? [])];
  assert.equal(document.equals(originalDocument),
    !mutated.includes('document'));
  assert.equal(credential.equals(originalCredential),
    !mutated.includes('credential'));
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
