import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred,
  verifySigningCredential } from './base.mjs';
import { DEFAULT_CBOR_MAX_BYTES, decode, encode, get } from './cbor.mjs';

const pqBytes = readFileSync(new URL('../vectors/holder-auth.json', import.meta.url));
const pq = JSON.parse(pqBytes);
const v2Bytes = readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url));
const v2 = JSON.parse(v2Bytes);
const signingBytes = readFileSync(new URL('../vectors/pqc-base.json', import.meta.url));
const signing = JSON.parse(signingBytes);
const bytes = hex => Buffer.from(hex, 'hex');
const digest = value => createHash('sha256').update(value).digest('hex');
const assertPrivateCredential = (actual, expected) => {
  assert.deepEqual(actual, expected);
  assert.equal(actual.byteOffset, 0);
  assert.equal(actual.buffer.byteLength, actual.length);
};
const selectedCase = (source, id) => {
  const matches = source.cases.filter(row => row.id === id);
  assert.equal(matches.length, 1);
  return matches[0];
};

test('issuer snapshot sources retain their signed rejection bytes', () => {
  assert.equal(digest(pqBytes), 'd7e7040693da0be8e10beb114d5a23253ca5b4b6ab18f1386324ea3980539efb');
  assert.equal(digest(v2Bytes), '3154a75b5291b74764c2311e23286bcd97eb3dc951d4af3b36d43adb983b0c96');
  assert.equal(selectedCase(pq, 'changed-issuer-auth').expected.reason, 'COSE_SIGNATURE');
  assert.equal(selectedCase(v2, 'bad-issuer-before-cover').expected.reason, 'COSE_SIGNATURE');
  assert.equal(digest(signingBytes), 'faecaeb3bdebbf1dfd633a3c495a607ccae566c8bc2cb1d4881c5ec7d78e34b5');
  assert.equal(selectedCase(signing, 'pqc-invalid-issuer-signature').expected.reason, 'COSE_SIGNATURE');
});

test('oversized direct issuer credentials are refused before option reads', () => {
  const oversized = Buffer.alloc(DEFAULT_CBOR_MAX_BYTES + 1);
  for (const invoke of [inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred]) {
    const reads = [];
    assert.throws(() => invoke(oversized, {
      get issuerKey() { reads.push('issuerKey'); return undefined; },
      get certificate() { reads.push('certificate'); return undefined; },
    }), { code: 'CBOR_SIZE' });
    assert.deepEqual(reads, []);
  }
});

test('oversized structured issuer credentials are refused before option reads', () => {
  const oversized = new Map([['padding', 'x'.repeat(DEFAULT_CBOR_MAX_BYTES)]]);
  for (const invoke of [inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred]) {
    const reads = [];
    assert.throws(() => invoke(oversized, {
      get issuerKey() { reads.push('issuerKey'); return undefined; },
      get at() { reads.push('at'); return undefined; },
    }), { code: 'CBOR_SIZE' });
    assert.deepEqual(reads, []);
  }
});

for (const [name, source, rejectedCaseID, invoke] of [
  ['inspect issuer facts', pq, 'changed-issuer-auth', inspectIssuerSigned],
  ['verify PQ issuer', pq, 'changed-issuer-auth', verifyIssuerSigned],
  ['verify historical issuer for deferred S2', v2, 'bad-issuer-before-cover', verifyIssuerSignedDeferred],
]) test('direct issuer input snapshot: ' + name, () => {
  const original = bytes(source.base.credential);
  const changed = bytes(selectedCase(source, rejectedCaseID).credential);
  assert.equal(original.length, changed.length);
  assert.notDeepEqual(original, changed);
  const certificate = bytes(source.base.certificate);
  const issuerKey = new X509Certificate(certificate).publicKey;
  const at = source.base.at ?? source.base.stateTime;
  const options = { issuerKey, certificate, at };
  const ordinary = invoke(Buffer.from(original), options);
  assert(ordinary.issuerAuthBytes.length > 0);
  assert.throws(() => invoke(Buffer.from(changed), options), { code: 'COSE_SIGNATURE' });

  const damagedAtEntry = Buffer.from(changed);
  let reads = 0;
  assert.throws(() => invoke(damagedAtEntry, {
    get issuerKey() { reads++; original.copy(damagedAtEntry); return issuerKey; },
    certificate, at,
  }), { code: 'COSE_SIGNATURE' });
  assert.equal(reads, 1);
  assert.deepEqual(damagedAtEntry, original);

  const validAtEntry = Buffer.from(original);
  reads = 0;
  const retained = invoke(validAtEntry, {
    get issuerKey() { reads++; changed.copy(validAtEntry); return issuerKey; },
    certificate, at,
  });
  assert.equal(reads, 1);
  assert.deepEqual(validAtEntry, changed);
  assert.deepEqual(retained.issuerAuthBytes, ordinary.issuerAuthBytes);
  assert.deepEqual(retained.credential, original);

  const structured = decode(original);
  const structuredBytes = encode(structured);
  assert.deepEqual(invoke(structured, options).issuerAuthBytes, ordinary.issuerAuthBytes);
  reads = 0;
  const structuredRetained = invoke(structured, {
    get issuerKey() {
      reads++;
      get(structured, 'issuerAuth')[3][0] ^= 1;
      return issuerKey;
    },
    certificate, at,
  });
  assert.equal(reads, 1);
  assert.deepEqual(structuredRetained.issuerAuthBytes, ordinary.issuerAuthBytes);
  assertPrivateCredential(structuredRetained.credential, structuredBytes);
});

test('plain Uint8Array issuer input follows the structured CBOR value path', () => {
  const certificate = bytes(pq.base.certificate);
  const options = { issuerKey: new X509Certificate(certificate).publicKey,
    certificate, at: pq.base.at };
  const credential = Uint8Array.from(bytes(pq.base.credential));
  for (const invoke of [inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred])
    assert.throws(() => invoke(credential, options), { code: 'MDOC_FIELDS' });
});

test('standalone signing credential retains its selected bytes through policy and status', () => {
  const original = bytes(signing.base.credential);
  const damaged = bytes(selectedCase(signing, 'pqc-invalid-issuer-signature').credential);
  assert.equal(original.length, damaged.length);
  const certificate = bytes(signing.base.certificate);
  const issuerKey = new X509Certificate(certificate).publicKey;
  const calls = [];
  const options = {
    issuerKey, certificate, trustAnchorCertificate: bytes(signing.trust.rootCertificate),
    profileID: signing.base.profileID, documentKeyMode: signing.base.documentKeyMode,
    stateTime: signing.base.stateTime, knowledgeTime: signing.base.knowledgeTime,
    authorizeIssuer: () => { calls.push('issuer'); return { overall: 'VALID' }; },
    resolveStatus: () => { calls.push('status'); return { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' }; },
  };
  const selectedHash = value => createHash('sha512').update(value).digest();
  const ordinary = verifySigningCredential(Buffer.from(original), options);
  assert.equal(ordinary.overall, 'VALID');
  assert.deepEqual(ordinary.credential, original);
  assert.deepEqual(ordinary.representationHash, selectedHash(original));
  assert.deepEqual(calls.splice(0), ['issuer', 'status']);
  assert.throws(() => verifySigningCredential(Buffer.from(damaged), options), { code: 'COSE_SIGNATURE' });
  assert.deepEqual(calls.splice(0), []);

  const damagedAtEntry = Buffer.from(damaged);
  let getterReads = 0;
  assert.throws(() => verifySigningCredential(damagedAtEntry, {
    ...options,
    get issuerKey() { getterReads++; original.copy(damagedAtEntry); return issuerKey; },
  }), { code: 'COSE_SIGNATURE' });
  assert.equal(getterReads, 1);
  assert.deepEqual(damagedAtEntry, original);
  assert.deepEqual(calls.splice(0), []);

  const validAtEntry = Buffer.from(original);
  getterReads = 0;
  const retained = verifySigningCredential(validAtEntry, {
    ...options,
    get issuerKey() { getterReads++; damaged.copy(validAtEntry); return issuerKey; },
  });
  assert.equal(getterReads, 1);
  assert.deepEqual(validAtEntry, damaged);
  assert.deepEqual(retained.credential, original);
  assert.deepEqual(retained.representationHash, selectedHash(original));
  assert.deepEqual(calls.splice(0), ['issuer', 'status']);

  const structured = decode(original);
  const structuredBytes = encode(structured);
  getterReads = 0;
  const structuredResult = verifySigningCredential(structured, {
    ...options,
    get issuerKey() { getterReads++; get(structured, 'issuerAuth')[3][0] ^= 1; return issuerKey; },
  });
  assert.equal(getterReads, 1);
  assertPrivateCredential(structuredResult.credential, structuredBytes);
  assert.deepEqual(structuredResult.representationHash, selectedHash(structuredBytes));
  assert.deepEqual(calls.splice(0), ['issuer', 'status']);
});

test('standalone signing credential bounds both input forms before options', () => {
  for (const credential of [Buffer.alloc(DEFAULT_CBOR_MAX_BYTES + 1),
    new Map([['padding', 'x'.repeat(DEFAULT_CBOR_MAX_BYTES)]])]) {
    const reads = [];
    assert.throws(() => verifySigningCredential(credential, {
      get issuerKey() { reads.push('issuerKey'); return undefined; },
      get stateTime() { reads.push('stateTime'); return undefined; },
    }), { code: 'CBOR_SIZE' });
    assert.deepEqual(reads, []);
  }
});
