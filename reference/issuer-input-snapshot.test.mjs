import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred } from './base.mjs';
import { DEFAULT_CBOR_MAX_BYTES, decode, get } from './cbor.mjs';

const pqBytes = readFileSync(new URL('../vectors/holder-auth.json', import.meta.url));
const pq = JSON.parse(pqBytes);
const v2Bytes = readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url));
const v2 = JSON.parse(v2Bytes);
const bytes = hex => Buffer.from(hex, 'hex');
const digest = value => createHash('sha256').update(value).digest('hex');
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

  const structured = decode(original);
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
});
