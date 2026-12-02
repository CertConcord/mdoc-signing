import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { encode, encodeBounded } from './cbor.mjs';
import { evaluateSignedDocument, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/status-evidence-preflight.json', import.meta.url)));
const cases = Object.fromEntries(vectors.cases.map(row => [row.id, row]));
const stringCase = cases['status-evidence-preflight-oversized-string'];
const byteCase = cases['status-evidence-preflight-oversized-bytes'];
const itemCase = cases['status-evidence-preflight-item-budget'];
const oversizedEvidence = stringCase.character.repeat(stringCase.count);

function countLargeStringCopies(action) {
  const originalFrom = Buffer.from;
  let attempts = 0;
  Buffer.from = function (value, ...arguments_) {
    if (value === oversizedEvidence) {
      attempts++;
      throw new Error('Oversized evidence was allocated before the limit check');
    }
    return originalFrom.call(this, value, ...arguments_);
  };
  try { action(); }
  finally { Buffer.from = originalFrom; }
  assert.equal(attempts, 0);
}

test('bounded encoder preserves exact small CBOR bytes and rejects aggregate overflow', () => {
  assert.deepEqual(vectors.cases.map(row => row.id), [
    'status-evidence-preflight-oversized-string',
    'status-evidence-preflight-oversized-bytes',
    'status-evidence-preflight-aggregate-array',
    'status-evidence-preflight-aggregate-map',
    'status-evidence-preflight-item-budget',
  ]);
  const values = ['a', [1, 2, 3], new Map([['a', 1], ['b', 2]])];
  for (const value of values) {
    const wire = encode(value);
    assert.deepEqual(encodeBounded(value, wire.length), wire);
    assert.throws(() => encodeBounded(value, wire.length - 1), { code: 'CBOR_SIZE' });
  }
  for (const row of vectors.cases.filter(item => ['array', 'map'].includes(item.kind))) {
    const value = row.kind === 'array' ? row.items : new Map(row.entries);
    assert.throws(() => encodeBounded(value, row.maxBytes), { code: row.expected.reason });
  }
  assert.throws(() => encodeBounded(Array(itemCase.count).fill(null)),
    { code: itemCase.expected.reason });
});

test('oversized status evidence is refused before string allocation', () => {
  countLargeStringCopies(() => {
    assert.throws(() => encodeBounded(oversizedEvidence), { code: stringCase.expected.reason });
    assert.throws(() => encodeBounded(new Map([['jwt', oversizedEvidence]])),
      { code: stringCase.expected.reason });
    assert.throws(() => verifySigningCredential(Buffer.alloc(0), {
      stateTime: 1, knowledgeTime: 1, statusEvidence: oversizedEvidence,
    }), { code: stringCase.expected.reason });
  });
});

test('oversized native byte evidence is refused before a second byte allocation', () => {
  const evidence = Buffer.alloc(byteCase.count, byteCase.byte);
  const originalAlloc = Buffer.alloc;
  let attempts = 0;
  Buffer.alloc = function (size, ...arguments_) {
    if (size === evidence.length) {
      attempts++;
      throw new Error('Oversized byte evidence was copied before the limit check');
    }
    return originalAlloc.call(this, size, ...arguments_);
  };
  try {
    assert.throws(() => encodeBounded(evidence), { code: byteCase.expected.reason });
    assert.throws(() => verifySigningCredential(Buffer.alloc(0), {
      stateTime: 1, knowledgeTime: 1, statusEvidence: evidence,
    }), { code: byteCase.expected.reason });
  } finally {
    Buffer.alloc = originalAlloc;
  }
  assert.equal(attempts, 0);
});

test('both complete entries avoid allocating oversized external status evidence', () => {
  const malformed = Buffer.from([0]);
  const options = { certificate: malformed, statusEvidence: oversizedEvidence };
  countLargeStringCopies(() => {
    assert.equal(evaluateSignedDocument(malformed, malformed, malformed, options).overall,
      'INVALID');
    assert.equal(evaluatePresentedSignedDocument(malformed, malformed, malformed,
      malformed, malformed, options).overall, 'INVALID');
  });
});
