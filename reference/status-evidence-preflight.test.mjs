import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { encode, encodeBounded } from './cbor.mjs';
import { evaluateSignedDocument, prepareDocumentSignature, verifySigningCredential } from './base.mjs';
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
    'status-evidence-preflight-resizable-bytes',
    'status-evidence-preflight-growing-array',
    'status-evidence-preflight-record-item-budget',
    'status-evidence-preflight-direct-header-iterator-budget',
    'status-evidence-preflight-deleted-record-key',
    'status-evidence-preflight-proxy-array-length',
    'status-evidence-preflight-map-extra-pair',
    'status-evidence-preflight-promoted-record-key',
    'status-evidence-preflight-promoted-record-over-budget',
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

test('bounded native bytes retain the admitted span when backing storage grows', () => {
  const row = cases['status-evidence-preflight-resizable-bytes'];
  const storage = new ArrayBuffer(row.initialBytes.length, { maxByteLength: row.grownLength });
  const source = new Uint8Array(storage);
  source.set(row.initialBytes);
  assert.equal(typeof storage.resize, 'function');
  const originalFrom = Buffer.from;
  let grew = false;
  Buffer.from = function (value, ...arguments_) {
    if (!grew && Array.isArray(value) && value.length === 1 && value[0] === 0x44) {
      grew = true;
      storage.resize(row.grownLength);
    }
    return originalFrom.call(this, value, ...arguments_);
  };
  let encoded;
  try { encoded = encodeBounded(source, row.maxBytes); }
  finally { Buffer.from = originalFrom; }
  assert.equal(grew, true);
  assert.equal(encoded.toString('hex'), row.expected.encodedHex);
});

test('bounded arrays use one admitted length despite an appending getter', () => {
  const row = cases['status-evidence-preflight-growing-array'];
  const values = [...row.initialItems];
  Object.defineProperty(values, '0', { configurable: true, get() {
    values.push(row.appendedItem);
    return row.initialItems[0];
  } });
  assert.equal(encodeBounded(values, row.expected.encodedHex.length / 2).toString('hex'),
    row.expected.encodedHex);
  assert.equal(values.length, row.initialItems.length + 1);
});

test('over-budget plain records do not read any values', () => {
  const row = cases['status-evidence-preflight-record-item-budget'];
  const keys = Array.from({ length: row.keyCount }, (_, i) => `key-${i}`);
  let valueReads = 0;
  const record = new Proxy({}, {
    ownKeys: () => keys,
    getOwnPropertyDescriptor: () => ({ enumerable: true, configurable: true }),
    get: () => { valueReads++; return null; },
  });
  assert.throws(() => encodeBounded(record), { code: row.expected.reason });
  assert.equal(valueReads, row.expected.valueReads);
});

test('direct protected-header iteration stops at the bounded item count', () => {
  const row = cases['status-evidence-preflight-direct-header-iterator-budget'];
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const headers = new Map();
  let yielded = 0;
  let extraPairReads = 0;
  headers[Symbol.iterator] = function* () {
    for (let i = 0; i < row.offeredEntries; i++) {
      yielded++;
      if (i === row.expected.yieldedEntries - 1) {
        const pair = [];
        Object.defineProperties(pair, {
          0: { get() { extraPairReads++; return `header-${i}`; } },
          1: { get() { extraPairReads++; return null; } },
        });
        yield pair;
        continue;
      }
      yield [`header-${i}`, null];
    }
  };
  assert.throws(() => prepareDocumentSignature(Buffer.from([1]), {
    credential: Buffer.from([2]), publicKey, requiredProtectedHeaders: headers,
  }), { code: row.expected.reason });
  assert.equal(yielded, row.expected.yieldedEntries);
  assert.equal(extraPairReads, row.expected.extraPairReads);
});

test('bounded plain records preserve deletion during value enumeration', () => {
  const row = cases['status-evidence-preflight-deleted-record-key'];
  const record = () => {
    const input = {};
    Object.defineProperty(input, row.firstKey, { enumerable: true, get() {
      delete input[row.deletedKey];
      return row.firstValue;
    } });
    input[row.deletedKey] = row.deletedValue;
    return input;
  };
  const original = encode(record());
  assert.equal(original.toString('hex'), row.expected.encodedHex);
  assert.deepEqual(encodeBounded(record(), original.length), original);
});

test('proxy array length is validated before element reads', () => {
  const row = cases['status-evidence-preflight-proxy-array-length'];
  let elementReads = 0;
  const values = new Proxy([1, 2], { get(target, property, receiver) {
    if (property === 'length') return row.reportedLength;
    if (property === '0' || property === '1') elementReads++;
    return Reflect.get(target, property, receiver);
  } });
  assert.throws(() => encodeBounded(values), { code: row.expected.reason });
  assert.equal(elementReads, row.expected.elementReads);
});

test('over-budget Map entries do not read the extra pair', () => {
  const row = cases['status-evidence-preflight-map-extra-pair'];
  const source = new Map();
  let extraPairReads = 0;
  source.entries = function* () {
    for (let i = 0; i < row.offeredEntries; i++) {
      if (i === row.offeredEntries - 1) {
        const pair = [];
        Object.defineProperties(pair, {
          0: { get() { extraPairReads++; return `key-${i}`; } },
          1: { get() { extraPairReads++; return null; } },
        });
        yield pair;
      } else yield [`key-${i}`, null];
    }
  };
  assert.throws(() => encodeBounded(source), { code: row.expected.reason });
  assert.equal(extraPairReads, row.expected.extraPairReads);
});

test('bounded records include an initially hidden key promoted before its turn', () => {
  const row = cases['status-evidence-preflight-promoted-record-key'];
  const record = () => {
    const input = {};
    Object.defineProperty(input, row.firstKey, { enumerable: true, get() {
      Object.defineProperty(input, row.hiddenKey, { enumerable: true, configurable: true,
        value: row.hiddenValue });
      return row.firstValue;
    } });
    Object.defineProperty(input, row.hiddenKey, { enumerable: false, configurable: true,
      value: row.hiddenValue });
    return input;
  };
  const original = encode(record());
  assert.equal(original.toString('hex'), row.expected.encodedHex);
  assert.deepEqual(encodeBounded(record(), original.length), original);
});

test('a promoted key past the record budget is rejected before its value read', () => {
  const row = cases['status-evidence-preflight-promoted-record-over-budget'];
  const visible = Array.from({ length: row.initiallyEnumerable }, (_, i) => `key-${i}`);
  const hidden = 'hidden';
  let promoted = false, hiddenValueReads = 0;
  const record = new Proxy({}, {
    ownKeys: () => [...visible, hidden],
    getOwnPropertyDescriptor: (target, key) => ({ configurable: true,
      enumerable: key === hidden ? promoted : true }),
    get: (target, key) => {
      if (key === visible[0]) promoted = true;
      if (key === hidden) hiddenValueReads++;
      return null;
    },
  });
  assert.throws(() => encodeBounded(record), { code: row.expected.reason });
  assert.equal(promoted, true);
  assert.equal(hiddenValueReads, row.expected.hiddenValueReads);
});
