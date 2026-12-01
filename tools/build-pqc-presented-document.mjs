import { readFileSync, writeFileSync } from 'node:fs';
import { decode, encode, get } from '../reference/cbor.mjs';

const source = JSON.parse(readFileSync(new URL('../vectors/pqc-base.json', import.meta.url)));
const hex = value => Buffer.from(value).toString('hex');
const fromBase = id => source.cases.find(entry => entry.id === id);
const changedDevice = decode(Buffer.from(source.base.deviceSigned, 'hex'));
get(get(changedDevice, 'deviceAuth'), 'deviceSignature')[3][0] ^= 1;
const changedTranscript = encode([null, null, Buffer.alloc(32, 8)]);
const cases = [
  { id: 'presented-pq-complete-ml-dsa-65', expected: { overall: 'VALID' } },
  { ...fromBase('pqc-complete-ml-dsa-87-document'), id: 'presented-pq-complete-ml-dsa-87-document',
    expected: { overall: 'VALID' } },
  { id: 'presented-pq-holder-signature-changed', deviceSigned: hex(encode(changedDevice)),
    expected: { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' } },
  { id: 'presented-pq-session-changed', sessionTranscript: hex(changedTranscript),
    expected: { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' } },
  { id: 'presented-pq-holder-missing', deviceSigned: '',
    expected: { overall: 'INVALID', reason: 'CBOR_LIMIT' } },
  { ...fromBase('pqc-invalid-issuer-signature'), id: 'presented-pq-issuer-signature-changed',
    expected: { overall: 'INVALID', reason: 'COSE_SIGNATURE' } },
  { ...fromBase('pqc-changed-document'), id: 'presented-pq-document-changed',
    expected: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' } },
  { ...fromBase('pqc-status-revoked'), id: 'presented-pq-status-revoked',
    expected: { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' } },
  { ...fromBase('pqc-status-missing'), id: 'presented-pq-status-missing',
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' } },
  { ...fromBase('pqc-reject-classic-holder'), id: 'presented-pq-classical-holder',
    expected: { overall: 'INVALID', reason: 'MDOC_PQC_AUTHENTICATION_REQUIRED' } },
  { ...fromBase('pqc-reject-classic-holder'), id: 'presented-pq-classical-holder-legacy-flag',
    allowLegacyClassical: true,
    expected: { overall: 'INVALID', reason: 'MDOC_PQC_AUTHENTICATION_REQUIRED' } },
  { ...fromBase('pqc-trust-anchor-substitution'), id: 'presented-pq-wrong-anchor',
    expected: { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' } },
];
writeFileSync(new URL('../vectors/pqc-presented-document.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-03-presented-pq',
    trust: source.trust, base: source.base, cases }, null, 2) + '\n');
