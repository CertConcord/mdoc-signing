import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { decode } from './cbor.mjs';
import { evaluateSignedDocument, verifyDocumentSignature } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-shared-intermediate-status.json', import.meta.url)));
const rootDirectVectors = JSON.parse(readFileSync(new URL('../vectors/pqc-external-status-issuer.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const root = new X509Certificate(bytes(vectors.base.trustAnchorCertificate));
const intermediate = new X509Certificate(bytes(vectors.base.intermediateCertificate));
const documentLeaf = new X509Certificate(bytes(vectors.base.certificate));
const statusLeaf = new X509Certificate(bytes(vectors.base.statusCertificate));

test('the selected intermediate directly certifies separate PQ document and status leaves', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(intermediate.ca && intermediate.verify(root.publicKey));
  assert(!documentLeaf.ca && documentLeaf.verify(intermediate.publicKey));
  assert(!statusLeaf.ca && statusLeaf.verify(intermediate.publicKey));
  assert(documentLeaf.keyUsage.includes(vectors.trust.documentSigningEKU));
  assert(!documentLeaf.keyUsage.includes(vectors.trust.statusSigningEKU));
  assert(statusLeaf.keyUsage.includes(vectors.trust.statusSigningEKU));
  assert(!statusLeaf.keyUsage.includes(vectors.trust.documentSigningEKU));
  const keys = [root, intermediate, documentLeaf, statusLeaf].map(value =>
    value.publicKey.export({ type: 'spki', format: 'der' }).toString('hex'));
  assert.equal(new Set(keys).size, keys.length);
  const alias = vectors.cases.find(value => value.id === 'shared-intermediate-alias-certificate');
  const aliasCert = new X509Certificate(bytes(alias.selectedIntermediateCertificate));
  assert(!aliasCert.raw.equals(intermediate.raw));
  assert(aliasCert.publicKey.export({ type: 'spki', format: 'der' }).equals(
    intermediate.publicKey.export({ type: 'spki', format: 'der' })));
  assert(aliasCert.verify(root.publicKey));
  assert(documentLeaf.verify(aliasCert.publicKey));
  assert(statusLeaf.verify(aliasCert.publicKey));
  const rootKeyReuse = vectors.cases.find(value =>
    value.id === 'root-direct-ca-key-as-status-key');
  const reusedRootKeyStatus = new X509Certificate(bytes(rootKeyReuse.statusCertificate));
  assert(!reusedRootKeyStatus.ca && reusedRootKeyStatus.verify(root.publicKey));
  assert(!reusedRootKeyStatus.raw.equals(root.raw));
  assert(reusedRootKeyStatus.publicKey.export({ type: 'spki', format: 'der' }).equals(
    root.publicKey.export({ type: 'spki', format: 'der' })));
});

function options(vector) {
  const selectedIntermediate = bytes(vector.selectedIntermediateCertificate ??
    vector.intermediateCertificate);
  const selectedStatus = bytes(vector.statusCertificate);
  const leaf = new X509Certificate(bytes(vector.certificate));
  return {
    certificate: bytes(vector.certificate), issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(vector.trustAnchorCertificate),
    profileID: vector.profileID, documentKeyMode: vector.documentKeyMode,
    stateTime: vector.stateTime, knowledgeTime: vector.knowledgeTime,
    statusEvidence: vector.statusEvidence,
    authorizeIssuer: facts => ({ overall:
      facts.issuer === vectors.trust.issuer &&
      facts.certificate.equals(bytes(vector.policy === 'root-direct-role' ?
        vector.certificate : vectors.base.certificate)) &&
      (vector.policy === 'root-direct-role' ? facts.certificateChain.length === 1 :
        facts.certificateChain.length === 2 &&
        facts.certificateChain[1].equals(bytes(vector.intermediateCertificate))) &&
      facts.purpose === 'DOCUMENT_SIGN' ? 'VALID' : 'INVALID' }),
    resolveStatus: request => vector.policy === 'default-status' ?
      verifyPqStatusToken(request, { selectedURI: vectors.trust.statusURI }) :
      verifyPqStatusToken(request, { selectedURI: vectors.trust.statusURI,
        externalStatusIssuer: {
          identity: vectors.trust.statusIssuer,
          documentIssuer: vectors.trust.issuer,
          certificate: selectedStatus,
          trustAnchorCertificate: bytes(vector.statusTrustAnchorCertificate ??
            vector.trustAnchorCertificate),
          ...(['root-direct', 'root-direct-role'].includes(vector.policy) ? {} : {
            sharedIntermediateCertificate: selectedIntermediate }),
          authorize: vector.policy === 'omit-authorization' ? undefined : facts =>
            vector.policy !== 'deny-list' &&
            facts.documentIssuer === vectors.trust.issuer &&
            facts.statusIssuer === vectors.trust.statusIssuer &&
            facts.statusURI === vectors.trust.statusURI &&
            facts.documentCertificate.equals(bytes(vector.certificate)) &&
            facts.statusCertificate.equals(selectedStatus) &&
            facts.trustAnchorCertificate.equals(bytes(vector.trustAnchorCertificate)) &&
            (vector.policy === 'root-direct-role' ? true :
              facts.intermediateCertificate?.equals(selectedIntermediate) === true &&
              facts.documentCertificateChain?.length === 2 &&
              facts.documentCertificateChain[0].equals(bytes(vector.certificate)) &&
              facts.documentCertificateChain[1].equals(selectedIntermediate) &&
              facts.statusCertificateChain?.length === 2 &&
              facts.statusCertificateChain[0].equals(selectedStatus) &&
              facts.statusCertificateChain[1].equals(selectedIntermediate)),
        } }),
  };
}

for (const entry of vectors.cases) test('shared intermediate PQ status: ' + entry.id, () => {
  const vector = { ...vectors.base, ...entry };
  const chain = decode(bytes(vector.credential)).get('issuerAuth')[1].get(33);
  const direct = vector.policy === 'root-direct-role';
  const certificates = Array.isArray(chain) ? chain : [chain];
  assert.equal(certificates.length, direct ? 1 : 2);
  assert(certificates[0].equals(bytes(vector.certificate)));
  if (!direct) assert(certificates[1].equals(bytes(vector.intermediateCertificate)));
  const parent = direct ? root : new X509Certificate(certificates[1]);
  assert(new X509Certificate(certificates[0]).verify(parent.publicKey));
  assert(verifyDocumentSignature(bytes(vector.signature), bytes(vector.document), {
    credential: bytes(vector.credential),
    publicKey: createPublicKey({ key: bytes(vector.documentPublicKey),
      type: 'spki', format: 'der' }),
  }));
  const parts = vector.statusEvidence.split('.');
  assert.equal(parts.length, 3);
  const signer = entry.id === 'shared-intermediate-default-status' ? documentLeaf :
    new X509Certificate(bytes(vector.statusCertificate));
  assert(verify(null, Buffer.from(parts[0] + '.' + parts[1]), signer.publicKey,
    Buffer.from(parts[2], 'base64url')));
  const selected = options(vector);
  for (const actual of [
    evaluateSignedDocument(bytes(vector.document), bytes(vector.signature),
      bytes(vector.credential), selected),
    evaluatePresentedSignedDocument(bytes(vector.document), bytes(vector.signature),
      bytes(vector.credential), bytes(vector.deviceSigned),
      bytes(vector.sessionTranscript), selected),
  ]) assert.deepEqual({ overall: actual.overall,
    ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
});

test('a direct status call cannot invent the authenticated document chain', () => {
  const base = vectors.base;
  const request = {
    evidence: base.statusEvidence,
    reference: { uri: vectors.trust.statusURI, idx: 1 },
    issuer: vectors.trust.issuer,
    certificate: bytes(base.certificate),
    trustAnchorCertificate: bytes(base.trustAnchorCertificate),
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
  };
  const externalStatusIssuer = {
    identity: vectors.trust.statusIssuer, documentIssuer: vectors.trust.issuer,
    certificate: bytes(base.statusCertificate),
    trustAnchorCertificate: bytes(base.trustAnchorCertificate),
    sharedIntermediateCertificate: bytes(base.intermediateCertificate),
    authorize: () => true,
  };
  assert.deepEqual(verifyPqStatusToken(request,
    { selectedURI: vectors.trust.statusURI, externalStatusIssuer }),
  { status: 'INVALID', overall: 'INVALID' });
});

test('missing status does not read optional external-mode request fields', () => {
  const base = vectors.base;
  const request = {
    evidence: undefined,
    reference: { uri: vectors.trust.statusURI, idx: 1 },
    certificate: bytes(base.certificate),
    trustAnchorCertificate: bytes(base.trustAnchorCertificate),
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
  };
  for (const field of ['certificateChain', 'documentPublicKey', 'holderPublicKey'])
    Object.defineProperty(request, field, { get() {
      throw new Error('Unused field: ' + field);
    } });
  assert.deepEqual(verifyPqStatusToken(request, {
    selectedURI: vectors.trust.statusURI,
    externalStatusIssuer: { identity: vectors.trust.statusIssuer },
  }), { status: 'MISSING', overall: 'INDETERMINATE' });
});

test('default status does not read external-mode request fields', () => {
  const base = vectors.base;
  const status = vectors.cases.find(value =>
    value.id === 'shared-intermediate-default-status');
  const request = {
    evidence: status.statusEvidence,
    reference: { uri: vectors.trust.statusURI, idx: 1 },
    certificate: bytes(base.certificate),
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
  };
  for (const field of ['certificateChain', 'documentPublicKey', 'holderPublicKey'])
    Object.defineProperty(request, field, { get() {
      throw new Error('Unused field: ' + field);
    } });
  assert.deepEqual(verifyPqStatusToken(request,
    { selectedURI: vectors.trust.statusURI }),
  { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' });
});

test('direct-root status reads role keys but not the shared-intermediate chain', () => {
  const base = rootDirectVectors.base;
  const trust = rootDirectVectors.trust;
  let documentReads = 0, holderReads = 0;
  const request = {
    evidence: base.statusEvidence,
    reference: { uri: trust.statusURI, idx: 1 },
    certificate: bytes(base.certificate), issuer: trust.issuer,
    trustAnchorCertificate: bytes(base.trustAnchorCertificate),
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
    get documentPublicKey() { documentReads++; return undefined; },
    get holderPublicKey() { holderReads++; return undefined; },
    get certificateChain() { throw new Error('Unselected shared chain'); },
  };
  assert.deepEqual(verifyPqStatusToken(request, {
    selectedURI: trust.statusURI,
    externalStatusIssuer: {
      identity: trust.statusIssuer, documentIssuer: trust.issuer,
      certificate: bytes(base.statusCertificate),
      trustAnchorCertificate: bytes(base.trustAnchorCertificate),
      authorize: () => true,
    },
  }), { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' });
  assert.equal(documentReads, 1);
  assert.equal(holderReads, 1);
});
