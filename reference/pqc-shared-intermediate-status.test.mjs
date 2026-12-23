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
const authorityTimes = JSON.parse(readFileSync(
  new URL('../vectors/pqc-status-authority-times.json', import.meta.url)));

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

for (const entry of authorityTimes.cases) test('external PQ status authority times: ' + entry.id, () => {
  const base = { ...authorityTimes.base,
    ...(entry.mode === 'root-direct' ? authorityTimes.modes.rootDirect :
      authorityTimes.modes.sharedIntermediate),
    ...(entry.statusCertificate ? { statusCertificate: entry.statusCertificate } : {}) };
  const trust = authorityTimes.trust;
  const isShared = entry.mode === 'shared-intermediate';
  const signer = new X509Certificate(bytes(base.statusCertificate));
  const leaf = new X509Certificate(bytes(base.certificate));
  const parent = new X509Certificate(bytes(isShared ?
    base.intermediateCertificate : base.trustAnchorCertificate));
  assert(leaf.verify(parent.publicKey) && signer.verify(parent.publicKey));
  assert(verifyDocumentSignature(bytes(base.signature), bytes(base.document), {
    credential: bytes(base.credential),
    publicKey: createPublicKey({ key: bytes(base.documentPublicKey),
      type: 'spki', format: 'der' }),
  }));
  const parts = entry.statusEvidence.split('.');
  assert.equal(parts.length, 3);
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
  const signed = Buffer.from(parts[0] + '.' + parts[1]);
  const signature = Buffer.from(parts[2], 'base64url');
  assert.equal(signature.length, 3309);
  assert.equal(verify(null, signed, signer.publicKey, signature),
    !entry.id.endsWith('bad-signature'));
  assert.equal(claims.iss === trust.statusIssuer,
    !entry.id.endsWith('wrong-issuer'));
  assert.equal(claims.sub, trust.statusURI);
  assert(base.stateTime < base.knowledgeTime);
  assert.equal(claims.iat <= base.stateTime,
    !entry.id.endsWith('future-issue'));
  assert(base.stateTime < claims.exp);
  assert(base.knowledgeTime - claims.iat < claims.ttl);
  assert.equal(claims.iat < trust.authorizationCutoff,
    !entry.id.endsWith('after-cutoff') && !entry.id.endsWith('future-issue'));

  function run(presented) {
    const counts = { issuerAuthorization: 0, statusResolution: 0,
      statusAuthorization: 0 };
    let authorization, issuerFacts, statusRequest;
    const policy = {
      identity: trust.statusIssuer, documentIssuer: trust.issuer,
      certificate: bytes(base.statusCertificate),
      trustAnchorCertificate: bytes(base.trustAnchorCertificate),
      ...(isShared ? {
        sharedIntermediateCertificate: bytes(base.intermediateCertificate),
      } : {}),
      authorize(facts) {
        counts.statusAuthorization++;
        authorization = { receiver: this, facts };
        return authorization.returned = facts.iat < trust.authorizationCutoff;
      },
    };
    const request = {
      evidence: entry.statusEvidence, reference: { uri: trust.statusURI, idx: 1 },
      certificate: bytes(base.certificate), issuer: trust.issuer,
      trustAnchorCertificate: bytes(base.trustAnchorCertificate),
      stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
      documentPublicKey: bytes(base.documentPublicKey),
      holderPublicKey: bytes(base.holderPublicKey),
      ...(isShared ? { certificateChain: [bytes(base.certificate),
        bytes(base.intermediateCertificate)] } : {}),
      statusAlgorithm: 'ML-DSA-65',
    };
    const selected = { selectedURI: trust.statusURI,
      selectedAudience: trust.selectedAudience, externalStatusIssuer: policy };
    if (presented === null) {
      const actual = verifyPqStatusToken(request, selected);
      assert.equal(actual.status, entry.status);
      assert.equal(actual.overall, entry.expected.overall);
    } else {
      const options = {
        certificate: bytes(base.certificate), issuerKey: leaf.publicKey,
        trustAnchorCertificate: bytes(base.trustAnchorCertificate),
        profileID: base.profileID, documentKeyMode: base.documentKeyMode,
        stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
        statusEvidence: entry.statusEvidence,
        authorizeIssuer(facts) {
          counts.issuerAuthorization++;
          issuerFacts = facts;
          return { overall: 'VALID' };
        },
        resolveStatus(facts) {
          counts.statusResolution++;
          statusRequest = facts;
          return verifyPqStatusToken(facts, selected);
        },
      };
      const common = [bytes(base.document), bytes(base.signature),
        bytes(base.credential)];
      const actual = presented ? evaluatePresentedSignedDocument(...common,
        bytes(base.deviceSigned), bytes(base.sessionTranscript), options) :
        evaluateSignedDocument(...common, options);
      assert.deepEqual({ overall: actual.overall,
        ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
    }
    assert.deepEqual(counts, {
      issuerAuthorization: presented === null ? 0 : 1,
      statusResolution: presented === null ? 0 : 1,
      statusAuthorization: entry.authorizationCalls,
    });
    if (presented !== null) {
      assert.equal(issuerFacts.issuer, trust.issuer);
      assert.equal(issuerFacts.purpose, 'DOCUMENT_SIGN');
      assert.equal(statusRequest.stateTime, base.stateTime);
      assert.equal(statusRequest.knowledgeTime, base.knowledgeTime);
    }
    assert.equal(authorization === undefined, entry.authorizationCalls === 0);
    if (authorization) {
      assert.equal(authorization.receiver, policy);
      const facts = authorization.facts;
      assert.equal(facts.documentIssuer, trust.issuer);
      assert.equal(facts.statusIssuer, trust.statusIssuer);
      assert.equal(facts.statusURI, trust.statusURI);
      assert.equal(facts.stateTime, base.stateTime);
      assert.equal(facts.knowledgeTime, base.knowledgeTime);
      for (const field of ['iat', 'exp', 'ttl'])
        assert.equal(facts[field], claims[field]);
      assert.equal(Object.hasOwn(facts, 'nbf'), Object.hasOwn(claims, 'nbf'));
      if (Object.hasOwn(claims, 'nbf')) assert.equal(facts.nbf, claims.nbf);
      assert.deepEqual(Buffer.from(facts.documentCertificate), bytes(base.certificate));
      assert.deepEqual(Buffer.from(facts.statusCertificate), bytes(base.statusCertificate));
      assert.deepEqual(Buffer.from(facts.trustAnchorCertificate),
        bytes(base.trustAnchorCertificate));
      assert.equal(Object.hasOwn(facts, 'intermediateCertificate'), isShared);
      if (isShared) {
        assert.deepEqual(Buffer.from(facts.intermediateCertificate),
          bytes(base.intermediateCertificate));
        assert.deepEqual(facts.documentCertificateChain.map(value => Buffer.from(value)),
          [bytes(base.certificate), bytes(base.intermediateCertificate)]);
        assert.deepEqual(facts.statusCertificateChain.map(value => Buffer.from(value)),
          [bytes(base.statusCertificate), bytes(base.intermediateCertificate)]);
      }
      assert.equal(authorization.returned,
        !entry.id.endsWith('after-cutoff'));
    }
  }
  for (const presented of [null, false, true]) run(presented);
});
