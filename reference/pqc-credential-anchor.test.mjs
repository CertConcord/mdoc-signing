import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { evaluateSignedDocument, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const bytes = hex => Buffer.from(hex, 'hex');
const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const direct = load('pqc-base');
const intermediate = load('pqc-ca-key-role');
function select(corpus, id) {
  const rows = corpus.cases.filter(row => row.id === id);
  assert.equal(rows.length, 1);
  return { ...corpus.base, ...rows[0] };
}
const otherRoot = bytes(select(direct, 'pqc-trust-anchor-substitution').trustAnchorCertificate);

function view(der, type, offset) {
  const storage = new Uint8Array(offset + der.length + 5).fill(0xa5);
  storage.set(der, offset);
  return type === Buffer ? Buffer.from(storage.buffer, offset, der.length)
    : new Uint8Array(storage.buffer, offset, der.length);
}

for (const [corpus, id] of [
  [direct, 'pqc-complete-ml-dsa-65'],
  [intermediate, 'pqc-distinct-document-key-from-ca-path'],
]) {
  const input = select(corpus, id);
  const root = bytes(corpus.trust.rootCertificate), certificate = bytes(input.certificate);
  const issuerKey = new X509Certificate(certificate).publicKey;
  const credential = bytes(input.credential), document = bytes(input.document);
  const signature = bytes(input.signature), device = bytes(input.deviceSigned);
  const transcript = bytes(input.sessionTranscript ?? input.transcript);
  const entries = {
    credential: options => verifySigningCredential(credential, options),
    document: options => evaluateSignedDocument(document, signature, credential, options),
    presentation: options => evaluatePresentedSignedDocument(document, signature, credential,
      device, transcript, options),
  };
  for (const [name, evaluate] of Object.entries(entries)) {
    test(id + ' ' + name + ' selects the visible trust anchor DER', () => {
      const { profileID, documentKeyMode, stateTime, knowledgeTime, statusEvidence } = input;
      const calls = [];
      const options = {
        certificate, issuerKey, profileID, documentKeyMode, stateTime, knowledgeTime, statusEvidence,
        authorizeIssuer(request) {
          calls.push(['issuer', request.trustAnchorCertificate]);
          return { overall: 'VALID' };
        },
        resolveStatus(request) {
          calls.push(['status', request.trustAnchorCertificate]);
          return verifyPqStatusToken(request, { selectedURI: corpus.trust.statusURI });
        },
      };
      function reject(policy, overall, reason) {
        calls.length = 0;
        if (name === 'credential') assert.throws(() => evaluate(policy), { overall, code: reason });
        else assert.deepEqual(evaluate(policy), { overall, reason });
        assert.deepEqual(calls, []);
      }
      reject(options, 'INDETERMINATE', 'MDOC_PQC_TRUST_ANCHOR_MISSING');
      if (name === 'credential') {
        const detached = view(root, Uint8Array, 7);
        structuredClone(detached.buffer, { transfer: [detached.buffer] });
        for (const trustAnchorCertificate of [Buffer.alloc(0), new Uint8Array(), detached])
          reject({ ...options, trustAnchorCertificate }, 'INVALID', 'MDOC_CERTIFICATE');
      }
      for (const type of [Buffer, Uint8Array]) for (const offset of [0, 7]) {
        const anchor = view(root, type, offset);
        calls.length = 0;
        const result = evaluate({ ...options, trustAnchorCertificate: anchor });
        assert.equal(result.overall, 'VALID');
        anchor.fill(0);
        assert.deepEqual(result.pqPath.trustAnchorCertificate, root);
        assert.deepEqual(result.pqPath.path, corpus === direct ? [certificate]
          : [certificate, bytes(corpus.trust.intermediateCertificate)]);
        assert.deepEqual(calls, [['issuer', root], ['status', root]]);
        reject({ ...options, trustAnchorCertificate: view(otherRoot, type, offset) },
          'INVALID', 'MDOC_PQC_TRUST_PATH');
        const extended = view(Buffer.concat([root, Buffer.of(0xa5)]), type, offset);
        reject({ ...options, trustAnchorCertificate: extended }, 'INVALID', 'MDOC_CERTIFICATE_ENCODING');
      }
    });
  }
}
