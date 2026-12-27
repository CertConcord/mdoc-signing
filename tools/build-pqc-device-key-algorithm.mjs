import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// The cases vary the CBOR type of alg (label 3) in the deviceKey that the issuer signs.
const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/device-key-algorithm/', statusURI = issuerURI + '1';
const hex = value => Buffer.from(value).toString('hex');
const pair = (type = 'ml-dsa-65') => generateKeyPairSync(type);
const root = pair(), issuer = pair(), documentKey = pair();
const holders = { '-49': pair(), '-50': pair('ml-dsa-87') };
const rootName = 'Synthetic device key algorithm CA';
const rootDER = syntheticPqcCertificate({ subjectKey: root.publicKey, signerKey: root.privateKey,
  subject: rootName, issuer: rootName, serial: 801, at, ca: true });
const issuerDER = syntheticPqcCertificate({ subjectKey: issuer.publicKey, signerKey: root.privateKey,
  subject: 'Synthetic device key algorithm issuer', issuer: rootName, serial: 802, at, ca: false });

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const document = Buffer.from('Device key with a typed algorithm identifier.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 121)]);
const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holders['-49'].publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holders['-49'].privateKey));
const part = value => Buffer.from(value).toString('base64url');
const signed = part(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })) + '.' +
  part(JSON.stringify({ iss: statusURI, sub: statusURI, iat: at, exp: at + 300, ttl: 300,
    status_list: { bits: 1, lst: part(deflateSync(Buffer.alloc(2))) } }));
const statusEvidence = signed + '.' + part(sign(null, Buffer.from(signed), issuer.privateKey));

const cases = [];
const refused = { overall: 'INVALID', reason: 'COSE_KEY' };
for (const [name, algorithm, admitted] of [['ml-dsa-65', -49, { overall: 'VALID' }],
  ['ml-dsa-87', -50, { overall: 'INVALID', reason: 'MDOC_PQC_AUTHENTICATION_REQUIRED' }]]) {
  const issued = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 122), credential_id: Buffer.alloc(32, 123),
    issuer: issuerURI, signing_key: documentSPKI,
    signing_key_id: createHash('sha512').update(documentSPKI).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE,
    status: { status_list: { uri: statusURI, idx: 1 } },
  } }, holderJWK: holders[algorithm].publicKey.export({ format: 'jwk' }), certificate: issuerDER,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
  for (const [type, value] of [['integer', algorithm], ['text', String(algorithm)],
    ['byte-string', Buffer.from(String(algorithm))], ['array', [algorithm]], ['nested-array', [[algorithm]]]]) {
    const credentialMap = decode(issued), auth = get(credentialMap, 'issuerAuth'), mso = unembed(decode(auth[2]));
    get(get(mso, 'deviceKeyInfo'), 'deviceKey').set(3, value);
    auth[2] = encode(embedded(mso));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
    const credential = encode(credentialMap);
    const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
    cases.push({ id: `pqc-device-key-algorithm-${name}-${type}`, credential: hex(credential),
      signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
      expected: type === 'integer' ? admitted : refused,
      issuerOnly: type === 'integer' ? { overall: 'VALID' } : refused });
  }
}

writeFileSync(new URL('../vectors/pqc-device-key-algorithm.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-device-key-algorithm',
  trust: { issuer: issuerURI, statusURI, trustAnchorCertificate: hex(rootDER), certificate: hex(issuerDER) },
  base: { document: hex(document), deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    statusEvidence, stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases,
}, null, 2) + '\n');
