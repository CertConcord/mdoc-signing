import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, NOT_CHECKED, PQ87_PROFILE, SIGNING_NAMESPACE,
  issueIssuerSigned, prepareDocumentSignature } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const at = 1795710000;
const statusURI = 'https://issuer.example/list';
const issuerURI = 'https://issuer.example';
const grantedElement = { namespace: 'org.example.device', elementIdentifier: 'distance' };
const document = Buffer.from('Post-quantum presentation with a selected MSO grant.\n');
const transcript = encode([null, null, 'grant session']);
const hex = bytes => bytes.toString('hex');
const profiles = {}, cases = [];
for (const [suite, profileID] of [[65, BASE_PROFILE], [87, PQ87_PROFILE]]) {
  const [root, issuer, holder, documentKey] = Array.from({ length: 4 }, () => generateKeyPairSync('ml-dsa-' + suite));
  const rootName = 'Synthetic grant CA';
  const trustAnchorCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey, signerKey: root.privateKey,
    ca: true, subject: rootName, issuer: rootName, serial: 91, at });
  const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey, signerKey: root.privateKey,
    ca: false, subject: 'Synthetic grant issuer', issuer: rootName, serial: 92, at });
  const signing_key = documentKey.publicKey.export({ type: 'spki', format: 'der' });
  const credential = issueIssuerSigned({ profileID, certificate, privateKey: issuer.privateKey,
    signed: at, validFrom: at, validUntil: at + 300, holderJWK: holder.publicKey.export({ format: 'jwk' }), grantedElement,
    namespaces: { [SIGNING_NAMESPACE]: { subject_id: Buffer.alloc(32, 1), credential_id: Buffer.alloc(32, 2),
      issuer: issuerURI, profile_id: profileID, document_key_mode: 'INDEPENDENT_PQ',
      allowed_purposes: ['DOCUMENT_SIGN'], signing_key, signing_key_id: createHash('sha512').update(signing_key).digest(),
      status: { status_list: { uri: statusURI, idx: 0 } } } } });
  const prepared = prepareDocumentSignature(document, { credential,
    publicKey: documentKey.publicKey, credentialCheck: NOT_CHECKED });
  const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
  const holderPreparation = prepareHolderAuthentication(transcript, { profileID,
    holderPublicKey: holder.publicKey, credentialCheck: NOT_CHECKED });
  const deviceSigned = holderPreparation.finish(sign(null, holderPreparation.tbs, holder.privateKey));
  const badDevice = decode(deviceSigned);
  badDevice.get('deviceAuth').get('deviceSignature')[3][0] ^= 1;
  const b64 = json => Buffer.from(JSON.stringify(json)).toString('base64url');
  const jwtInput = b64({ alg: 'ML-DSA-' + suite, typ: 'statuslist+jwt' }) + '.' +
    b64({ iss: statusURI, sub: statusURI, iat: at, exp: at + 300, ttl: 300,
      status_list: { bits: 1, lst: deflateSync(Buffer.alloc(1)).toString('base64url') } });
  const statusEvidence = jwtInput + '.' + sign(null, Buffer.from(jwtInput), issuer.privateKey).toString('base64url');
  profiles[suite] = { profileID, certificate: hex(certificate), trustAnchorCertificate: hex(trustAnchorCertificate),
    credential: hex(credential), signature: hex(signature), deviceSigned: hex(deviceSigned), statusEvidence };
  const prefix = 'pqc-presented-grant-' + suite;
  const extension = { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_EXTENSION_UNSUPPORTED' };
  cases.push(
    { id: prefix + '-selected', suite, grantedElement, expected: { overall: 'VALID', elementGranted: true } },
    { id: prefix + '-not-selected', suite, expected: extension },
    { id: prefix + '-another-selection', suite, grantedElement: { ...grantedElement, elementIdentifier: 'speed' }, expected: extension },
    { id: prefix + '-missing-status-wrong-holder', suite, grantedElement, statusEvidence: null,
      deviceSigned: hex(encode(badDevice)), expected: { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' } },
  );
}
writeFileSync(new URL('../vectors/pqc-presented-grant.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, scope: 'Synthetic ML-DSA presentations of a credential with a single data element grant',
  base: { document: hex(document), sessionTranscript: hex(transcript), statusURI, issuer: issuerURI, stateTime: at, knowledgeTime: at },
  profiles, cases,
}, null, 2) + '\n');
