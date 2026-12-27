import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, issueIssuerSigned,
  prepareDocumentSignature, SIGNING_DOCTYPE, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// The cases vary the grant in the signed MSO and the element that the holder key signs.
const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/holder-approval/', listURI = issuerURI + '1';
const hex = value => Buffer.from(value).toString('hex');
const map = value => new Map(Object.entries(value));
const digest = (algorithm, value) => createHash(algorithm).update(value).digest();
const pair = (algorithm = 'ml-dsa-65') => generateKeyPairSync(algorithm);
const root = pair(), issuer = pair(), holder = pair(), otherHolder = pair();
const documentKeys = { 65: pair(), 87: pair('ml-dsa-87') };
const rootName = 'Synthetic holder approval CA';
const certify = (subject, subjectKey, serial, ca) => syntheticPqcCertificate({ subjectKey: subjectKey.publicKey,
  signerKey: root.privateKey, subject, issuer: rootName, serial, at, ca });
const rootDER = certify(rootName, root, 601, true);
const issuerDER = certify('Synthetic holder approval document issuer', issuer, 602, false);

const base64url = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
const statusInput = base64url({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + base64url({
  iss: listURI, sub: listURI, iat: at - 10, exp: at + 290, ttl: 300,
  status_list: { bits: 1, lst: deflateSync(Buffer.alloc(2), { level: 9 }).toString('base64url') } });
const statusEvidence = statusInput + '.' + sign(null, Buffer.from(statusInput), issuer.privateKey).toString('base64url');

const credentials = {}, credentialBytes = {}, credentialKey = {};
function credential(name, keyAuthorizations, { documentKey = 65, seed = 111, keyInfo } = {}) {
  const spki = documentKeys[documentKey].publicKey.export({ type: 'spki', format: 'der' });
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 110), credential_id: Buffer.alloc(32, seed),
    issuer: issuerURI, signing_key: spki, signing_key_id: digest('sha512', spki),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE,
    status: { status_list: { uri: listURI, idx: 8 } },
  } }, holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: issuerDER,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 }));
  if (keyAuthorizations) {
    const auth = get(issued, 'issuerAuth'), mso = unembed(decode(auth[2]));
    get(mso, 'deviceKeyInfo').set('keyAuthorizations', keyAuthorizations);
    if (keyInfo) get(mso, 'deviceKeyInfo').set('keyInfo', keyInfo);
    auth[2] = encode(embedded(mso));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
  }
  credentialBytes[name] = encode(issued);
  credentialKey[name] = documentKeys[documentKey];
  credentials[name] = hex(credentialBytes[name]);
}
const NS = HOLDER_APPROVAL_NAMESPACE, ELEMENT = HOLDER_APPROVAL_ELEMENT;
const elements = (value, others = {}) => map({ dataElements: map({ [NS]: value, ...others }) });
const grant = elements([ELEMENT]);
credential('granted', grant);
credential('granted-other', grant, { seed: 112 });
credential('granted-87', grant, { documentKey: 87 });
credential('no-grant');

const documents = { first: Buffer.from('First document for holder approval.\n'),
  second: Buffer.from('Second document for holder approval.\n') };
const transcript = [null, null, Buffer.alloc(32, 113)], otherTranscript = [null, null, Buffer.alloc(32, 114)];
const sessionTranscript = encode(transcript);
const prepare = (name, document, requiredHeaders = {}) => prepareDocumentSignature(documents[document], {
  credential: credentialBytes[name], publicKey: credentialKey[name].publicKey, requiredProtectedHeaders: map(requiredHeaders), credentialCheck: 'NOT_CHECKED' });
const element = value => map({ [NS]: map({ [ELEMENT]: value }) });
const approve = tbs => element(digest('sha512', tbs));
function device(nameSpaces, { session = transcript, key = holder } = {}) {
  const names = embedded(nameSpaces), headers = encode(new Map([[1, -49]]));
  const payload = encode(embedded(['DeviceAuthentication', session, SIGNING_DOCTYPE, names]));
  const signature = sign(null, encode(['Signature1', headers, Buffer.alloc(0), payload]), key.privateKey);
  return encode({ nameSpaces: names, deviceAuth: { deviceSignature: [headers, new Map(), null, signature] } });
}

const cases = [], VALID = { overall: 'VALID' };
const invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const missing = { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' };
const wrong = invalid('MDOC_HOLDER_APPROVAL'), badHolder = invalid('MDOC_HOLDER_SIGNATURE');
const extension = unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED'), otherElement = unsupported('MDOC_DEVICE_NAMESPACES_UNSUPPORTED');
// expected is the result with the approval selected, withoutApproval the presentation result of the
// same input without the option, and documentOnly the result of the document entry without the option.
function add(name, expected, { on = 'granted', document = 'first', approval = approve, requiredHeaders, signer,
  deviceOptions, deviceSigned, statusMissing = false, withoutApproval = extension, documentOnly = withoutApproval } = {}) {
  const prepared = prepare(on, document, requiredHeaders);
  const proof = deviceSigned ?? device(approval(prepared.tbs), deviceOptions);
  const key = signer ?? credentialKey[on];
  const signature = signer ? encode([decode(prepared.tbs)[1], new Map(), null, sign(null, prepared.tbs, key.privateKey)]) :
    prepared.finish(sign(null, prepared.tbs, key.privateKey));
  cases.push({ id: 'pqc-holder-approval-' + name, credential: on, document, signature: hex(signature),
    deviceSigned: hex(proof), ...(requiredHeaders ? { requiredHeaders } : {}), ...(statusMissing ? { statusMissing } : {}),
    expected, withoutApproval, documentOnly });
}
// The holder key signs before or after the document key; the approved input is the same.
const early = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey,
  approvedSignatureInput: prepare('granted', 'first').tbs, credentialCheck: 'NOT_CHECKED' });
add('approved-first', VALID, { deviceSigned: early.finish(sign(null, early.tbs, holder.privateKey)) });
add('approved', VALID);
add('approved-87', VALID, { on: 'granted-87' });
const requiredHeaders = { 'urn:example:purpose': 'fixture' };
add('approved-header', VALID, { requiredHeaders });
add('approved-without-header', wrong, { requiredHeaders, approval: () => approve(prepare('granted', 'first').tbs) });
add('other-document', wrong, { document: 'second', approval: () => approve(prepare('granted', 'first').tbs) });
add('other-credential', wrong, { on: 'granted-other', approval: () => approve(prepare('granted', 'first').tbs) });
add('document-digest', wrong, { approval: () => approve(documents.first) });
add('sha256', wrong, { approval: tbs => element(digest('sha256', tbs)) });
add('truncated', wrong, { approval: tbs => element(digest('sha512', tbs).subarray(0, 63)) });
add('text-value', wrong, { approval: tbs => element(digest('sha512', tbs).toString('hex')) });
add('no-element', wrong, { approval: () => new Map() });
add('empty-namespace', wrong, { approval: () => map({ [NS]: new Map() }) });
add('namespace-array', wrong, { approval: () => map({ [NS]: [] }) });
add('extra-element', otherElement, { approval: tbs => map({ [NS]: map({ [ELEMENT]: digest('sha512', tbs), other: null }) }) });
add('extra-namespace', otherElement, { approval: tbs => map({ ...Object.fromEntries(approve(tbs)), 'org.example': map({ other: null }) }) });
const plain = { on: 'no-grant', documentOnly: VALID };
add('not-granted', invalid('MDOC_HOLDER_APPROVAL_UNAUTHORIZED'), { ...plain, withoutApproval: otherElement });
add('not-granted-wrong', invalid('MDOC_HOLDER_APPROVAL_UNAUTHORIZED'), { ...plain, withoutApproval: otherElement, approval: () => approve(documents.first) });
add('session-only', wrong, { ...plain, withoutApproval: VALID, approval: () => new Map() });

for (const [name, keyAuthorizations, expected = extension, options] of [
  ['namespace', map({ nameSpaces: [NS] })],
  ['extra-element', elements([ELEMENT, 'other'])],
  ['repeated-element', elements([ELEMENT, ELEMENT])],
  ['other-element', elements(['other'])],
  ['extra-namespace', elements([ELEMENT], { 'org.example': ['other'] })],
  ['extra-whole-namespace', map({ nameSpaces: ['org.example'], ...Object.fromEntries(grant) })],
  ['unknown-member', map({ ...Object.fromEntries(grant), other: null })],
  ['with-key-info', grant, extension, { keyInfo: new Map([[-1, 'fixture']]) }],
  ['empty', new Map(), invalid('MDOC_FIELDS')],
  ['both-forms', map({ nameSpaces: [NS], ...Object.fromEntries(grant) }), invalid('MDOC_FIELDS')],
]) {
  credential('grant-' + name, keyAuthorizations, options);
  add('grant-' + name, expected, { on: 'grant-' + name, withoutApproval: expected });
}

add('other-session', badHolder, { deviceOptions: { session: otherTranscript } });
add('other-holder', badHolder, { deviceOptions: { key: otherHolder } });
add('other-holder-wrong', badHolder, { deviceOptions: { key: otherHolder }, approval: () => approve(documents.first) });
add('document-signature', invalid('MDOC_DOCUMENT_SIGNATURE'), { signer: otherHolder });
add('status-missing', missing, { statusMissing: true });
add('status-missing-wrong', missing, { statusMissing: true, approval: () => approve(documents.first) });
add('status-missing-other-holder', badHolder, { statusMissing: true, deviceOptions: { key: otherHolder } });

writeFileSync(new URL('../vectors/pqc-holder-approval.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-holder-approval',
  trust: { issuer: issuerURI, listURI, trustAnchorCertificate: hex(rootDER), certificate: hex(issuerDER) },
  base: { sessionTranscript: hex(sessionTranscript), statusEvidence, stateTime: at, knowledgeTime: at,
    profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ', holderApproval: 'DOCUMENT_SIGNATURE_INPUT' },
  documents: Object.fromEntries(Object.entries(documents).map(([name, value]) => [name, hex(value)])),
  credentials, cases,
}, null, 2) + '\n');
