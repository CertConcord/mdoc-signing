import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { certificateExtension as ext, distinguishedName, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid. Each case adds extensions to one certificate.
const at = 1795740000, issuerURI = 'https://issuer.example/pq/path-constraint/', statusURI = issuerURI + 'status';
const statusIssuerURI = 'https://status-authority.example/pq/path-constraint/', nextUpdate = at + 290;
const hex = value => Buffer.from(value).toString('hex'), spki = key => key.export({ format: 'der', type: 'spki' });
const sha = (name, value) => createHash(name).update(value).digest(), map = value => new Map(Object.entries(value));
const document = Buffer.from('Path constraint fixture.\n'), transcript = encode([null, null, ['path-constraint-challenge']]);
const caRole = [ext.basicConstraints(true), ext.keyCertSign], leafRole = [ext.basicConstraints(false), ext.digitalSignature];
const documentRole = [...leafRole, ext.extendedKeyUsage('1.0.18013.5.1.2')], statusRole = [...leafRole, ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45')];
let serial = 9000;

// One set of keys, plain certificates and tokens for each parameter set.
function suite(profileID, keyType, algorithm) {
  const [root, upper, issuer, status, trustPoint, holder, documentKey, top] = Array.from({ length: 8 }, () => generateKeyPairSync(keyType));
  // The six certificates of a case. `names` replaces the subject or the issuer field that names one entity, `more` adds
  // extensions to the certificate of one entity, `roles` replaces its first extensions and `fields` changes its other fields.
  // `direct` puts the document issuer below the root.
  const certificates = ({ second = false, names = {}, more = {}, roles = {}, fields = {}, direct = false } = {}) => {
    const written = (entity, side) => names[entity]?.[side] ?? 'Name ' + entity;
    const certify = (entity, key, signer, parent, role) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: signer.privateKey,
      subject: written(entity, 'subject'), issuer: written(parent, 'issuer'), serial: serial++, at, extensions: [...(roles[entity] ?? role), ...(more[entity] ?? [])], ...fields[entity] });
    return { anchor: certify('root', root, root, 'root', caRole), intermediate: second ? certify('upper', upper, top, 'top', caRole) : certify('upper', upper, root, 'root', caRole),
      ...(second ? { second: certify('top', top, root, 'root', caRole) } : {}),
      issuer: direct ? certify('issuer', issuer, root, 'root', documentRole) : certify('issuer', issuer, upper, 'upper', documentRole), status: certify('status', status, upper, 'upper', statusRole),
      trustPoint: certify('point', trustPoint, trustPoint, 'point', caRole), listLeaf: certify('status', status, trustPoint, 'point', statusRole) };
  };
  const plain = certificates();
  const sign1 = (header, body, key) => sign(null, encode(['Signature1', header, Buffer.alloc(0), body]), key.privateKey);
  const token = (identity, key, octet) => {
    const header = encode(new Map([[1, algorithm], [16, 'application/statuslist+cwt']]));
    const body = encode(new Map([[1, identity], [2, statusURI], [4, nextUpdate], [6, at],
      [65533, new Map([['bits', 1], ['lst', deflateSync(Buffer.from([octet]), { level: 9 })]])], [65534, 300]]));
    return encode(new Tag(18, [header, new Map(), body, sign1(header, body, key)]));
  };
  const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, profileID, credentialCheck: 'NOT_CHECKED' });
  const claims = { subject_id: Buffer.alloc(32, 0x96), credential_id: Buffer.alloc(32, 0x08), issuer: issuerURI,
    signing_key: spki(documentKey.publicKey), signing_key_id: sha('sha512', spki(documentKey.publicKey)),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: profileID };
  // Issue with the plain certificate, then name the certificates of the case and sign again: issuance refuses some of them.
  function credential({ issuer: leaf, intermediate, second, trustPoint: point }, named, approval) {
    const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK: holder.publicKey.export({ format: 'jwk' }),
      certificate: plain.issuer, privateKey: issuer.privateKey, ...(approval ? { holderApproval: 'DOCUMENT_SIGNATURE_INPUT' } : {}), signed: at, validFrom: at, validUntil: at + 3600,
      statusList: { uri: statusURI, idx: 0, ...(named ? { certificate: plain.trustPoint } : {}) } }));
    const auth = get(issued, 'issuerAuth'), header = decode(auth[0]), mso = unembed(decode(auth[2]));
    if (named) mso.get('status').get('status_list').set('certificate', point);
    header.set(34, [-16, sha('sha256', leaf)]);
    auth[0] = encode(header); auth[1].set(33, [leaf, intermediate, ...(second ? [second] : [])]); auth[2] = encode(embedded(mso));
    auth[3] = sign1(auth[0], auth[2], issuer);
    return encode(issued);
  }
  const approve = tbs => { const own = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, profileID, approvedSignatureInput: tbs, credentialCheck: 'NOT_CHECKED' });
    return hex(own.finish(sign(null, own.tbs, holder.privateKey))); };
  return { certificates, credential, documentKey, approve, base: { profileID, deviceSigned: hex(proof.finish(sign(null, proof.tbs, holder.privateKey))),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    trustAnchorCertificate: hex(plain.anchor), issuerPublicKeyDER: hex(spki(issuer.publicKey)), statusCertificate: hex(plain.status), listCertificate: hex(plain.listLeaf),
    tokens: { issuer: hex(token(statusURI, issuer, 0)), issuerRevoked: hex(token(statusURI, issuer, 1)), external: hex(token(statusIssuerURI, status, 0)), externalRevoked: hex(token(statusIssuerURI, status, 1)) } } };
}
const suites = { 'ML-DSA-65': suite(BASE_PROFILE, 'ml-dsa-65', -49), 'ML-DSA-87': suite(PQ87_PROFILE, 'ml-dsa-87', -50) };

const cases = [], hexadecimal = value => Buffer.from(value, 'hex');
// Results: of the complete entries, and of the status call with the member that it adds.
const result = (overall, reason) => reason ? { overall, reason } : { overall }, state = (status, unprocessedConstraint) => unprocessedConstraint ? { status, unprocessedConstraint } : { status };
const GOOD = state('GOOD'), NOTED = state('UNSUPPORTED', 'GOOD'), REFUSED = state('UNSUPPORTED'), VALID = result('VALID');
const CONSTRAINT = result('UNSUPPORTED', 'MDOC_CERTIFICATE_PATH_CONSTRAINT_UNSUPPORTED'), STATUS = result('UNSUPPORTED', 'MDOC_STATUS_UNSUPPORTED');
const CRITICAL = result('UNSUPPORTED', 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED');
// `mode` is who signs the status list: the document issuer, a status issuer below the shared intermediate, or one below
// the trust point that the MSO names. The document issuer reads no certificate above its own.
function add(id, changes, expected, statusResult, mode = 'issuer', parameterSet = 'ML-DSA-65') {
  const { certificates, credential, documentKey, approve } = suites[parameterSet];
  const written = certificates(changes), signed = credential(written, mode === 'trust-point', changes.approval);
  const own = prepareDocumentSignature(document, { credential: signed, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  cases.push({ id: 'pqc-path-constraints-' + id, parameterSet, mode, credential: hex(signed), signature: hex(own.finish(sign(null, own.tbs, documentKey.privateKey))),
    ...(changes.approval ? { deviceSigned: approve(own.tbs) } : {}),
    ...(changes.more?.root ? { trustAnchorCertificate: hex(written.anchor) } : {}),
    ...(mode === 'external' ? { statusCertificate: hex(written.status) } : {}), ...(mode === 'trust-point' ? { listCertificate: hex(written.listLeaf) } : {}),
    statusResult, expected });
}
const der = (tag, ...parts) => { const b = Buffer.concat(parts); return Buffer.concat([Buffer.from(b.length < 128 ? [tag, b.length] : [tag, 0x81, b.length]), b]); };
const extension = (oid, value, critical) => der(0x30, hexadecimal('0603' + oid), ...(critical ? [hexadecimal('0101ff')] : []), der(4, value));
const constraint = (tag, name) => der(0x30, der(tag, der(0x30, der(0xa4, distinguishedName([name])))));
// The three extensions that RFC 5280 requires a CA to mark critical. The first excludes the name of the certificate below it.
const kinds = {
  'name-constraints': ['551d1e', entity => constraint(0xa1, 'Name ' + entity)],
  'policy-constraints': ['551d24', () => hexadecimal('3003800100')],
  'inhibit-any-policy': ['551d36', () => hexadecimal('020100')] };
// Where a certificate stands, who signs the status list, and the entity below it. A leaf and a status leaf are last in their path.
const places = [
  ['intermediate', 'upper', 'issuer', 'issuer', { last: false, noted: [CONSTRAINT, GOOD], critical: [CRITICAL, GOOD] }],
  ['issuer', 'issuer', 'issuer', 'issuer', { last: true, noted: [CONSTRAINT, NOTED], critical: [CRITICAL, REFUSED] }],
  ['status', 'status', 'external', 'status', { last: true, noted: [STATUS, NOTED], critical: [STATUS, REFUSED] }],
  ['trust-point', 'point', 'trust-point', 'status', { last: false, noted: [STATUS, NOTED], critical: [STATUS, REFUSED] }]];
add('control', {}, VALID, GOOD);
add('status-control', {}, VALID, GOOD, 'external');
add('trust-point-control', {}, VALID, GOOD, 'trust-point');
add('second-intermediate-control', { second: true }, VALID, GOOD);
add('approval-control', { approval: true }, VALID, GOOD);
add('larger-parameter-set-control', {}, VALID, GOOD, 'issuer', 'ML-DSA-87');
for (const [kind, [oid, value]] of Object.entries(kinds)) {
  const plain = below => extension(oid, value(below), false), critical = below => extension(oid, value(below), true);
  for (const [place, entity, mode, below, { last, noted, critical: refused }] of places) {
    // Only policyConstraints has an effect in the last certificate of a path.
    add(`${place}-${kind}`, { more: { [entity]: [plain(below)] } }, ...(last && kind !== 'policy-constraints' ? [VALID, GOOD] : noted), mode);
    add(`${place}-${kind}-critical`, { more: { [entity]: [critical(below)] } }, ...refused, mode);
  }
  add(`intermediate-${kind}-and-critical-extension`, { more: { upper: [plain('issuer'), ext.example(true)] } }, CRITICAL, GOOD);
  // The certificate of the anchor is not read.
  add(`anchor-${kind}`, { more: { root: [plain('upper')] } }, VALID, GOOD);
  add(`anchor-${kind}-critical`, { more: { root: [critical('upper')] } }, VALID, GOOD);
  add(`second-intermediate-${kind}`, { second: true, more: { top: [plain('issuer')] } }, CONSTRAINT, GOOD);
  add(`second-intermediate-${kind}-critical`, { second: true, more: { top: [critical('issuer')] } }, CRITICAL, GOOD);
  add(`larger-parameter-set-intermediate-${kind}`, { more: { upper: [plain('issuer')] } }, CONSTRAINT, GOOD, 'issuer', 'ML-DSA-87');
}
// The document path in the modes with another status signer, both paths, and a credential that needs the approval of the holder.
const limit = extension('551d24', kinds['policy-constraints'][1](), false);
add('external-intermediate-policy-constraints', { more: { upper: [limit] } }, CONSTRAINT, NOTED, 'external');
add('external-issuer-policy-constraints', { more: { issuer: [limit] } }, CONSTRAINT, NOTED, 'external');
add('trust-point-and-issuer-policy-constraints', { more: { point: [limit], issuer: [limit] } }, CONSTRAINT, NOTED, 'trust-point');
add('approval-intermediate-policy-constraints', { approval: true, more: { upper: [limit] } }, CONSTRAINT, GOOD);
add('larger-parameter-set-issuer-policy-constraints', { more: { issuer: [limit] } }, CONSTRAINT, NOTED, 'issuer', 'ML-DSA-87');
// Beside a critical extension on the path of the status signer there is no status without the constraint.
add('issuer-policy-constraints-and-critical-extension', { more: { issuer: [limit, ext.example(true)] } }, CRITICAL, REFUSED);
add('status-policy-constraints-and-critical-extension', { more: { status: [limit, ext.example(true)] } }, STATUS, REFUSED, 'external');
add('trust-point-policy-constraints-and-critical-extension', { more: { point: [limit, ext.example(true)] } }, STATUS, REFUSED, 'trust-point');
// The content is not read. The first one has no effect on a name of the path, and the second permits every name: the result
// says that the extension is not processed, not that the certificate is wrong.
const upper = (id, oid, value, expected) => add('intermediate-' + id, { more: { upper: [extension(oid, value, false)] } }, expected, GOOD);
upper('name-constraints-another-name', '551d1e', constraint(0xa1, 'Another name'), CONSTRAINT);
upper('name-constraints-permitted', '551d1e', der(0x30, der(0xa0, der(0x30, der(0xa4, hexadecimal('3000'))))), CONSTRAINT);
upper('name-constraints-empty', '551d1e', hexadecimal('3000'), CONSTRAINT);
upper('policy-constraints-empty', '551d24', hexadecimal('3000'), CONSTRAINT);
upper('policy-constraints-mapping', '551d24', hexadecimal('3003810100'), CONSTRAINT);
// Extensions that cannot make a path fail by themselves.
upper('certificate-policies', '551d20', hexadecimal('3006300406022a03'), VALID);
upper('policy-mappings', '551d21', hexadecimal('300a300806022a0306022a04'), VALID);
add('intermediate-extension-before', { more: { upper: [ext.example(false), extension('551d36', hexadecimal('020100'), false)] } }, CONSTRAINT, GOOD);
add('intermediate-extension-after', { more: { upper: [extension('551d36', hexadecimal('020100'), false), ext.example(false)] } }, CONSTRAINT, GOOD);

// Issuer certificates directly below the root: issuance without a chain does not check them, and a complete entry does.
const direct = more => hex(suites['ML-DSA-65'].certificates({ direct: true, more }).issuer);

writeFileSync(new URL('../vectors/pqc-path-constraints.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-path-constraints',
  scope: 'Synthetic ML-DSA certificate paths with an extension that a CA must mark critical, with and without the mark; every signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), stateTime: at, knowledgeTime: at, documentKeyMode: 'INDEPENDENT_PQ' },
  parameterSets: Object.fromEntries(Object.entries(suites).map(([name, { base }]) => [name, base])),
  directIssuerCertificates: { plain: direct({}), policyConstraints: direct({ issuer: [limit] }) }, cases,
}, null, 2) + '\n');
