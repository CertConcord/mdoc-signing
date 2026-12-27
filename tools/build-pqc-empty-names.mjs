import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { certificateExtension as ext, distinguishedName, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid. Most cases replace a name in the subject field, in the issuer field or in
// both. The others change a field that has no rule: serial number, unique identifiers and the encoding of the times.
const at = 1795740000, issuerURI = 'https://issuer.example/pq/empty-name/', statusURI = issuerURI + 'status';
const statusIssuerURI = 'https://status-authority.example/pq/empty-name/', nextUpdate = at + 290;
const hex = value => Buffer.from(value).toString('hex'), spki = key => key.export({ format: 'der', type: 'spki' });
const sha = (name, value) => createHash(name).update(value).digest(), map = value => new Map(Object.entries(value));
const document = Buffer.from('Empty name fixture.\n'), transcript = encode([null, null, ['empty-name-challenge']]);
const caRole = [ext.basicConstraints(true), ext.keyCertSign], leafRole = [ext.basicConstraints(false), ext.digitalSignature];
const documentRole = [...leafRole, ext.extendedKeyUsage('1.0.18013.5.1.2')], statusRole = [...leafRole, ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45')];
let serial = 8000;

// One set of keys, plain certificates and tokens for each parameter set.
function suite(profileID, keyType, algorithm) {
  const [root, upper, issuer, status, trustPoint, holder, documentKey] = Array.from({ length: 7 }, () => generateKeyPairSync(keyType));
  // The six certificates of a case. `names` replaces the subject or the issuer field that names one entity, `more` adds
  // extensions to the certificate of one entity, `roles` replaces its first extensions and `fields` changes its other fields.
  const certificates = ({ names = {}, more = {}, roles = {}, fields = {} } = {}) => {
    const written = (entity, side) => names[entity]?.[side] ?? 'Name ' + entity;
    const certify = (entity, key, signer, parent, role) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: signer.privateKey,
      subject: written(entity, 'subject'), issuer: written(parent, 'issuer'), serial: serial++, at, extensions: [...(roles[entity] ?? role), ...(more[entity] ?? [])], ...fields[entity] });
    return { anchor: certify('root', root, root, 'root', caRole), intermediate: certify('upper', upper, root, 'root', caRole),
      issuer: certify('issuer', issuer, upper, 'upper', documentRole), status: certify('status', status, upper, 'upper', statusRole),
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
  function credential({ issuer: leaf, intermediate, trustPoint: point }, named) {
    const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK: holder.publicKey.export({ format: 'jwk' }),
      certificate: plain.issuer, privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600,
      statusList: { uri: statusURI, idx: 0, ...(named ? { certificate: plain.trustPoint } : {}) } }));
    const auth = get(issued, 'issuerAuth'), header = decode(auth[0]), mso = unembed(decode(auth[2]));
    if (named) mso.get('status').get('status_list').set('certificate', point);
    header.set(34, [-16, sha('sha256', leaf)]);
    auth[0] = encode(header); auth[1].set(33, [leaf, intermediate]); auth[2] = encode(embedded(mso));
    auth[3] = sign1(auth[0], auth[2], issuer);
    return encode(issued);
  }
  return { certificates, credential, documentKey, base: { profileID, deviceSigned: hex(proof.finish(sign(null, proof.tbs, holder.privateKey))),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    trustAnchorCertificate: hex(plain.anchor), issuerPublicKeyDER: hex(spki(issuer.publicKey)), statusCertificate: hex(plain.status), listCertificate: hex(plain.listLeaf),
    tokens: { issuer: hex(token(statusURI, issuer, 0)), external: hex(token(statusIssuerURI, status, 0)), externalRevoked: hex(token(statusIssuerURI, status, 1)) } } };
}
const suites = { 'ML-DSA-65': suite(BASE_PROFILE, 'ml-dsa-65', -49), 'ML-DSA-87': suite(PQ87_PROFILE, 'ml-dsa-87', -50) };

const cases = [], hexadecimal = value => Buffer.from(value, 'hex');
const VALID = [{ overall: 'VALID' }, 'GOOD'], PATH = [{ overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' }, 'INVALID'], STATUS = [{ overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }, 'INVALID'];
// The status list of the document issuer: that status call reads the certificate of the issuer and none above it.
const ABOVE = [PATH[0], 'GOOD'];
const UNSUPPORTED = [{ overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' }, 'UNSUPPORTED'], STATUS_UNSUPPORTED = [{ overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' }, 'UNSUPPORTED'];
// `mode` is who signs the status list: the document issuer, a status issuer below the shared intermediate, or one below
// the trust point that the MSO names. `expected` has the result of the complete entries and of the status call.
function add(id, changes, [expected, statusResult], mode = 'issuer', parameterSet = 'ML-DSA-65') {
  const { certificates, credential, documentKey } = suites[parameterSet];
  const written = certificates(changes), signed = credential(written, mode === 'trust-point');
  const own = prepareDocumentSignature(document, { credential: signed, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  cases.push({ id: 'pqc-empty-names-' + id, parameterSet, mode, credential: hex(signed), signature: hex(own.finish(sign(null, own.tbs, documentKey.privateKey))),
    ...(changes.names?.root ? { trustAnchorCertificate: hex(written.anchor) } : {}),
    ...(mode === 'external' ? { statusCertificate: hex(written.status) } : {}), ...(mode === 'trust-point' ? { listCertificate: hex(written.listLeaf) } : {}),
    statusResult, expected });
}
const EMPTY = distinguishedName(), HOLE = distinguishedName([]), two = distinguishedName(['First'], ['Second']), gap = distinguishedName(['First'], [], ['Second']);
const both = value => ({ subject: value, issuer: value }), CRITICAL = ext.example(true);
add('control', {}, VALID);
add('two-parts', { names: { root: both(two), upper: both(distinguishedName(['First'], ['Third'])), issuer: { subject: two } } }, VALID);
// The name of a CA is in its own subject field and in the issuer field of the certificates that it signs.
for (const [entity, id] of [['root', 'anchor'], ['upper', 'intermediate']]) {
  const at = entity === 'root' ? ABOVE : PATH;
  add(id + '-empty', { names: { [entity]: both(EMPTY) } }, at);
  add(id + '-empty-subject-only', { names: { [entity]: { subject: EMPTY } } }, ABOVE);
  add(id + '-empty-issuer-field-only', { names: { [entity]: { issuer: EMPTY } } }, at);
  add(id + '-empty-part', { names: { [entity]: both(HOLE) } }, at);
  add(id + '-empty-part-between-two', { names: { [entity]: both(gap) } }, at);
  add(id + '-empty-part-between-two-in-the-issuer-field', { names: { [entity]: { subject: two, issuer: gap } } }, at);
}
add('intermediate-empty-part-between-two-in-the-subject', { names: { upper: { subject: gap, issuer: two } } }, ABOVE);
// Only the certificate of the anchor has this name. The two fields of the anchor are compared as text.
add('anchor-empty-part-between-two-in-the-subject', { names: { root: { subject: gap, issuer: two } } }, VALID);
add('intermediate-empty-critical-subject-alt-name', { names: { upper: both(EMPTY) }, more: { upper: [ext.subjectAltName(true)] } }, PATH);
add('intermediate-critical-subject-alt-name', { more: { upper: [ext.subjectAltName(true)] } }, [UNSUPPORTED[0], 'GOOD']);
add('intermediate-empty-subject-critical-subject-alt-name', { names: { upper: { subject: EMPTY } }, more: { upper: [ext.subjectAltName(true)] } }, ABOVE);
for (const [entity, mode, refused, unsupported] of [['issuer', 'issuer', PATH, UNSUPPORTED], ['status', 'external', STATUS, STATUS_UNSUPPORTED]]) {
  const leaf = (id, name, more, expected) => add(entity + '-' + id, { names: { [entity]: { subject: name } }, more: { [entity]: more } }, expected, mode);
  leaf('control', 'One part', [], VALID);
  leaf('empty', EMPTY, [], refused);
  leaf('empty-part', HOLE, [], refused);
  leaf('empty-part-between-two', gap, [], refused);
  leaf('empty-subject-alt-name', EMPTY, [ext.subjectAltName(false)], refused);
  leaf('empty-critical-subject-alt-name', EMPTY, [ext.subjectAltName(true)], unsupported);
  leaf('empty-part-critical-subject-alt-name', HOLE, [ext.subjectAltName(true)], refused);
  leaf('empty-critical-extension', EMPTY, [CRITICAL], refused);
  leaf('critical-extension', 'One part', [CRITICAL], unsupported);
}
// The extensions of a leaf need not include basicConstraints.
const withoutConstraints = { issuer: documentRole.slice(1) };
add('issuer-no-basic-constraints', { roles: withoutConstraints }, VALID);
add('issuer-no-basic-constraints-empty-critical-subject-alt-name', { names: { issuer: { subject: EMPTY } }, roles: withoutConstraints, more: { issuer: [ext.subjectAltName(true)] } }, UNSUPPORTED);
add('intermediate-empty-external-status', { names: { upper: both(EMPTY) } }, PATH, 'external');
add('trust-point-control', {}, VALID, 'trust-point');
add('trust-point-empty', { names: { point: both(EMPTY) } }, STATUS, 'trust-point');
add('trust-point-empty-subject-only', { names: { point: { subject: EMPTY } } }, STATUS, 'trust-point');
add('trust-point-empty-issuer-field-only', { names: { point: { issuer: EMPTY } } }, STATUS, 'trust-point');
add('trust-point-empty-part', { names: { point: both(HOLE) } }, STATUS, 'trust-point');
add('trust-point-empty-part-between-two', { names: { point: both(gap) } }, STATUS, 'trust-point');
add('trust-point-empty-critical-subject-alt-name', { names: { point: both(EMPTY) }, more: { point: [ext.subjectAltName(true)] } }, STATUS, 'trust-point');
// The certificate parser accepts a name that is not DER, and the form of a name is not checked. Every name here is printed
// as the one part "Upper", in the subject of the intermediate and in the issuer field below it.
const attribute = '300c06035504030c055570706572', part = '310e' + attribute, open = '3080' + attribute.slice(4) + '0000';
const form = (id, content, expected) => { const der = hexadecimal(content); add(id, { names: { upper: both(Buffer.concat([Buffer.from([0x30, der.length]), der])) } }, expected); };
form('part-length-not-minimal', '31810e' + attribute, VALID);
form('part-length-leading-zero', '3182000e' + attribute, VALID);
form('part-indefinite-length', '3180' + open + '0000', VALID);
form('part-long-tag', '3f110e' + attribute, VALID);
// A constructed value can hold an element with tag octet zero. Its content looks like three ends and an empty part.
form('part-zero-tag', '3180' + open.slice(0, 14) + '2c80' + '0c055570706572' + '0006000000003100' + '0000' + '0000' + '0000', VALID);
form('empty-part-length-not-minimal', '318100' + part, PATH);
form('empty-part-length-leading-zero', '31820000' + part, PATH);
form('empty-part-indefinite-length', '31800000' + part, PATH);
form('empty-part-long-tag', '3f1100' + part, PATH);
form('empty-part-after-indefinite-length', '3180' + open + '0000' + '3100', PATH);
// Issuance reads the trust point alone: there, only the rule for the subject of a CA refuses this one.
add('trust-point-empty-subject-only-critical-subject-alt-name', { names: { point: { subject: EMPTY } }, more: { point: [ext.subjectAltName(true)] } }, STATUS, 'trust-point');
// Names are compared as text.
const printable = Buffer.from([0x13, 5, ...Buffer.from('Upper')]);
add('other-string-type', { names: { upper: { subject: distinguishedName(['Upper']), issuer: distinguishedName([printable]) } } }, VALID);
add('other-case', { names: { upper: { subject: 'Upper', issuer: 'UPPER' } } }, ABOVE);
add('other-space', { names: { upper: { subject: 'Upper CA', issuer: 'Upper  CA' } } }, ABOVE);
add('empty-value', { names: { upper: both('') } }, VALID);
// Fields that the reference does not refuse.
const other = (id, fields) => add(id, { fields: { issuer: fields } }, VALID);
other('serial-zero', { serial: Buffer.from([0]) });
other('serial-negative', { serial: Buffer.from([0xff]) });
other('serial-21-octets', { serial: Buffer.alloc(21, 1) });
other('issuer-unique-identifier', { uniqueIdentifiers: hexadecimal('81020001') });
other('subject-unique-identifier', { uniqueIdentifiers: hexadecimal('82020001') });
other('generalized-time', { generalizedTime: true });
const larger = 'ML-DSA-87';
add('larger-parameter-set-control', {}, VALID, 'issuer', larger);
add('larger-parameter-set-intermediate-empty', { names: { upper: both(EMPTY) } }, PATH, 'issuer', larger);
add('larger-parameter-set-issuer-empty', { names: { issuer: { subject: EMPTY } } }, PATH, 'issuer', larger);

writeFileSync(new URL('../vectors/pqc-empty-names.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-empty-names',
  scope: 'Synthetic ML-DSA certificate paths with a replaced name or another field that has no rule; every signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), stateTime: at, knowledgeTime: at, documentKeyMode: 'INDEPENDENT_PQ' },
  parameterSets: Object.fromEntries(Object.entries(suites).map(([name, { base }]) => [name, base])), cases,
}, null, 2) + '\n');
