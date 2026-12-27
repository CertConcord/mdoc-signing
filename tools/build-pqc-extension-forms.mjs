import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid. Each case changes the extensions of one certificate.
const at = 1795740000, issuerURI = 'https://issuer.example/pq/extension-form/', statusURI = issuerURI + 'status';
const statusIssuerURI = 'https://status-authority.example/pq/extension-form/', nextUpdate = at + 290;
const hex = value => Buffer.from(value).toString('hex'), spki = key => key.export({ format: 'der', type: 'spki' });
const sha = (name, value) => createHash(name).update(value).digest(), map = value => new Map(Object.entries(value));
const document = Buffer.from('Extension form fixture.\n'), transcript = encode([null, null, ['extension-form-challenge']]);
const caRole = [ext.basicConstraints(true), ext.keyCertSign], leafRole = [ext.basicConstraints(false), ext.digitalSignature];
const documentRole = [...leafRole, ext.extendedKeyUsage('1.0.18013.5.1.2')], statusRole = [...leafRole, ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45')];
let serial = 9500;

// One set of keys, plain certificates and tokens for each parameter set.
function suite(profileID, keyType, algorithm) {
  const [root, upper, issuer, status, trustPoint, holder, documentKey, top] = Array.from({ length: 8 }, () => generateKeyPairSync(keyType));
  // The certificates of a case. `more` adds extensions to the certificate of one entity, and `roles` replaces its first extensions.
  const certificates = ({ second = false, more = {}, roles = {} } = {}) => {
    const certify = (entity, key, signer, parent, role) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: signer.privateKey,
      subject: 'Name ' + entity, issuer: 'Name ' + parent, serial: serial++, at, extensions: [...(roles[entity] ?? role), ...(more[entity] ?? [])] });
    return { anchor: certify('root', root, root, 'root', caRole), intermediate: second ? certify('upper', upper, top, 'top', caRole) : certify('upper', upper, root, 'root', caRole),
      ...(second ? { second: certify('top', top, root, 'root', caRole) } : {}),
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
  function credential({ issuer: leaf, intermediate, second, trustPoint: point }, named) {
    const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK: holder.publicKey.export({ format: 'jwk' }),
      certificate: plain.issuer, privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600,
      statusList: { uri: statusURI, idx: 0, ...(named ? { certificate: plain.trustPoint } : {}) } }));
    const auth = get(issued, 'issuerAuth'), header = decode(auth[0]), mso = unembed(decode(auth[2]));
    if (named) mso.get('status').get('status_list').set('certificate', point);
    header.set(34, [-16, sha('sha256', leaf)]);
    auth[0] = encode(header); auth[1].set(33, [leaf, intermediate, ...(second ? [second] : [])]); auth[2] = encode(embedded(mso));
    auth[3] = sign1(auth[0], auth[2], issuer);
    return encode(issued);
  }
  return { certificates, credential, documentKey, base: { profileID, deviceSigned: hex(proof.finish(sign(null, proof.tbs, holder.privateKey))),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    trustAnchorCertificate: hex(plain.anchor), issuerPublicKeyDER: hex(spki(issuer.publicKey)), statusCertificate: hex(plain.status), listCertificate: hex(plain.listLeaf),
    tokens: { issuer: hex(token(statusURI, issuer, 0)), issuerRevoked: hex(token(statusURI, issuer, 1)), external: hex(token(statusIssuerURI, status, 0)), externalRevoked: hex(token(statusIssuerURI, status, 1)) } } };
}
const suites = { 'ML-DSA-65': suite(BASE_PROFILE, 'ml-dsa-65', -49), 'ML-DSA-87': suite(PQ87_PROFILE, 'ml-dsa-87', -50) };

const cases = [], hexadecimal = value => Buffer.from(value, 'hex');
// The DER of one Extension. `oid` is the content of its OBJECT IDENTIFIER and `value` that of extnValue.
const der = (tag, value) => Buffer.concat([Buffer.from([tag, value.length]), value]);
const extension = (oid, value, critical = false) => der(0x30, Buffer.concat([der(0x06, hexadecimal(oid)), hexadecimal(critical ? '0101ff' : ''), der(0x04, hexadecimal(value))]));
const VALID = { overall: 'VALID' }, PATH = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' }, STATUS = { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' };
const CONSTRAINT = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_PATH_CONSTRAINT_UNSUPPORTED' };
// `mode` is who signs the status list: the document issuer, a status issuer below the shared intermediate, or one below
// the trust point that the MSO names. The document issuer reads no certificate above its own.
function add(id, changes, expected, status, mode = 'issuer', parameterSet = 'ML-DSA-65') {
  const { certificates, credential, documentKey } = suites[parameterSet];
  const written = certificates(changes), signed = credential(written, mode === 'trust-point');
  const own = prepareDocumentSignature(document, { credential: signed, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  cases.push({ id: 'pqc-extension-forms-' + id, parameterSet, mode, credential: hex(signed), signature: hex(own.finish(sign(null, own.tbs, documentKey.privateKey))),
    ...(changes.more?.root || changes.roles?.root ? { trustAnchorCertificate: hex(written.anchor) } : {}),
    ...(mode === 'external' ? { statusCertificate: hex(written.status) } : {}), ...(mode === 'trust-point' ? { listCertificate: hex(written.listLeaf) } : {}),
    status, expected });
}

// The values of the six extensions whose form is read, by the syntax of RFC 5280.
const forms = {
  'subject-key-identifier': ['551d0e', { accepted: { plain: '0402abcd', emptyValue: '0400' }, refused: { otherTag: '030200ab', trailing: '0402abcd0500', indefinite: '24800402abcd0000' } }],
  'authority-key-identifier': ['551d23', { accepted: { plain: '30048002abcd', emptySequence: '3000', issuerAndSerial: '300c8002abcda103820161820101' },
    refused: { trailing: '30048002abcd0500', issuerOnly: '3005a103820161', serialOnly: '3003820101', emptyIssuer: '3005a100820101', badIssuer: '3007a1028900820101', emptySerial: '3007a1038201618200',
      order: '3008820101a103820161', repeated: '30068001ab8001ab', unknownField: '3003870101', otherTag: '31048002abcd', indefinite: '30800000' } }],
  'subject-alt-name': ['551d11', { accepted: { plain: '3003820161', everyName: '3017a0008100820161a300a4023000a5008601618701008800' },
    refused: { emptySequence: '3000', trailing: '30038201610500', primitiveDirectoryName: '30028400', constructedURI: '3002a600', badName: '3002ff00', tenthName: '30028900', secondName: '30058201618900', otherTag: '3103820161', indefinite: '30808201610000' } }],
  'name-constraints': ['551d1e', { accepted: { plain: '300aa10830068204612e6262', emptySequence: '3000', permitted: '3007a0053003820161', bothLists: '300ea0053003820161a1053003820162',
      minimum: '300aa1083006820161800100', maximum: '300aa1083006820161810101', bothBounds: '300da10b3009820161800100810101' },
    refused: { trailing: '30000500', emptyPermitted: '3002a000', emptyExcluded: '3002a100', order: '300ea1053003820161a0053003820161', repeated: '300ea0053003820161a0053003820161', otherList: '3007a2053003820161',
      notASubtree: '3007a1053103820161', emptySubtree: '3004a1023000', badBase: '3006a10430028900', secondSubtree: '3009a10730038201613000', otherBound: '300aa1083006820161830100', emptyMinimum: '3009a10730058201618000',
      emptyMaximum: '3009a10730058201618100', boundOrder: '300da10b3009820161810101800100', otherTag: '3100', indefinite: '30800000' } }],
  'crl-distribution-points': ['551d1f', { accepted: { plain: '300b3009a007a0058603612f62', crlIssuer: '30073005a203820161', relativeName: '3010300ea00ca10a300806035504030c0161', pointAndReasons: '300f300da007a0058603612f6281020780',
      noReasons: '300e300ca007a0058603612f62810100' },
    refused: { emptySequence: '3000', trailing: '300b3009a007a0058603612f620500', emptyPoint: '30023000', reasonsOnly: '3006300481020780', notAPoint: '300b3109a007a0058603612f62', secondPoint: '30093005a2038201613000',
      order: '300f300d81020780a007a0058603612f62', emptyName: '30043002a000', otherName: '300b3009a007a2058603612f62', twoNames: '300e300ca00aa003820161a003820161', emptyFullName: '30063004a002a000', emptyRelativeName: '30063004a002a100',
      emptyIssuer: '30043002a200', badIssuer: '30063004a2028900', emptyReasons: '300d300ba007a0058603612f628100', unusedBitsOnly: '300e300ca007a0058603612f62810101', otherReasons: '300f300da007a0058603612f6281020880', otherTag: '310b3009a007a0058603612f62', indefinite: '30800000' } }],
  'extended-key-usage': ['551d25', { accepted: { plain: '300a06082b06010505070303', innerOctet80: '300606042a818001' },
    refused: { emptySequence: '3000', trailing: '300a06082b060105050703030500', notAnIdentifier: '300304012a', emptyIdentifier: '30020600', unfinishedIdentifier: '300406022a81', leadingOctet80: '300506032a8001', firstOctet80: '30050603800101',
      secondIdentifier: '300606012a04012a', otherTag: '310306012a', indefinite: '30800000' } }],
};
for (const [, { refused }] of Object.values(forms)) Object.assign(refused, { null: '0500', empty: '', cut: '3005' });
// Four extensions that this component does not read and the X.509 library reads.
const others = { 'proxy-cert-info': '2b0601050507010e', 'netscape-cert-type': '6086480186f8420101', 'ip-addr-blocks': '2b06010505070107', 'autonomous-sys-num': '2b06010505070108' };

// Where a certificate stands, who signs the status list, its role, the result for a malformed value, and the status then.
const statusPurpose = ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45');
const places = { intermediate: ['upper', 'issuer', caRole, PATH, 'GOOD'], issuer: ['issuer', 'issuer', leafRole, PATH, 'INVALID'],
  status: ['status', 'external', leafRole, STATUS, 'INVALID'], 'trust-point': ['point', 'trust-point', caRole, STATUS, 'INVALID'] };
add('control', {}, VALID, 'GOOD');
add('status-control', {}, VALID, 'GOOD', 'external');
add('trust-point-control', {}, VALID, 'GOOD', 'trust-point');
add('larger-parameter-set-control', {}, VALID, 'GOOD', 'issuer', 'ML-DSA-87');
for (const [place, [entity, mode, role, expected, status]] of Object.entries(places)) {
  const leaf = role === leafRole, one = (id, list, ...results) => add(`${place}-${id}`, { roles: { [entity]: [...role, ...list] } }, ...results, mode);
  const usage = place === 'status' ? [statusPurpose] : [];
  for (const [name, [oid, { refused }]] of Object.entries(forms)) {
    const purpose = name === 'extended-key-usage' ? [] : usage;
    // The X.509 library accepts octets after a value in a CA, and ignores every value in a leaf.
    one(name, [...purpose, extension(oid, leaf ? refused.null : refused.trailing)], expected, status);
    if (leaf) one(name + '-critical', [...purpose, extension(oid, refused.null, true)], expected, status);
  }
  // Well-formed values in one certificate. nameConstraints has an effect only in a CA.
  const wellFormed = Object.entries(forms).filter(([name]) => (leaf || name !== 'name-constraints') && (name !== 'extended-key-usage' || !usage.length)).map(([, [oid, { accepted }]]) => extension(oid, accepted.plain));
  one('well-formed', [...usage, ...wellFormed], VALID, 'GOOD');
  one('malformed-and-critical-extension', [...usage, extension('551d0e', '0402abcd0500'), ext.example(true)], expected, status);
  // The library finds no CA when the value is malformed, so this leaf is refused by its own cA.
  if (leaf) add(`${place}-ca-and-malformed-netscape-cert-type`, { roles: { [entity]: [ext.basicConstraints(true), ext.digitalSignature, ...usage, extension(others['netscape-cert-type'], '0500')] } }, expected, status, mode);
}
const upper = (id, list, expected) => add('intermediate-' + id, { more: { upper: list } }, expected, 'GOOD');
const value = (name, form) => extension(forms[name][0], forms[name][1].refused[form] ?? forms[name][1].accepted[form]);
// An empty nameConstraints is well formed, so its result is that of a path constraint.
upper('name-constraints-empty', [value('name-constraints', 'emptySequence')], CONSTRAINT);
upper('authority-key-identifier-issuer-and-serial', [value('authority-key-identifier', 'issuerAndSerial')], VALID);
upper('authority-key-identifier-issuer-only', [value('authority-key-identifier', 'issuerOnly')], PATH);
upper('authority-key-identifier-serial-only', [value('authority-key-identifier', 'serialOnly')], PATH);
upper('crl-distribution-points-reasons-only', [value('crl-distribution-points', 'reasonsOnly')], PATH);
// The library calls no certificate with cA and a proxyCertInfo a CA, also when the value is well formed.
upper('proxy-cert-info-well-formed', [extension(others['proxy-cert-info'], '300c300a06082b06010505071501')], PATH);
add('second-intermediate-subject-key-identifier', { second: true, more: { top: [value('subject-key-identifier', 'trailing')] } }, PATH, 'GOOD');
add('larger-parameter-set-intermediate-subject-key-identifier', { more: { upper: [value('subject-key-identifier', 'trailing')] } }, PATH, 'GOOD', 'issuer', 'ML-DSA-87');
add('larger-parameter-set-issuer-subject-key-identifier', { more: { issuer: [value('subject-key-identifier', 'null')] } }, PATH, 'INVALID', 'issuer', 'ML-DSA-87');
for (const [name, oid] of Object.entries(others)) {
  upper(name, [extension(oid, '0500')], PATH);
  add('issuer-' + name, { more: { issuer: [extension(oid, '0500')] } }, VALID, 'GOOD');
}
// Only the library reads the certificate of the anchor. It finds no CA when one of the ten values is malformed, but does not see octets after a value.
const anchor = (id, changes, expected) => add('anchor-' + id, changes, expected, 'GOOD'), { basicConstraints } = ext;
for (const [name, oid] of [...Object.entries(forms).map(([name, [oid]]) => [name, oid]), ...Object.entries(others)]) anchor(name, { more: { root: [extension(oid, '0500')] } }, PATH);
anchor('subject-key-identifier-trailing', { more: { root: [value('subject-key-identifier', 'trailing')] } }, VALID);
anchor('subject-key-identifier-repeated', { more: { root: [value('subject-key-identifier', 'plain'), value('subject-key-identifier', 'plain')] } }, PATH);
anchor('subject-key-identifier-well-formed', { more: { root: [value('subject-key-identifier', 'plain')] } }, VALID);
anchor('without-key-usage', { roles: { root: [basicConstraints(true)] } }, VALID);
for (const [id, usage] of [['malformed', '0500'], ['without-bits', '03020000'], ['without-key-cert-sign', '03020102']]) anchor('key-usage-' + id, { roles: { root: [basicConstraints(true), extension('551d0f', usage, true)] } }, PATH);
anchor('basic-constraints-malformed', { roles: { root: [extension('551d13', '3005', true), ext.keyCertSign] } }, PATH);

// One document issuer certificate for each value. In a leaf the X.509 library ignores all of them.
const certificate = extensions => hex(suites['ML-DSA-65'].certificates({ roles: { issuer: [...leafRole, ...extensions] } }).issuer);
const values = Object.entries(forms).flatMap(([name, [oid, sides]]) => Object.entries(sides).flatMap(([side, list]) => Object.entries(list).map(([form, content]) =>
  ({ extension: name, form, value: content, wellFormed: side === 'accepted', certificate: certificate([extension(oid, content)]) }))));

writeFileSync(new URL('../vectors/pqc-extension-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-extension-forms',
  scope: 'Synthetic ML-DSA certificate paths with well-formed and malformed values of certificate extensions; every signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), stateTime: at, knowledgeTime: at, documentKeyMode: 'INDEPENDENT_PQ' },
  parameterSets: Object.fromEntries(Object.entries(suites).map(([name, { base }]) => [name, base])), cases, values,
}, null, 2) + '\n');
