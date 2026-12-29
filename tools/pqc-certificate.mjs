import { createPublicKey, sign, X509Certificate } from 'node:crypto';

// Synthetic RFC 9881 certificate fixtures. This small DER writer is used only
// by vector builders; application certificate validation remains external.
const length = size => size < 128 ? Buffer.from([size]) : (() => {
  const bytes = [];
  for (let value = size; value; value = Math.floor(value / 256)) bytes.unshift(value & 255);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
})();
const tlv = (tag, value) => Buffer.concat([Buffer.from([tag].flat()), length(value.length), value]);
const seq = (...values) => tlv(0x30, Buffer.concat(values));
const set = (...values) => tlv(0x31, Buffer.concat(values));
const octet = value => tlv(0x04, value);
const bitString = (value, unused = 0) => tlv(0x03, Buffer.concat([Buffer.from([unused]), value]));
const utf8 = value => tlv(0x0c, Buffer.from(value, 'utf8'));
const bool = value => tlv(0x01, Buffer.from([value ? 0xff : 0]));
const integer = value => {
  const bytes = [];
  for (let number = value; number; number = Math.floor(number / 256)) bytes.unshift(number & 255);
  if (!bytes.length || bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
};
const oid = dotted => {
  const arcs = dotted.split('.').map(Number);
  const encodeArc = value => {
    const bytes = [value & 127];
    for (let n = Math.floor(value / 128); n; n = Math.floor(n / 128)) bytes.unshift((n & 127) | 0x80);
    return bytes;
  };
  return tlv(0x06, Buffer.from([...encodeArc(arcs[0] * 40 + arcs[1]), ...arcs.slice(2).flatMap(encodeArc)]));
};
// The DER of a Name. Each argument is the list of commonName values of one RelativeDistinguishedName; a value is text or DER.
export const distinguishedName = (...parts) => seq(...parts.map(values =>
  set(...values.map(value => seq(oid('2.5.4.3'), Buffer.isBuffer(value) ? value : utf8(value))))));
const name = value => Buffer.isBuffer(value) ? value : distinguishedName([value]);
const generalized = seconds => tlv(0x18, Buffer.from(new Date(seconds * 1000).toISOString().replace(/[-:T]|\.000/g, '')));
const utc = seconds => {
  const date = new Date(seconds * 1000).toISOString();
  return tlv(0x17, Buffer.from(date.slice(2, 4) + date.slice(5, 7) + date.slice(8, 10) +
    date.slice(11, 13) + date.slice(14, 16) + date.slice(17, 19) + 'Z'));
};
// A default value is omitted in DER. For certificates that are not DER, 'FALSE' writes it and a number is the octet of the value.
const flag = value => typeof value === 'number' ? [tlv(0x01, Buffer.from([value]))] : value ? [bool(value !== 'FALSE')] : [];
const extension = (id, value, critical = true) => seq(oid(id), ...flag(critical), octet(value));
// The DER of an AlgorithmIdentifier. `parameters` is DER too, so that a value that RFC 9881 does not permit can be written.
export const algorithmIdentifier = (id, parameters = Buffer.alloc(0)) => seq(oid(id), parameters);
// The DER of a SubjectPublicKeyInfo, for keys that the runtime cannot make. `key` is the content of the BIT STRING.
export const subjectPublicKeyInfo = (algorithm, key) => seq(algorithm, bitString(key));
const signatureOids = { 'ml-dsa-65': '2.16.840.1.101.3.4.3.18', 'ml-dsa-87': '2.16.840.1.101.3.4.3.19' };

const keyUsageBit = bit => bitString(Buffer.from([0x80 >> bit]), 7 - bit);
// Bit numbers from RFC 5280 section 4.2.1.3. DER drops trailing zero bits of a named bit list.
const keyUsageBits = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment',
  'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];
const uriPoint = seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from('http://ca.example/list.crl'))))));
const accessMethodOids = { ocsp: '1.3.6.1.5.5.7.48.1', caIssuers: '1.3.6.1.5.5.7.48.2' };
export const certificateExtension = {
  basicConstraints: (ca, pathLength, critical) => extension('2.5.29.19',
    seq(...flag(ca), ...(pathLength === undefined ? [] : [integer(pathLength)])), critical),
  digitalSignature: extension('2.5.29.15', keyUsageBit(0)),
  keyEncipherment: extension('2.5.29.15', keyUsageBit(2)),
  keyCertSign: extension('2.5.29.15', keyUsageBit(5)),
  keyUsage: (names, critical = true) => {
    const bits = names.map(name => keyUsageBits.indexOf(name)), last = Math.max(...bits);
    if (bits.includes(-1)) throw new Error('Unknown keyUsage bit name');
    const value = Buffer.alloc((last >> 3) + 1);
    for (const bit of bits) value[bit >> 3] |= 0x80 >> (bit & 7);
    return extension('2.5.29.15', bitString(value, 7 - (last & 7)), critical);
  },
  // Any BIT STRING content, for keyUsage values that are not DER.
  keyUsageOctets: (unused, ...octets) => extension('2.5.29.15', bitString(Buffer.from(octets), unused)),
  extendedKeyUsage: (id, critical) => extension('2.5.29.37', seq(oid(id)), critical),
  permittedDNS: domain => extension('2.5.29.30',
    seq(tlv(0xa0, seq(tlv(0x82, Buffer.from(domain)))))),
  // RFC 9608 section 2. `value` is the content of extnValue, so that a value other than NULL can be written.
  noRevAvail: (value, critical = false) => extension('2.5.29.56', value, critical),
  crlDistributionPoints: (critical = false) => extension('2.5.29.31', uriPoint, critical),
  freshestCRL: (critical = false) => extension('2.5.29.46', uriPoint, critical),
  // Without methods the value has an AccessDescription that is not a SEQUENCE.
  authorityInfoAccess: methods => extension('1.3.6.1.5.5.7.1.1', methods ? seq(...methods.map(method =>
    seq(oid(accessMethodOids[method]), tlv(0x86, Buffer.from('http://ca.example/' + method))))) : seq(bool(true)), false),
  subjectAltName: critical => extension('2.5.29.17', seq(tlv(0x86, Buffer.from('http://subject.example/'))), critical),
  // ITU-T X.660 reserves the 2.999 arc for examples, so no verifier recognizes this extension.
  example: critical => extension('2.999.1', tlv(0x05, Buffer.alloc(0)), critical),
};

// `signedAlgorithm`, `outerAlgorithm` and `keyAlgorithm` replace one AlgorithmIdentifier each; the signature stays that of the signer key.
// `subjectKeyInfo` replaces the DER of the subject key.
// `subject` and `issuer` are text for one commonName, or the DER of a Name. `serial` is a number or the octets of the INTEGER.
// `uniqueIdentifiers` is the DER of the fields before the extensions, and `generalizedTime` selects the encoding of both times.
// `version` is the content of the version field, or null for no field. An empty `extensions` array gives no extensions field.
export function syntheticPqcCertificate({ subjectKey, signerKey, subject, issuer, serial, at, ca, version = integer(2),
  extendedKeyUsage = '1.0.18013.5.1.2', extensions: selectedExtensions, extensionsTag = 0xa3, signedAlgorithm, outerAlgorithm, keyAlgorithm, subjectKeyInfo,
  uniqueIdentifiers = Buffer.alloc(0), generalizedTime = false }) {
  const signerOid = signatureOids[signerKey.asymmetricKeyType];
  // A classical subject key is for certificates that a verifier or an issuer refuses. The signer is always ML-DSA.
  if (!signerOid || !['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ec', 'rsa', 'ed25519'].includes(subjectKey.asymmetricKeyType))
    throw new Error('Synthetic certificate requires a known subject key and an ML-DSA-65 or ML-DSA-87 signer');
  if (keyAlgorithm && !subjectKey.asymmetricKeyType.startsWith('ml-dsa-')) throw new Error('keyAlgorithm requires an ML-DSA subject key');
  const signatureAlgorithm = seq(oid(signerOid));
  const extensions = selectedExtensions ?? [
    extension('2.5.29.19', ca ? seq(bool(true)) : seq()),
    extension('2.5.29.15', ca ? bitString(Buffer.from([0x06]), 1) : bitString(Buffer.from([0x80]), 7)),
  ];
  if (!selectedExtensions && !ca) extensions.push(extension('2.5.29.37', seq(oid(extendedKeyUsage))));
  const spki = subjectKeyInfo ?? subjectKey.export({ type: 'spki', format: 'der' });
  // Both SEQUENCE heads of a SubjectPublicKeyInfo with an ML-DSA key have a fixed size: 4 octets, then the 13 octets of the algorithm.
  const key = keyAlgorithm ? seq(keyAlgorithm, spki.subarray(17)) : spki;
  const time = generalizedTime ? generalized : utc;
  const tbs = seq(...(version === null ? [] : [tlv(0xa0, version)]), Buffer.isBuffer(serial) ? tlv(0x02, serial) : integer(serial), signedAlgorithm ?? signatureAlgorithm, name(issuer),
    seq(time(at - 60), time(at + 86400)), name(subject),
    key, uniqueIdentifiers,
    ...(extensions.length ? [tlv(extensionsTag, seq(...extensions))] : []));
  const der = seq(tbs, outerAlgorithm ?? signatureAlgorithm, bitString(sign(null, tbs, signerKey)));
  if (signedAlgorithm || outerAlgorithm || keyAlgorithm) return der;
  const certificate = new X509Certificate(der);
  if (!certificate.verify(createPublicKey(signerKey)))
    throw new Error('Synthetic certificate self-check failed');
  return der;
}
