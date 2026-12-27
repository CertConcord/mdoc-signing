import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { prepareDocumentSignature, prepareIssuerSigned, verifyDocumentSignature, verifyIssuerSigned } from './base.mjs';
import { encode } from './cbor.mjs';

// A signer outside the process must not sign what the verifier refuses for its size. The inputs are up to 8 MiB
// long, so they are made here and not stored.
const { base, profiles } = JSON.parse(readFileSync(new URL('../vectors/pqc-issuer-preparation.json', import.meta.url)));
const LIMIT = 8 * 1024 * 1024, SIGNATURE = { 'ml-dsa-65': 3309, 'ml-dsa-87': 4627 };
const spki = key => key.export({ type: 'spki', format: 'der' });
const refused = code => ({ code, overall: 'INVALID' });

function issuerFor(type) {
  const issuer = generateKeyPairSync(type);
  const [saved, profile] = Object.values(profiles).flatMap(profile => Object.values(profile.certificates)
    .map(value => [Buffer.from(value, 'hex'), profile])).find(([value]) => {
    const certificate = new X509Certificate(value);
    return !certificate.ca && certificate.publicKey.asymmetricKeyType === type;
  });
  // Issuance without certificateChain does not check the signature of the certificate, so another key fits.
  spki(issuer.publicKey).copy(saved, saved.indexOf(spki(new X509Certificate(saved).publicKey)));
  return { issuer, certificate: saved, holderJWK: profile.holderJWK };
}
for (const [type, length] of Object.entries(SIGNATURE)) {
  const { issuer, certificate, holderJWK } = issuerFor(type), { signed, validFrom, validUntil } = base;
  const prepare = size => prepareIssuerSigned({ certificate, holderJWK, signed, validFrom, validUntil,
    namespaces: { 'org.example': { value: Buffer.alloc(size) } } });
  const finish = ({ tbs, finish }) => finish(sign(null, tbs, issuer.privateKey));
  test(`issuer preparation, ${type}: the size limit counts the signature`, () => {
    const more = finish(prepare(LIMIT / 2)).length - LIMIT / 2, prepareTotal = total => prepare(total - more);
    const credential = finish(prepareTotal(LIMIT));
    assert.equal(credential.length, LIMIT);
    assert(verifyIssuerSigned(credential, { certificate, issuerKey: issuer.publicKey, at: validFrom }));
    // An empty signature takes one octet, and the length of a real one is written in two more octets.
    for (const excess of [1, length + 2, length + 3])
      assert.throws(() => prepareTotal(LIMIT + excess), refused('CBOR_SIZE'), String(excess));
  });

  const documentKey = generateKeyPairSync(type), document = Buffer.from('document');
  for (const documentPayload of [undefined, 'HASH_ENVELOPE']) {
    const optionsOf = requiredProtectedHeaders => ({ credential: Buffer.from('credential'), publicKey: documentKey.publicKey,
      documentPayload, requiredProtectedHeaders });
    const signature = headers => {
      const { tbs, finish } = prepareDocumentSignature(document, { ...optionsOf(headers), credentialCheck: 'NOT_CHECKED' });
      return finish(sign(null, tbs, documentKey.privateKey));
    };
    const form = documentPayload ?? 'detached';
    test(`document preparation, ${type}, ${form}: the size limit counts the signature`, () => {
      const headers = size => new Map([[1000, Buffer.alloc(size)]]);
      const more = signature(headers(LIMIT / 2)).length - LIMIT / 2, value = signature(headers(LIMIT - more));
      assert.equal(value.length, LIMIT);
      assert(verifyDocumentSignature(value, document, optionsOf(headers(LIMIT - more))));
      // With the second size the required headers alone take 8 MiB.
      const alone = LIMIT - (encode(headers(LIMIT / 2)).length - LIMIT / 2);
      for (const size of [LIMIT - more + 1, alone])
        assert.throws(() => prepareDocumentSignature(document, optionsOf(headers(size))), refused('CBOR_SIZE'), String(size));
    });
    test(`document preparation, ${type}, ${form}: the item limit counts each label twice`, () => {
      const headers = count => new Map(Array.from({ length: count }, (_, i) => [1000 + i, null]));
      const most = documentPayload ? 33329 : 33330;
      assert(verifyDocumentSignature(signature(headers(most)), document, optionsOf(headers(most))));
      for (const [count, code] of [[most + 1, 'CBOR_LIMIT'], [49999, 'CBOR_ITEM_BUDGET']])
        assert.throws(() => prepareDocumentSignature(document, optionsOf(headers(count))), refused(code), String(count));
    });
  }
}
