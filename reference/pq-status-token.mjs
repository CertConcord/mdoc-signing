import { verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';

const MAX_TOKEN_CHARS = 2 * 1024 * 1024;
const MAX_LIST_BYTES = 1024 * 1024;
const decision = (status, algorithm) => ({
  status,
  overall: { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID',
    STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE' }[status],
  ...(algorithm ? { algorithm } : {}),
});
const insist = condition => { if (!condition) throw new Error('Invalid selected status token'); };
const safeTime = value => Number.isSafeInteger(value) && value >= 0;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function base64url(value) {
  insist(typeof value === 'string' && /^[A-Za-z0-9_-]*$/.test(value));
  const bytes = Buffer.from(value, 'base64url');
  insist(bytes.toString('base64url') === value);
  return bytes;
}

// JSON.parse keeps the last duplicate member. A signed token must not let one
// participant interpret a different member from the one selected here.
function uniqueJson(bytes) {
  const source = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  let at = 0;
  const space = () => { while (/[\t\n\r ]/.test(source[at] ?? '')) at++; };
  function string() {
    insist(source[at] === '"');
    const start = at++;
    while (at < source.length) {
      const c = source[at++];
      if (c === '"') return JSON.parse(source.slice(start, at));
      if (c === '\\') {
        insist(at < source.length);
        const escape = source[at++];
        insist('"\\/bfnrtu'.includes(escape));
        if (escape === 'u') {
          insist(/^[0-9a-fA-F]{4}$/.test(source.slice(at, at + 4)));
          at += 4;
        }
      } else insist(c.charCodeAt(0) >= 0x20);
    }
    throw new Error('Unterminated JSON string');
  }
  function value(depth) {
    insist(depth < 32);
    space();
    if (source[at] === '{') {
      at++;
      const result = Object.create(null), seen = new Set();
      space();
      if (source[at] === '}') { at++; return result; }
      while (true) {
        space();
        const key = string();
        insist(!seen.has(key));
        seen.add(key);
        space(); insist(source[at++] === ':');
        result[key] = value(depth + 1);
        space();
        const separator = source[at++];
        if (separator === '}') return result;
        insist(separator === ',');
      }
    }
    if (source[at] === '[') {
      at++;
      const result = [];
      space();
      if (source[at] === ']') { at++; return result; }
      while (true) {
        result.push(value(depth + 1));
        space();
        const separator = source[at++];
        if (separator === ']') return result;
        insist(separator === ',');
      }
    }
    if (source[at] === '"') return string();
    const literal = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(source.slice(at));
    insist(literal);
    at += literal[0].length;
    return JSON.parse(literal[0]);
  }
  const result = value(0);
  space();
  insist(at === source.length);
  return result;
}

// This synchronous single-token verifier selects mathematics and historical
// coverage. Its caller selects the URI, credential and admitted issuer key.
export function verifyPqStatusToken(request, { selectedURI, selectedAudience } = {}) {
  try {
    const { evidence, reference, certificate, stateTime, knowledgeTime, statusAlgorithm } = request;
    if (evidence === undefined || evidence === null) return decision('MISSING');
    insist(typeof evidence === 'string' && evidence.length <= MAX_TOKEN_CHARS);
    insist(object(reference));
    const referenceURI = reference.uri, index = reference.idx;
    insist(typeof referenceURI === 'string' && referenceURI === selectedURI &&
      Number.isSafeInteger(index) && index >= 0);
    const uri = new URL(selectedURI);
    insist(uri.protocol === 'https:' && !uri.username && !uri.password &&
      !uri.hash && uri.href === selectedURI);
    insist(safeTime(stateTime) && safeTime(knowledgeTime) && stateTime <= knowledgeTime &&
      statusAlgorithm === 'ML-DSA-65' && isNativeBuffer(certificate));
    const certificateView = intrinsicUint8View(certificate);
    insist(certificateView.byteLength <= 8 * 1024 * 1024);
    const parts = evidence.split('.');
    insist(parts.length === 3);
    const header = uniqueJson(base64url(parts[0]));
    insist(object(header) && header.alg === 'ML-DSA-65' &&
      header.typ === 'statuslist+jwt' && !Object.hasOwn(header, 'crit') &&
      !Object.hasOwn(header, 'b64'));
    const signature = base64url(parts[2]);
    insist(signature.length === 3309);
    const key = new X509Certificate(nativeUint8Copy(certificateView)).publicKey;
    insist(key.asymmetricKeyType === 'ml-dsa-65' &&
      verify(null, Buffer.from(parts[0] + '.' + parts[1]), key, signature));
    const claims = uniqueJson(base64url(parts[1]));
    insist(object(claims) && claims.iss === selectedURI && claims.sub === selectedURI &&
      safeTime(claims.iat) && safeTime(claims.exp) && claims.exp > claims.iat &&
      claims.exp - claims.iat <= 300 && claims.iat <= knowledgeTime &&
      safeTime(claims.ttl) && claims.ttl > 0 && claims.ttl <= 300);
    if (Object.hasOwn(claims, 'aud')) {
      const audience = claims.aud;
      insist(typeof selectedAudience === 'string' && selectedAudience.length > 0 &&
        (typeof audience === 'string' ? audience === selectedAudience :
          Array.isArray(audience) && audience.length > 0 &&
          audience.every(value => typeof value === 'string') &&
          audience.includes(selectedAudience)));
    }
    if (Object.hasOwn(claims, 'nbf'))
      insist(safeTime(claims.nbf) && claims.nbf <= knowledgeTime);
    if (knowledgeTime >= claims.exp || knowledgeTime - claims.iat >= claims.ttl)
      return decision('STALE');
    insist(object(claims.status_list) && claims.status_list.bits === 1);
    const list = inflateSync(base64url(claims.status_list.lst),
      { maxOutputLength: MAX_LIST_BYTES });
    insist(index < list.length * 8);
    if (stateTime < claims.iat || stateTime >= claims.exp) return decision('UNKNOWN');
    return decision(list[index >> 3] & (1 << (index & 7)) ?
      'REVOKED' : 'GOOD', 'ML-DSA-65');
  } catch { return decision('INVALID'); }
}
