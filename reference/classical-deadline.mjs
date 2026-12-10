import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { requireThat } from './errors.mjs';
import { nativeUint8Copy } from './native-bytes.mjs';

// Names shared with the Framework S2 per-algorithm deadline contract. Keep them here so
// a later S2 rename changes one place.
export const CLASSICAL_DEADLINE_OPTION = 'classicalDeadline';
export const CLASSICAL_COVERAGE_OPTION = 'classicalCoverage';
// 2027-03-15T00:00:00Z, the default P-256/ES256 deadline in seconds.
export const CLASSICAL_DEADLINE_DEFAULT = 1805068800;
export const CLASSICAL_DEADLINE_INVALID = 'MDOC_CLASSICAL_DEADLINE';
// No proof of existence before the deadline: missing, late or unbound coverage.
export const CLASSICAL_DEADLINE_NO_POE = 'MDOC_CLASSICAL_DEADLINE_NO_POE';
export const CLASSICAL_SIGNATURE_HASH = 'sha512';

const instant = value => Number.isSafeInteger(value) && value >= 0;

export function selectClassicalDeadline(value) {
  if (value === undefined) return CLASSICAL_DEADLINE_DEFAULT;
  requireThat(instant(value), CLASSICAL_DEADLINE_INVALID);
  return value;
}

function coverageResult(callback, input) {
  try {
    const value = callback(input);
    if (value === null || typeof value !== 'object' || typeof value.then === 'function') return undefined;
    const { signatureHash, coverUpperBound } = value;
    if (!types.isUint8Array(signatureHash) || !instant(coverUpperBound)) return undefined;
    return { signatureHash: nativeUint8Copy(signatureHash), coverUpperBound };
  } catch { return undefined; }
}

// A classical signature at or after its deadline counts only when the caller proves a
// post-quantum layer over these exact signature bytes, bound strictly before the deadline.
// Coverage that is absent, malformed, late or bound to other bytes proves nothing, so the
// result is INDETERMINATE rather than a forgery finding.
export function requireClassicalCoverage({ deadline, coverage, at, algorithm, role, signature }) {
  const selected = selectClassicalDeadline(deadline);
  if (at < selected) return undefined;
  const signatureHash = createHash(CLASSICAL_SIGNATURE_HASH).update(signature).digest();
  const result = typeof coverage === 'function' ? coverageResult(coverage,
    { algorithm, role, signatureHash: Buffer.from(signatureHash), deadline: selected }) : undefined;
  requireThat(result !== undefined && result.signatureHash.equals(signatureHash) &&
    result.coverUpperBound < selected, CLASSICAL_DEADLINE_NO_POE, 'INDETERMINATE');
  return { role, algorithm, deadline: selected, coverUpperBound: result.coverUpperBound, signatureHash };
}
