import { createHash } from 'node:crypto';
import { requireThat } from './errors.mjs';

// Names shared with the Framework S2 per-algorithm deadline contract. Keep them here so
// a later S2 rename changes one place.
export const CLASSICAL_DEADLINES_OPTION = 'classicalDeadlines';
export const CLASSICAL_COVERAGE_OPTION = 'classicalCoverage';
export const CLASSICAL_ALGORITHMS = Object.freeze(['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa']);
// 2027-03-15T00:00:00Z in Unix seconds, the default for every classical algorithm.
export const CLASSICAL_DEADLINE_DEFAULT = 1805068800;
// Configuration error: classicalDeadlines is not a plain object, names an unknown
// algorithm, or holds a value that is not a nonnegative safe integer.
export const CLASSICAL_DEADLINE_INVALID = 'MDOC_CLASSICAL_DEADLINE';
// No proof of existence before the deadline: missing or late coverage.
export const CLASSICAL_DEADLINE_NO_POE = 'MDOC_CLASSICAL_DEADLINE_NO_POE';

const instant = value => Number.isSafeInteger(value) && value >= 0;

// Returns a frozen snapshot with one deadline per classical algorithm.
export function selectClassicalDeadlines(value) {
  const selected = Object.create(null);
  for (const algorithm of CLASSICAL_ALGORITHMS) selected[algorithm] = CLASSICAL_DEADLINE_DEFAULT;
  if (value === undefined) return Object.freeze(selected);
  let valid = false;
  try {
    const prototype = value !== null && typeof value === 'object' ? Object.getPrototypeOf(value) : undefined;
    if (prototype === Object.prototype || prototype === null) {
      valid = Reflect.ownKeys(value).every(key => {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (typeof key !== 'string' || !CLASSICAL_ALGORITHMS.includes(key) || !descriptor.enumerable ||
          !Object.hasOwn(descriptor, 'value') || !instant(descriptor.value)) return false;
        selected[key] = descriptor.value;
        return true;
      });
    }
  } catch { valid = false; }
  requireThat(valid, CLASSICAL_DEADLINE_INVALID);
  return Object.freeze(selected);
}

function coverUpperBound(callback, input) {
  try {
    const value = callback(input);
    if (value === null || typeof value !== 'object' || typeof value.then === 'function') return undefined;
    const bound = value.coverUpperBound;
    return instant(bound) ? bound : undefined;
  } catch { return undefined; }
}

// A classical signature at or after its algorithm's deadline counts only when the caller
// proves a post-quantum layer over these exact signature bytes, bound strictly before the
// deadline. Missing, malformed or late coverage proves nothing, so the result is
// INDETERMINATE rather than a forgery finding.
export function requireClassicalCoverage({ deadlines, coverage, at, algorithm, role, signature }) {
  const deadline = selectClassicalDeadlines(deadlines)[algorithm];
  if (at < deadline) return undefined;
  const signatureHash = createHash('sha256').update(signature).digest('hex');
  const bound = typeof coverage === 'function' ?
    coverUpperBound(coverage, { algorithm, role, signatureHash, deadline }) : undefined;
  requireThat(bound !== undefined && bound < deadline, CLASSICAL_DEADLINE_NO_POE, 'INDETERMINATE');
  return { role, algorithm, deadline, coverUpperBound: bound, signatureHash };
}
