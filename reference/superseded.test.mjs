import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

// superseded.json lists the expectations of saved vectors that a later change replaced. The vectors themselves stay as they were.
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const text = read('superseded.json'), { format, entries, ...others } = JSON.parse(text);
// The value that a JSON Pointer (RFC 6901) names.
const at = (value, pointer) => pointer.split('/').slice(1).map(name => name.replace(/~1/g, '/').replace(/~0/g, '~'))
  .reduce((part, name) => Object.hasOwn(part ?? {}, name) ? part[name] : undefined, value);

test('superseded results: the form of the file', () => {
  assert.equal(format, 'superseded-index-1');
  assert.deepEqual(others, {});
  assert.equal(text, JSON.stringify({ format, entries }, null, 2) + '\n');
  const keys = entries.map(({ file, array, id }) => [file, array, id].join('\0'));
  assert.deepEqual(keys, [...new Set(keys)].sort());
  for (const entry of entries) {
    assert.deepEqual(Object.keys(entry), ['file', 'array', 'id', 'earlier', 'now', 'since', 'heldBy']);
    assert(Object.keys(entry.now).length > 0);
    for (const member of Object.keys(entry.now)) if (Object.hasOwn(entry.earlier, member)) assert.notDeepEqual(entry.now[member], entry.earlier[member]);
  }
});
test('superseded results: each entry names one saved case, its saved expectation and the change', () => {
  const headings = read('CHANGES.md').split('\n').filter(line => line.startsWith('## '));
  for (const { file, array, id, earlier, now, since, heldBy } of entries) {
    assert(array.startsWith('/'), array);
    const list = at(JSON.parse(read(file)), array);
    assert(Array.isArray(list), `${file}: ${array}`);
    const found = list.filter(value => value?.id === id);
    assert.equal(found.length, 1, id);
    for (const [member, value] of Object.entries(earlier)) {
      assert(Object.hasOwn(found[0], member), `${id}: ${member}`);
      assert.deepEqual(found[0][member], value, id);
    }
    // A member that only the present result has is new: the saved case does not hold it.
    for (const member of Object.keys(now)) assert.equal(Object.hasOwn(found[0], member), Object.hasOwn(earlier, member), `${id}: ${member}`);
    assert.equal(headings.filter(line => line === '## ' + since).length, 1, since);
    if (heldBy !== null) assert(existsSync(new URL('../' + heldBy, import.meta.url)), heldBy);
  }
});
test('superseded results: the list that an earlier vector file keeps says the same', () => {
  const { superseded } = JSON.parse(read('vectors/pqc-certificate-encoding.json'));
  assert.equal(superseded.length, 4);
  for (const { vector, id, member, earlier, result } of superseded) {
    const entry = entries.find(value => value.file === vector && value.array === '/cases' && value.id === id);
    assert.deepEqual([entry?.earlier[member], entry?.now[member]], [earlier, result], id);
  }
});
