// Check the native fixture with a wasm-bindgen --target nodejs artifact.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const wasm = (await import(pathToFileURL(resolve(process.argv[2])))).default;
const fixture = JSON.parse(await readFile(new URL('./fixtures/version-3.json', import.meta.url)));
const data = (field) => Buffer.from(fixture[field], 'hex');
const context = [fixture.network, fixture.genesis, data('anchor')];
const formal = JSON.parse(await readFile(new URL('./fixtures/formal-anchor-v3.json', import.meta.url)));
const formalKey = Buffer.from(formal.anchor_public_key, 'hex');
assert.equal(createHash('sha256').update(formalKey).digest('hex'), formal.anchor_id);
const verifyEmpty = (network, genesis, key) => wasm.directory_verify_page(network, genesis, key, Buffer.alloc(0));
assert.throws(() => verifyEmpty(formal.network_id, formal.genesis_id, formalKey), /DIRECTORY_INVALID_ENCODING/);
assert.throws(() => verifyEmpty(formal.network_id, formal.genesis_id, data('anchor')), /DIRECTORY_UNTRUSTED_ANCHOR/);
assert.throws(() => verifyEmpty(formal.network_id, fixture.genesis, formalKey), /DIRECTORY_WRONG_CHAIN/);
assert.throws(() => verifyEmpty(fixture.network, formal.genesis_id, formalKey), /DIRECTORY_WRONG_CHAIN/);
const registration = data('registration');
assert.equal(createHash('sha256').update(registration).digest('hex'), fixture.work_digest);

assert.deepEqual(
  Buffer.from(wasm.directory_registration(
    fixture.network, fixture.genesis, fixture.address, 43_200n, registration.subarray(80, 112),
  )).subarray(0, -8),
  registration.subarray(0, -8),
);
assert.equal(wasm.directory_find_work(registration, BigInt(fixture.work), 1), BigInt(fixture.work));
assert.equal(
  wasm.directory_verify_record(...context, data('record'), fixture.short),
  fixture.address,
);
assert.throws(() => wasm.directory_verify_record(
  'ff'.repeat(32), fixture.genesis, data('anchor'), data('record'), fixture.short,
));
assert.throws(() => wasm.directory_verify_record(
  fixture.network, 'ff'.repeat(32), data('anchor'), data('record'), fixture.short,
));
const page = data('page');
wasm.directory_verify_page(...context, page);
const index = JSON.parse(wasm.directory_page_index(...context, page));
assert.deepEqual(index.head, {sequence: 1, record_id: fixture.record_id});
assert.deepEqual(index.through, index.head);
const [{offset, length, fingerprint}] = index.records;
assert.deepEqual(page.subarray(offset, offset + length), data('record'));
assert.equal(fingerprint, fixture.fingerprint);
assert.throws(() => wasm.directory_verify_page(...context, Buffer.concat([page, Buffer.of(0)])));
wasm.directory_verify_evidence(...context, data('evidence'));
const changed = data('record');
changed[changed.length - 1] ^= 1;
assert.throws(() => wasm.directory_verify_record(...context, changed, fixture.short));
assert.throws(() => wasm.directory_verify_record(...context, data('record'), fixture.short.toUpperCase()));
console.log('Directory v3 WASM fixture verified.');
