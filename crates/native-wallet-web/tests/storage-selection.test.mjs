import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const source = await readFile(new URL('../web/sdk/storage.js', import.meta.url));
const {
  selectedWallet,
  savedWalletLabel,
  autoLockMinutes,
  normalizeAutoLockMinutes,
  DEFAULT_AUTO_LOCK_MINUTES,
} = await import('data:text/javascript;base64,' + source.toString('base64'));

test('optional selection storage cannot prevent encrypted wallet access', async () => {
  Object.defineProperty(globalThis, 'indexedDB', {configurable: true, get() {
    throw new Error('Synthetic browser storage restriction.');
  }});
  try {
    assert.equal(await selectedWallet(), '');
    assert.equal(await selectedWallet('local-record'), 'local-record');
    assert.equal(await autoLockMinutes(), DEFAULT_AUTO_LOCK_MINUTES);
    assert.equal(await autoLockMinutes(60), 60);
    assert.equal(await autoLockMinutes(0), 0);
    assert.equal(await autoLockMinutes(999), DEFAULT_AUTO_LOCK_MINUTES);
  } finally { delete globalThis.indexedDB; }
});

test('auto-lock timeout normalizes only supported durations', () => {
  assert.equal(DEFAULT_AUTO_LOCK_MINUTES, 30);
  for (const valid of [0, 5, 15, 30, 60, 240]) {
    assert.equal(normalizeAutoLockMinutes(valid), valid);
    assert.equal(normalizeAutoLockMinutes(String(valid)), valid);
  }
  for (const invalid of [undefined, null, '', ' ', false, true, -5, 10, 999, '60m', Number.NaN]) {
    assert.equal(normalizeAutoLockMinutes(invalid), DEFAULT_AUTO_LOCK_MINUTES);
  }
});

test('record labels remain stable when the storage order changes', () => {
  const a = {id: '11111111-1111-4111-8111-111111111111', account: 0};
  const b = {id: 'eeeeeeee-1111-4111-8111-111111111111', account: 0};
  assert.notEqual(savedWalletLabel(a), savedWalletLabel(b));
  assert.deepEqual([b, a].map(savedWalletLabel).reverse(), [a, b].map(savedWalletLabel));
  assert.equal(savedWalletLabel(a), savedWalletLabel({...a, name: 'Private wallet name'}));
});
