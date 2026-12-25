// Offline: every upstream answer comes from fixture.json. No network access.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
import worker from '../worker.mjs';

const fixture = JSON.parse(await readFile(new URL('./fixture.json', import.meta.url), 'utf8'));
const receipt = Buffer.from(fixture.receipt_base64, 'base64');
const {snapshot, stats, expected, supply} = fixture;
const block = snapshot.blocks.find(row => row.height === expected.height);
const reply = (value, status = 200) => Response.json(value, {status, headers: {'Last-Modified': new Date().toUTCString()}});

function batch(bytes) {
  const out = Buffer.alloc(191 + bytes.length);
  out.write('SWE2WRB1'); out.writeBigUInt64LE(BigInt(block.height), 177); out.writeUInt16LE(1, 185); out.writeUInt32LE(bytes.length, 187);
  bytes.copy(out, 191);
  return out;
}

function setup({fault, limited = false} = {}) {
  const calls = [], stored = new Map();
  globalThis.caches = {default: {
    match: async request => stored.get(request.url)?.clone(),
    put: async (request, response) => { stored.set(request.url, response); },
  }};
  globalThis.fetch = async input => {
    const url = new URL(input); calls.push(url.href);
    if (url.hostname === 'data.example') {
      if (fault === 'data') return new Response('', {status: 502});
      if (url.pathname.endsWith('/explorer')) {
        const value = structuredClone(snapshot);
        if (fault === 'fork') value.checkpoint.hash = 'ab'.repeat(32);
        return reply(value);
      }
      return reply(stats);
    }
    if (fault === 'wallets' || fault === 'first' && url.hostname === 'wallet-1.example') return new Response('', {status: 502});
    if (url.pathname.endsWith('/head')) return reply({network: snapshot.network, genesis: snapshot.genesis, height: snapshot.height, tip: snapshot.tip});
    const bytes = Buffer.from(receipt);
    if (fault === 'tamper') bytes[5000] ^= 1;
    return new Response(batch(bytes));
  };
  const limiter = {limit: async () => ({success: !limited})};
  const env = {EXPLORER_ORIGIN: 'https://data.example', WALLET_SERVICES: 'https://wallet-1.example,https://wallet-2.example',
    SITE_HOSTS: 'explorer.example', EXPLORER_READ: limiter, RECEIPT_READ: limiter};
  const get = async (path, options, host = 'explorer.example') => {
    const waiting = [];
    const response = await worker.fetch(new Request(`https://${host}/chain/testnet/v1/${path}`, options), env, {waitUntil: work => waiting.push(work)});
    await Promise.all(waiting);
    return response;
  };
  return {calls, env, get};
}

test('lists the transaction IDs of a block after opening its receipt', async () => {
  const {calls, get} = setup();
  const response = await get('transactions?height=' + block.height), value = await response.json();
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('access-control-allow-origin'), '*');
  for (const key of ['hash', 'parent_hash', 'timestamp', 'confirmations', 'final', 'checkpoint_height', 'slots_including_padding', 'transaction_ids']) {
    assert.deepEqual(value[key], expected[key], key);
  }
  const before = calls.length;
  assert.equal((await get('transactions?height=' + block.height)).status, 200);
  assert.equal(calls.slice(before).some(url => url.includes('wallet-')), false);
});

test('final needs a checkpoint on the reported chain', async () => {
  const {get} = setup({fault: 'fork'});
  const value = await (await get('transactions?height=' + block.height)).json();
  assert.equal(value.final, false);
  assert.equal(value.checkpoint_height, null);
});

test('supply excludes fund records and subtracts burns exactly', async () => {
  const {get} = setup();
  const value = await (await get('supply')).json();
  for (const key of ['issued', 'burned', 'total', 'holder_pool', 'locked_mining_subsidy']) assert.equal(value[key], supply[key]);
  assert.doesNotMatch(JSON.stringify(value), /fund/i);
});

test('status reports the tip and the checkpoint', async () => {
  const {get} = setup();
  const value = await (await get('status')).json();
  assert.equal(value.height, snapshot.height);
  assert.equal(value.hash, snapshot.tip);
  assert.equal(value.checkpoint_height, snapshot.checkpoint.height);
});

test('a second wallet service is used when the first is down', async () => {
  assert.equal((await setup({fault: 'first'}).get('transactions?height=' + block.height)).status, 200);
});

test('altered or missing data is never served', async () => {
  for (const fault of ['tamper', 'wallets', 'data']) {
    assert.equal((await setup({fault}).get('transactions?height=' + block.height)).status, 503, fault);
  }
});

test('rejects transaction IDs, malformed queries, other methods and other hosts', async () => {
  const {get} = setup();
  for (const query of ['transactions', 'transactions?height=0', 'transactions?height=abc', 'transactions?id=' + 'a'.repeat(64),
    'transactions?height=5&id=' + 'a'.repeat(64), 'status?x=1', 'supply?x=1', 'headers?from=1&limit=129', 'blocks?tip=1&from=1&limit=5']) {
    assert.equal((await get(query)).status, 400, query);
  }
  assert.equal((await get('transactions?height=' + (snapshot.height + 50))).status, 404);
  assert.equal((await get('status', {method: 'POST'})).status, 405);
  assert.equal((await get('status', {}, 'other.example')).status, 404);
  assert.equal((await setup({limited: true}).get('status')).status, 429);
});

test('refuses to run without its settings', async () => {
  const {env, get} = setup();
  env.EXPLORER_ORIGIN = '';
  await assert.rejects(get('status'));
});
