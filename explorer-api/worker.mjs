/* Public data API for the SIWORLD block explorer, written for Cloudflare Workers.
   Reads public chain data, checks it, and answers by block height. */
const base = "/chain/testnet/v1/";
// Deployment settings, read from the Worker environment. See wrangler.example.json.
let origin = "", receiptOrigins = [], siteHosts = [];
function configure(env) {
  const list = value => (value ?? "").split(",").map(item => item.trim()).filter(Boolean);
  origin = env.EXPLORER_ORIGIN ?? "";
  receiptOrigins = list(env.WALLET_SERVICES);
  siteHosts = list(env.SITE_HOSTS);
  if (![origin,...receiptOrigins].every(site => /^https:\/\/[a-z0-9.-]+$/.test(site)) || !receiptOrigins.length || !siteHosts.length) {
    throw new Error("Explorer settings are missing");
  }
}
const network = "d38a665e4751c7cb6153ad56df86426303121524edca5158b8d60b4fc53b638f";
const genesis = "38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068";
const hash = /^[0-9a-f]{64}$/;
const snapshotPath = base+"explorer";
const statsPath = base+"mining-stats";
const historyPath = base+"block";
const fields = {
  snapshot: "version network genesis height tip published_unix_seconds blocks economics checkpoint",
  block: "height hash parent_hash timestamp target slots_including_padding reward_mode work",
  economics: "issued_atoms burned_atoms holder_pool_atoms locked_reward_atoms unlock_schedule unlock_schedule_complete funds circulating_estimate_atoms",
  unlock: "height atoms",
  fund: "index entitled_atoms released_atoms spent_atoms",
  checkpoint: "height hash issued_unix_seconds roster signer_indices",
  stats: "version network genesis tip height next_target target_interval_seconds window_seconds as_of_unix_seconds voyager_blocks holder_blocks average_block_seconds holder_pool_atoms"
};
const exact = (value, names) => value && typeof value === "object" && !Array.isArray(value) &&
  Object.keys(value).sort().join(" ") === names.split(" ").sort().join(" ");
const integer = value => Number.isSafeInteger(value) && value >= 0;
const id = value => typeof value === "string" && hash.test(value);
const amount = value => typeof value === "string" && /^(0|[1-9][0-9]{0,38})$/.test(value)
  && BigInt(value) < 2n**128n;
const fieldsValid = {
  block: row => exact(row, fields.block) && integer(row.height) && integer(row.timestamp) && row.timestamp > 0
    && id(row.hash) && id(row.parent_hash) && id(row.target) && amount(row.work)
    && integer(row.slots_including_padding) && row.slots_including_padding >= 16
    && row.slots_including_padding <= 576 && row.slots_including_padding % 16 === 0
    && ["holder","voyager"].includes(row.reward_mode),
  unlock: row => exact(row, fields.unlock) && integer(row.height) && amount(row.atoms),
  fund: row => exact(row, fields.fund) && integer(row.index)
    && [row.entitled_atoms,row.released_atoms,row.spent_atoms].every(amount),
  checkpoint: row => exact(row, fields.checkpoint) && integer(row.height)
    && id(row.hash) && id(row.roster) && integer(row.issued_unix_seconds)
    && Array.isArray(row.signer_indices) && row.signer_indices.length >= 2
    && row.signer_indices.length <= 3 && row.signer_indices.every(index => integer(index) && index < 3)
};

function validSnapshot(value) {
  if (!exact(value, fields.snapshot) || !integer(value.published_unix_seconds)) return false;
  const {blocks, economics, checkpoint} = value;
  if (!Array.isArray(blocks) || blocks.length !== Math.min(101,value.height)
      || !blocks.every(fieldsValid.block) || (value.height === 0 ? value.tip !== genesis :
        blocks.at(-1).height !== value.height || blocks.at(-1).hash !== value.tip)
      || (blocks[0]?.height === 1 && blocks[0].parent_hash !== genesis)
      || blocks.some((row, i) => i > 0 && (row.height !== blocks[i-1].height+1 || row.parent_hash !== blocks[i-1].hash))) return false;
  if (!exact(economics, fields.economics) || ![economics.issued_atoms,economics.burned_atoms,economics.holder_pool_atoms,
    economics.locked_reward_atoms].every(amount) || economics.circulating_estimate_atoms !== null
    || typeof economics.unlock_schedule_complete !== "boolean" || !Array.isArray(economics.unlock_schedule)
    || economics.unlock_schedule.length > 64 || !economics.unlock_schedule.every(fieldsValid.unlock)
    || !Array.isArray(economics.funds) || economics.funds.length > 32 || !economics.funds.every(fieldsValid.fund)) return false;
  return checkpoint === null || fieldsValid.checkpoint(checkpoint);
}

function validStats(value) {
  return exact(value, fields.stats) && integer(value.as_of_unix_seconds)
    && id(value.next_target) && BigInt("0x"+value.next_target) > 0n
    && value.target_interval_seconds === 300 && value.window_seconds === 86400
    && integer(value.voyager_blocks) && integer(value.holder_blocks)
    && value.voyager_blocks + value.holder_blocks <= value.height
    && (value.average_block_seconds === null || Number.isFinite(value.average_block_seconds)
      && value.average_block_seconds >= 0 && value.average_block_seconds <= 86400
      && value.voyager_blocks + value.holder_blocks >= 2)
    && amount(value.holder_pool_atoms);
}

function json(data, status, headers={}) {
  return Response.json(data,{status,headers:{
    "Cache-Control":"no-store",
    "X-Content-Type-Options":"nosniff",
    "Referrer-Policy":"no-referrer",
    "Strict-Transport-Security":"max-age=31536000",
    ...headers
  }});
}

async function bounded(response, maximum) {
  const size = response.headers.get("Content-Length");
  if (!response.body || (size !== null && (!/^[0-9]+$/.test(size) || Number(size) > maximum))) {
    throw new Error("Origin byte bound differs");
  }
  const reader = response.body.getReader();
  const bytes = new Uint8Array(maximum);
  let count = 0;
  try {
    for (;;) {
      const {done,value} = await reader.read();
      if (done) break;
      if (count+value.length > maximum) throw new Error("Origin byte bound exceeded");
      bytes.set(value,count);
      count += value.length;
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes.subarray(0,count)));
}

async function readOrigin(path) {
  const projection = path === snapshotPath;
  const response = await fetch(origin+path,{
    method:"GET", redirect:"manual", cache:"no-store", signal:AbortSignal.timeout(3000),
    headers:{"Accept":"application/json"}
  });
  if (!response.ok || !/^application\/json(?:;|$)/i.test(response.headers.get("Content-Type")??"")) {
    throw new Error("Origin response unavailable");
  }
  const value = await bounded(response,projection?128*1024:4096);
  if (value?.version !== 1 || value.network !== network || value.genesis !== genesis
      || !integer(value.height) || !id(value.tip)
      || !(projection ? validSnapshot(value) : validStats(value))) {
    throw new Error("Origin contract differs");
  }
  const generated = Date.parse(response.headers.get("Last-Modified")??"");
  const age = Math.max(0,Math.ceil((Date.now()-generated)/1000));
  if (!Number.isFinite(age) || age >= 600) throw new Error("Origin projection is out of date");
  return {value, validUntil:generated+600000};
}

async function loadPair() {
  const [snapshot, stats] = await Promise.allSettled([readOrigin(snapshotPath),readOrigin(statsPath)]);
  if (snapshot.status !== "fulfilled") throw snapshot.reason;
  const candidate = stats.status === "fulfilled" ? stats.value : null;
  const matches = candidate && candidate.value.tip === snapshot.value.value.tip
    && candidate.value.height === snapshot.value.value.height
    && candidate.value.holder_pool_atoms === snapshot.value.value.economics.holder_pool_atoms;
  return {
    snapshot:snapshot.value.value,
    stats:matches ? candidate.value : null,
    validUntil:matches ? Math.min(snapshot.value.validUntil,candidate.validUntil) : snapshot.value.validUntil
  };
}

function historyQuery(url) {
  if (url.search.length > 161) return null;
  const entries = [...url.searchParams];
  if (entries.length !== 2) return null;
  const tip = url.searchParams.get("tip");
  const selector = entries.find(([key]) => key !== "tip");
  if (!id(tip) || !selector) return null;
  const [field,value] = selector;
  if (field === "height" ? !/^[1-9][0-9]{0,5}$/.test(value) :
      field !== "hash" || !id(value)) return null;
  return {tip,field,value,search:"?tip="+tip+"&"+field+"="+value};
}

async function historical(query, ctx) {
  const key = new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/block"+query.search);
  const cached = await caches.default.match(key);
  if (cached) return json(await cached.json(),200,{"X-Explorer-Cache":"HIT"});
  const response = await fetch(origin+historyPath+query.search,{
    method:"GET", redirect:"manual", cache:"no-store", signal:AbortSignal.timeout(3000),
    headers:{"Accept":"application/json"}
  });
  if (response.status === 404) return json({error:"not_found"},404);
  if (!response.ok || !/^application\/json(?:;|$)/i.test(response.headers.get("Content-Type")??"")) {
    throw new Error("Historical projection unavailable");
  }
  const value = await bounded(response,16*1024);
  if (!exact(value,"version network genesis tip snapshot_height published_unix_seconds canonical block")
      || value.version !== 1 || value.network !== network || value.genesis !== genesis || value.tip !== query.tip
      || value.canonical !== true || !integer(value.snapshot_height) || !integer(value.published_unix_seconds)
      || !fieldsValid.block(value.block) || value.block.height === 0 || value.block.height > value.snapshot_height
      || (value.block.height === 1 && value.block.parent_hash !== genesis)
      || (value.block.height === value.snapshot_height && value.block.hash !== value.tip)
      || String(value.block[query.field]) !== query.value) {
    throw new Error("Historical projection differs");
  }
  ctx.waitUntil(caches.default.put(key,json(value,200,{"Cache-Control":"public, max-age=15"})).catch(() => {}));
  return json(value,200,{"X-Explorer-Cache":"MISS"});
}

/* Public block receipts, read from the same public endpoints as the wallet. */
const openReceipt = (() => {
  const NETWORK = network, GENESIS = genesis;
  const requireValue = condition => { if (!condition) throw new Error("Receipt differs"); };
  /* BLAKE3, used to recompute block hashes and transaction IDs on this device. */
  const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const ORDER = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]];
  for (let r = 1; r < 7; r++) ORDER.push([2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8].map(x => ORDER[r - 1][x]));
  const V = new Int32Array(16);
  function mix(a, b, c, d, x, y) {
    let va = V[a] + V[b] + x | 0, vd = V[d] ^ va, vc, vb; vd = vd >>> 16 | vd << 16; vc = V[c] + vd | 0; vb = V[b] ^ vc; vb = vb >>> 12 | vb << 20;
    va = va + vb + y | 0; vd ^= va; vd = vd >>> 8 | vd << 24; vc = vc + vd | 0; vb ^= vc; vb = vb >>> 7 | vb << 25;
    V[a] = va; V[b] = vb; V[c] = vc; V[d] = vd;
  }
  function compress(cv, w, counter, length, flags) {
    for (let i = 0; i < 8; i++) V[i] = cv[i];
    V[8] = IV[0]; V[9] = IV[1]; V[10] = IV[2]; V[11] = IV[3]; V[12] = counter; V[13] = 0; V[14] = length; V[15] = flags;
    for (let r = 0; r < 7; r++) {
      const s = ORDER[r];
      mix(0, 4, 8, 12, w[s[0]], w[s[1]]); mix(1, 5, 9, 13, w[s[2]], w[s[3]]); mix(2, 6, 10, 14, w[s[4]], w[s[5]]); mix(3, 7, 11, 15, w[s[6]], w[s[7]]);
      mix(0, 5, 10, 15, w[s[8]], w[s[9]]); mix(1, 6, 11, 12, w[s[10]], w[s[11]]); mix(2, 7, 8, 13, w[s[12]], w[s[13]]); mix(3, 4, 9, 14, w[s[14]], w[s[15]]);
    }
    const out = new Uint32Array(8); for (let i = 0; i < 8; i++) out[i] = V[i] ^ V[i + 8]; return out;
  }
  function words(b) { const w = new Int32Array(16); for (let i = 0; i < b.length; i++) w[i >> 2] |= b[i] << (i & 3) * 8; return w; }
  const toBytes = cv => { const b = new Uint8Array(32), d = new DataView(b.buffer); cv.forEach((x, i) => d.setUint32(i * 4, x, true)); return b; };
  const fromBytes = bytes => Uint32Array.from(words(bytes).slice(0, 8));
  function chunkHash(key, data, index, flags, root) {
    let cv = key, at = 0;
    do {
      const part = data.subarray(at, at + 64), last = at + 64 >= data.length;
      cv = compress(cv, words(part), index, part.length, flags | (at ? 0 : 1) | (last ? 2 : 0) | (last && root ? 8 : 0)); at += 64;
    } while (at < data.length);
    return cv;
  }
  const parentHash = (key, a, b, flags, root) => compress(key, [...a, ...b], 0, 64, flags | 4 | (root ? 8 : 0));
  const leftLength = length => { let n = 1024; while (n * 2 < length) n *= 2; return n; };
  function treeHash(key, data, index, flags, root) {
    if (data.length <= 1024) return chunkHash(key, data, index, flags, root);
    const n = leftLength(data.length);
    return parentHash(key, treeHash(key, data.subarray(0, n), index, flags, false), treeHash(key, data.subarray(n), index + n / 1024, flags, false), flags, root);
  }
  const domainKeys = new Map();
  const domainKey = domain => { if (!domainKeys.has(domain)) domainKeys.set(domain, treeHash(Uint32Array.from(IV), new TextEncoder().encode(domain), 0, 32, true)); return domainKeys.get(domain); };
  const derive = (domain, data) => toBytes(treeHash(domainKey(domain), data, 0, 64, true));
  const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  const join = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; };

  const headerHash = header => hex(derive('siworld eng2 block identity v1', join(derive('siworld eng2 header pow seed v1', header.subarray(0, 182)), header.subarray(182))));

  /* Read one public block receipt and check it against the block we already know.
     Every disclosed byte is authenticated by the header; proofs themselves are not verified here. */
  function openReceipt(bytes, block) {
    const text = (b, a, n) => String.fromCharCode(...b.subarray(a, a + n)), view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    requireValue(bytes.length > 344 && text(bytes, 0, 8) === 'SWE2WLT1' && hex(bytes.subarray(8, 40)) === NETWORK && hex(bytes.subarray(40, 72)) === GENESIS);
    const header = bytes.subarray(137, 327), nonce = header.subarray(182);
    requireValue(text(header, 0, 4) === 'SWE2' && hex(header.subarray(6, 38)) === NETWORK);
    requireValue(headerHash(header) === block.hash);
    requireValue(Number(view.getBigUint64(137 + 38, true)) === block.height && hex(header.subarray(46, 78)) === block.parent_hash &&
      Number(view.getBigUint64(137 + 78, true)) === block.timestamp && hex(header.subarray(86, 118)) === block.target);
    requireValue(text(bytes, 327, 8) === 'SWLR0001');
    const length = Number(view.getBigUint64(335, true)), chunks = new Map(), key = domainKey('siworld eng2 canonical block body v1');
    requireValue(length > 0 && length < 400_000_000);
    let at = 343, nodes = 0;
    const take = n => { requireValue(at + n <= bytes.length); at += n; return bytes.subarray(at - n, at); };
    const walk = (offset, size, root) => {
      requireValue(++nodes <= 65536);
      const tag = take(1)[0];
      if (tag === 0 && !root) return fromBytes(take(32));
      if (tag === 1 && size <= 1024) { const data = take(size); chunks.set(offset / 1024, data); return chunkHash(key, data, offset / 1024, 64, root); }
      requireValue(tag === 2 && size > 1024);
      const n = leftLength(size); return parentHash(key, walk(offset, n, false), walk(offset + n, size - n, false), 64, root);
    };
    requireValue(hex(toBytes(walk(0, length, true))) === hex(header.subarray(150, 182)) && at === bytes.length);
    const read = (offset, n) => { const out = new Uint8Array(n); let done = 0; while (done < n) { const part = chunks.get(Math.floor((offset + done) / 1024)); requireValue(part); const from = (offset + done) % 1024, piece = part.subarray(from, from + n - done); requireValue(piece.length); out.set(piece, done); done += piece.length; } return out; };
    const number = offset => new DataView(read(offset, 4).buffer).getUint32(0, true);
    const top = read(8, 85), slots = top[78] | top[79] << 8;
    requireValue(text(top, 0, 4) === 'SW2B' && slots === block.slots_including_padding && top[80] === (block.reward_mode === 'holder' ? 1 : 0));
    let p = 93 + 1361 * (top[81] + 1) + 6861 * top[82];
    for (let i = 0; i < top[83] + top[84]; i++) p += 4 + number(p);
    const transactions = [];
    for (let i = 0; i < slots; i++) {
      const size = number(p), tx = read(p + 4, 2184); requireValue(text(tx, 0, 4) === 'SWTX' && size > 2184);
      const id = hex(derive('siworld native transaction identity v1', join(new Uint8Array([27, 0]), tx.subarray(6, 33), tx.subarray(4, 6), tx.subarray(33, 2180))));
      requireValue(!transactions.length || transactions.at(-1).id < id);
      transactions.push({id, outputs: [0, 1, 2].map(n => hex(tx.subarray(105 + 96 + n * 48, 105 + 144 + n * 48)))}); p += 4 + size;
    }
    return {size: length - 8, state: hex(header.subarray(118, 150)), body: hex(header.subarray(150, 182)), nonce: new DataView(nonce.slice().buffer).getBigUint64(0, true).toString(), transactions};
  }

  return openReceipt;
})();
const apiPath = base+"transactions", statusPath = base+"status", blocksPath = base+"blocks", receiptPath = base+"receipt", headersPath = base+"headers", supplyPath = base+"supply";
const open = {"Access-Control-Allow-Origin":"*"};

async function bytesOf(response, maximum) {
  if (!response.ok || !response.body) throw new Error("Receipt unavailable");
  const reader = response.body.getReader(), parts = [];
  let size = 0;
  for (;;) {
    const {done,value} = await reader.read();
    if (done) break;
    size += value.length;
    if (size > maximum) { await reader.cancel().catch(() => {}); throw new Error("Receipt byte bound exceeded"); }
    parts.push(value);
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const part of parts) { bytes.set(part,at); at += part.length; }
  return bytes;
}

/* A checkpoint counts only when its block is on the chain being reported. Confirmations never stand in for it:
   nodes may replace up to 24 recent blocks. */
async function trustedCheckpoint(snapshot, ctx) {
  const point = snapshot.checkpoint;
  if (!point || point.height < 1 || point.height > snapshot.height) return null;
  return (await blockAt(snapshot,point.height,ctx)).hash === point.hash ? point : null;
}
const decimal = value => { const text = value.toString().padStart(9,"0"); return text.slice(0,-8)+"."+text.slice(-8); };

async function headerPage(from, limit, ctx) {
  let failure;
  for (const site of receiptOrigins) {
    try {
      const get = path => fetch(site+"/api/v2/wallet/"+path,{method:"GET",redirect:"manual",cache:"no-store",signal:AbortSignal.timeout(8000)});
      const head = await bounded(await get("head"),4096);
      if (head?.network !== network || head.genesis !== genesis || !integer(head.height) || head.height < from+limit-1 || !id(head.tip)) throw new Error("Header head differs");
      const page = await bytesOf(await get("headers?height="+head.height+"&tip="+head.tip+"&from="+from+"&limit="+limit),32*1024);
      const view = new DataView(page.buffer);
      if (page.length !== 187+190*limit || String.fromCharCode(...page.subarray(0,8)) !== "SWE2WHP1"
          || Number(view.getBigUint64(177,true)) !== from || view.getUint16(185,true) !== limit) throw new Error("Header page differs");
      return page.slice(187);
    } catch (error) { failure = error; }
  }
  throw failure;
}

/* One block's receipt, pinned to the wallet service's own accepted head. */
async function fetchReceipt(from, height) {
  const get = path => fetch(from+"/api/v2/wallet/"+path,{method:"GET",redirect:"manual",cache:"no-store",signal:AbortSignal.timeout(8000)});
  const head = await bounded(await get("head"),4096);
  if (head?.network !== network || head.genesis !== genesis || !integer(head.height) || head.height < height || !id(head.tip)) {
    throw new Error("Receipt head differs");
  }
  const batch = await bytesOf(await get("receipt-batches?height="+head.height+"&tip="+head.tip+"&from="+height+"&limit=1"),8*1024*1024);
  const view = new DataView(batch.buffer);
  if (batch.length < 200 || String.fromCharCode(...batch.subarray(0,8)) !== "SWE2WRB1"
      || Number(view.getBigUint64(177,true)) !== height || view.getUint16(185,true) !== 1
      || view.getUint32(187,true) !== batch.length-191) throw new Error("Receipt batch differs");
  return batch.slice(191);
}

/* The receipt must open under the exact block that the explorer source reports. */
async function verifiedReceipt(block, ctx) {
  const key = new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/receipt/"+block.hash);
  const listKey = new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/transactions/"+block.hash);
  let failure;
  for (const from of receiptOrigins) {
    try {
      const bytes = await fetchReceipt(from,block.height);
      const ids = openReceipt(bytes,block).transactions.map(row => row.id);
      const keep = {"Cache-Control":"public, max-age=86400"};
      ctx.waitUntil(Promise.all([caches.default.put(key,new Response(bytes,{headers:keep})),
        caches.default.put(listKey,Response.json(ids,{headers:keep}))]).catch(() => {}));
      return {bytes,ids};
    } catch (error) { failure = error; }
  }
  throw failure;
}

async function cachedPair(ctx) {
  const key = new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/pair");
  const cached = await caches.default.match(key);
  if (cached) {
    const pair = await cached.json();
    if (pair.validUntil > Date.now()) return pair;
  }
  const pair = await loadPair();
  const ttl = Math.min(15,Math.floor((pair.validUntil-Date.now())/1000));
  if (ttl <= 0) throw new Error("Snapshot expired");
  if (pair.stats) ctx.waitUntil(caches.default.put(key,json(pair,200,{"Cache-Control":"public, max-age="+ttl})).catch(() => {}));
  return pair;
}
async function blockAt(snapshot, height, ctx) {
  const local = snapshot.blocks.find(row => row.height === height);
  if (local) return local;
  const response = await historical({tip:snapshot.tip,field:"height",value:String(height),search:"?tip="+snapshot.tip+"&height="+height},ctx);
  if (!response.ok) throw new Error("Block unavailable");
  return (await response.json()).block;
}
function exactQuery(url, names) {
  const entries = [...url.searchParams];
  if (url.search.length > 161 || entries.length !== names.length || !names.every(name => url.searchParams.has(name))) return null;
  return Object.fromEntries(entries);
}
const heightText = value => /^[1-9][0-9]{0,8}$/.test(value);

/* Lookups are by height only. A transaction ID is never accepted, so none can reach a log. */
async function publicApi(url, ctx) {
  if (url.pathname === statusPath) {
    if (url.search) return json({error:"invalid_request"},400,open);
    const {snapshot,validUntil} = await cachedPair(ctx), last = snapshot.blocks.at(-1), point = await trustedCheckpoint(snapshot,ctx);
    return json({version:1,network,genesis,height:snapshot.height,hash:snapshot.tip,timestamp:last?.timestamp ?? null,
      checkpoint_height:point?.height ?? null,checkpoint_hash:point?.hash ?? null,as_of:Math.floor(validUntil/1000)-600},200,open);
  }
  if (url.pathname === supplyPath) {
    if (url.search) return json({error:"invalid_request"},400,open);
    const {snapshot,validUntil} = await cachedPair(ctx), totals = snapshot.economics;
    const issued = BigInt(totals.issued_atoms), burned = BigInt(totals.burned_atoms);
    if (burned > issued) throw new Error("Supply differs");
    return json({version:1,network,height:snapshot.height,hash:snapshot.tip,unit:"SIP",issued:decimal(issued),burned:decimal(burned),total:decimal(issued-burned),
      holder_pool:decimal(BigInt(totals.holder_pool_atoms)),locked_mining_subsidy:decimal(BigInt(totals.locked_reward_atoms)),as_of:Math.floor(validUntil/1000)-600},200,open);
  }
  if (url.pathname === apiPath) {
    const query = exactQuery(url,["height"]);
    if (!query || !heightText(query.height)) return json({error:"invalid_request"},400,open);
    const height = Number(query.height), {snapshot,validUntil} = await cachedPair(ctx);
    if (height > snapshot.height) return json({error:"not_found"},404,open);
    const block = await blockAt(snapshot,height,ctx);
    const cached = await caches.default.match(new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/transactions/"+block.hash));
    const ids = cached ? await cached.json() : (await verifiedReceipt(block,ctx)).ids;
    const confirmations = snapshot.height-height+1, point = await trustedCheckpoint(snapshot,ctx);
    return json({version:1,network,height,hash:block.hash,parent_hash:block.parent_hash,timestamp:block.timestamp,
      confirmations,final:point !== null && height <= point.height,checkpoint_height:point?.height ?? null,checkpoint_hash:point?.hash ?? null,
      tip_height:snapshot.height,tip_hash:snapshot.tip,as_of:Math.floor(validUntil/1000)-600,
      slots_including_padding:ids.length,transaction_ids:ids},200,open);
  }
  if (url.pathname === blocksPath) {
    const query = exactQuery(url,["tip","from","limit"]);
    if (!query || !id(query.tip) || !heightText(query.from) || !/^([1-9]|1[0-9]|2[0-5])$/.test(query.limit)) return json({error:"invalid_request"},400);
    const from = Number(query.from), rows = [];
    for (let i = 0; i < Number(query.limit); i++) rows.push(blockAt({tip:query.tip,blocks:[]},from+i,ctx));
    return json({version:1,network,genesis,tip:query.tip,blocks:await Promise.all(rows)},200);
  }
  if (url.pathname === headersPath) {
    const query = exactQuery(url,["from","limit"]);
    if (!query || !heightText(query.from) || !/^([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$/.test(query.limit)) return json({error:"invalid_request"},400);
    const from = Number(query.from), limit = Number(query.limit), key = new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/headers/"+from+"-"+limit);
    const reply = body => new Response(body,{headers:{"Content-Type":"application/octet-stream","Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
      "Referrer-Policy":"no-referrer","Strict-Transport-Security":"max-age=31536000"}});
    const kept = await caches.default.match(key);
    if (kept) return reply(kept.body);
    const {snapshot} = await cachedPair(ctx);
    if (from+limit-1 > snapshot.height) return json({error:"not_found"},404);
    const page = await headerPage(from,limit,ctx), point = await trustedCheckpoint(snapshot,ctx);
    if (point && from+limit-1 <= point.height) ctx.waitUntil(caches.default.put(key,new Response(page,{headers:{"Cache-Control":"public, max-age=86400"}})).catch(() => {}));
    return reply(page);
  }
  const query = exactQuery(url,["height","hash"]);
  if (!query || !heightText(query.height) || !id(query.hash)) return json({error:"invalid_request"},400);
  const send = body => new Response(body,{headers:{"Content-Type":"application/octet-stream","Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
    "Referrer-Policy":"no-referrer","Strict-Transport-Security":"max-age=31536000"}});
  const cached = await caches.default.match(new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/receipt/"+query.hash));
  if (cached) return send(cached.body);
  const {snapshot} = await cachedPair(ctx), height = Number(query.height);
  if (height > snapshot.height) return json({error:"not_found"},404);
  const block = await blockAt(snapshot,height,ctx);
  if (block.hash !== query.hash) return json({error:"not_found"},404);
  return send((await verifiedReceipt(block,ctx)).bytes);
}

export default {
  async fetch(request, env, ctx) {
    configure(env);
    const url = new URL(request.url);
    if ([apiPath,statusPath,supplyPath,blocksPath,receiptPath,headersPath].includes(url.pathname)) {
      const cors = [apiPath,statusPath,supplyPath].includes(url.pathname) ? open : {};
      if (!siteHosts.includes(url.hostname)) return json({error:"not_found"},404);
      if (request.method !== "GET") return json({error:"method_not_allowed"},405,{...cors,"Allow":"GET"});
      try {
        const limiter = [receiptPath,headersPath].includes(url.pathname) ? env.RECEIPT_READ : env.EXPLORER_READ;
        const {success} = await limiter.limit({key:request.headers.get("CF-Connecting-IP") ?? "unknown"});
        if (!success) return json({error:"rate_limited"},429,{...cors,"Retry-After":"10"});
        return await publicApi(url,ctx);
      } catch {
        return json({error:"temporarily_unavailable"},503,{...cors,"Retry-After":"15"});
      }
    }
    if (![snapshotPath,statsPath,historyPath].includes(url.pathname)) return json({error:"not_found"},404);
    if (!siteHosts.includes(url.hostname)) return json({error:"not_found"},404);
    if (request.method !== "GET") return json({error:"method_not_allowed"},405,{"Allow":"GET"});
    const query = url.pathname === historyPath ? historyQuery(url) : null;
    if (url.pathname === historyPath ? !query : url.search) return json({error:"invalid_request"},400);
    const field = url.pathname === snapshotPath ? "snapshot" : "stats";
    try {
      const {success} = await env.EXPLORER_READ.limit({key:request.headers.get("CF-Connecting-IP") ?? "unknown"});
      if (!success) return json({error:"rate_limited"},429,{"Retry-After":"10"});
      if (query) return await historical(query,ctx);

      // A location caches a single matched pair for every configured host.
      const cacheKey = new Request("https://"+siteHosts[0]+"/.explorer-edge-cache/v1/pair");
      const cached = await caches.default.match(cacheKey);
      if (cached) {
        const pair = await cached.json();
        if (pair.validUntil > Date.now() && pair[field]) {
          return json(pair[field],200,{"X-Explorer-Cache":"HIT"});
        }
      }

      // Each request owns its fetches so an isolation boundary cannot cancel a shared read.
      const pair = await loadPair();
      const ttl = Math.min(15,Math.floor((pair.validUntil-Date.now())/1000));
      if (ttl > 0 && pair.stats) {
        ctx.waitUntil(caches.default.put(cacheKey,json(pair,200,{"Cache-Control":"public, max-age="+ttl})).catch(() => {}));
      }
      if (!pair[field] || pair.validUntil <= Date.now()) throw new Error("Matching origin generation unavailable");
      return json(pair[field],200,{"X-Explorer-Cache":"MISS"});
    } catch {
      return json({error:"temporarily_unavailable"},503,{"Retry-After":"15"});
    }
  }
};
