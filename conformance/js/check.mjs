// Independent check of Veil suite 1 test vectors.
// Built from docs/FORMATS.md with different libraries from the Rust
// reference: @noble/* for ML-DSA, ML-KEM, SHA-384, HKDF, AES-GCM and
// Argon2id, and panva/hpke for HPKE with ML-KEM-1024.
import fs from 'node:fs';
import { sha384 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { gcm } from '@noble/ciphers/aes.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import * as H from 'hpke';
import * as N from '@panva/hpke-noble';

const v = JSON.parse(fs.readFileSync(process.argv[2] ?? '../vectors/suite1.json', 'utf8'));
const NS = v.namespace;
const enc = new TextEncoder();
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const eq = (a, b) => hex(a) === hex(b);
const b64 = (o) => Uint8Array.from(Buffer.from(o.$bytes, 'base64'));
const cat = (...a) => { const n = a.reduce((s, x) => s + x.length, 0); const o = new Uint8Array(n); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };

// ---- canonical encoding
class W {
  constructor() { this.parts = []; }
  static tagged(t) { const w = new W(); w.bytes(enc.encode(t)); return w; }
  u8(x) { this.parts.push(Uint8Array.of(x)); return this; }
  u32(x) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, x); this.parts.push(b); return this; }
  u64(x) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(x)); this.parts.push(b); return this; }
  bytes(b) { this.u32(b.length); this.parts.push(b); return this; }
  str(s) { return this.bytes(enc.encode(s)); }
  raw(b) { this.parts.push(b); return this; }
  done() { return cat(...this.parts); }
}
const info = (label, fields) => { const w = W.tagged(label).u8(1); for (const f of fields) w.bytes(f); return w.done(); };
const be32 = (x) => new W().u32(x).done();

// ---- primitives as Veil uses them
const identityOf = (vk) => sha384(cat(Uint8Array.of(1), vk));
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
const base32 = (b) => { let bits = 0, val = 0, out = ''; for (const x of b) { val = (val << 8) | x; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits > 0) out += B32[(val << (5 - bits)) & 31]; return out; };
const address = (id, loc) => 'veil:' + base32(cat(id, sha384(cat(enc.encode('veil/address/v1'), id)).slice(0, 4))) + (loc ? '@' + loc : '');
const derive = (key, salt) => { const o = hkdf(sha384, key, salt, info('veil/seal/v1', []), 76); return { k: o.slice(0, 32), n: o.slice(32, 44), c: o.slice(44, 76) }; };
const PART = { record: 0, blob: 1, slot: 2 };
const aad = (author, coll, rkey, part = { kind: 'record', index: 0 }) => W.tagged('veil/aad/v1').u8(1).raw(author).str(coll).str(rkey).u8(PART[part.kind]).u32(part.index).done();
const open = (key, salt, commitment, ct, ad) => { const d = derive(key, salt); if (!eq(d.c, commitment)) throw new Error('commitment'); return gcm(d.k, d.n, ad).decrypt(ct); };
const unpad = (p) => { const n = new DataView(p.buffer, p.byteOffset).getUint32(0); if (p.slice(4 + n).some((x) => x)) throw new Error('padding'); return p.slice(4, 4 + n); };
const lock = (keys) => { const s = [...keys].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))); return hkdf(sha384, cat(...s), undefined, info('veil/lock/v1', [Uint8Array.of(s.length)]), 32); };
const pairKey = (root, owner, reader, epoch) => hkdf(sha384, root, undefined, info('veil/pair/v1', [owner, reader, be32(epoch)]), 32);
const matchedKey = (shared, author, reader) => hkdf(sha384, shared, undefined, info('veil/matched/v1', [author, reader]), 32);
const deliveryKey = (pk, owner) => hkdf(sha384, pk, undefined, info('veil/delivery-key/v1', [owner]), 32);
const deliveryRkey = (pk, owner) => base32(hkdf(sha384, pk, undefined, info('veil/delivery-rkey/v1', [owner]), 16));
const hpke = new H.CipherSuite(N.KEM_ML_KEM_1024, H.KDF_HKDF_SHA384, H.AEAD_AES_256_GCM);

// ---- records
const keySigned = (r) => { const w = W.tagged('veil/key-record/v1').u8(r.suite).bytes(b64(r.verificationKey)).bytes(b64(r.encryptionKey)).u64(r.seq).u32(r.predecessors.length); for (const p of r.predecessors) w.bytes(b64(p.verificationKey)).bytes(b64(p.signature)); return w.done(); };
const headSigned = (r) => W.tagged('veil/head/v1').u8(r.suite).raw(b64(r.identity)).u64(r.counter).str(r.locator).raw(b64(r.indexHash)).done();
const box = (w, r) => w.raw(b64(r.salt)).raw(b64(r.commitment)).bytes(b64(r.ciphertext));
function canonical(coll, r) {
  const c = coll.slice(NS.length + 1);
  if (c === 'key') return cat(keySigned(r), new W().bytes(b64(r.signature)).done());
  if (c === 'head') return cat(headSigned(r), new W().bytes(b64(r.signature)).done());
  if (c === 'grant') return W.tagged('veil/grant-record/v1').u8(r.suite).bytes(b64(r.entries)).done();
  if (c === 'delivery') return box(W.tagged('veil/delivery-record/v1').u8(r.suite), r).done();
  if (c === 'sealed') { const w = box(W.tagged('veil/sealed-record/v1').u8(r.suite), r).u32(r.blobs.length); for (const b of r.blobs) w.str(b.blob.ref.$link).u64(b.blob.size).raw(b64(b.salt)).raw(b64(b.commitment)); return w.done(); }
  if (c === 'keyring') return box(W.tagged('veil/keyring-record/v1').u8(r.suite).str('argon2id').u32(r.kdf.memKib).u32(r.kdf.iterations).u32(r.kdf.parallelism).raw(b64(r.kdf.salt)), r).done();
  if (c === 'link') { const w = W.tagged('veil/link/v1'); if (r.veil) w.u8(1).str(r.veil); else if (r.pointer) w.u8(2).raw(b64(r.pointer)); else w.u8(3).str(r.account); return w.done(); }
  throw new Error('collection ' + coll);
}
const ctx = (s) => ({ context: enc.encode(s) });
function verifyKeyRecord(r, pinned) {
  if (!ml_dsa87.verify(b64(r.signature), keySigned(r), b64(r.verificationKey), ctx('veil/key/v1'))) throw new Error('self-signature');
  const vks = [...r.predecessors.map((p) => b64(p.verificationKey)), b64(r.verificationKey)];
  const ids = vks.map(identityOf);
  const start = ids.findIndex((i) => eq(i, pinned));
  if (start < 0) throw new Error('identity');
  const successions = [];
  for (let i = start; i < r.predecessors.length; i++) {
    const msg = W.tagged('veil/succession-message/v1').u8(r.suite).bytes(vks[i + 1]).done();
    if (!ml_dsa87.verify(b64(r.predecessors[i].signature), msg, vks[i], ctx('veil/succession/v1'))) throw new Error('succession');
    successions.push([hex(ids[i]), hex(ids[i + 1])]);
  }
  return { identity: hex(ids.at(-1)), root: hex(ids[0]), successions };
}
const indexBytes = (entries) => { const s = [...entries].sort((a, b) => Buffer.compare(Buffer.from(a.collection + '\0' + a.rkey), Buffer.from(b.collection + '\0' + b.rkey))); const w = W.tagged('veil/index/v1').u32(s.length); for (const e of s) w.str(e.collection).str(e.rkey).raw(unhex(e.hash)); return w.done(); };

// ---- run
let ok = 0; const failed = [];
const check = async (name, f) => { try { if (await f()) ok++; else failed.push(name); } catch (e) { failed.push(`${name} (${e.message})`); } };
const fails = async (f) => { try { await f(); return false; } catch { return true; } };

for (const [i, t] of v.identity.entries()) {
  const vk = ml_dsa87.keygen(unhex(t.signing_seed)).publicKey;
  await check(`identity[${i}]`, () => eq(vk, unhex(t.verification_key)) && eq(identityOf(vk), unhex(t.identity)) && address(identityOf(vk)) === t.address && address(identityOf(vk), t.locator) === t.address_with_locator);
}
for (const [i, t] of v.kem.entries()) await check(`kem[${i}]`, () => eq(ml_kem1024.keygen(unhex(t.seed)).publicKey, unhex(t.encryption_key)));
for (const [i, t] of v.derive.pair.entries()) await check(`pair[${i}]`, () => eq(pairKey(unhex(t.pair_root), unhex(t.owner), unhex(t.reader), t.epoch), unhex(t.key)));
for (const [i, t] of v.derive.matched.entries()) await check(`matched[${i}]`, () => eq(matchedKey(unhex(t.shared), unhex(t.author), unhex(t.reader)), unhex(t.key)));
for (const [i, t] of v.derive.delivery.entries()) await check(`delivery[${i}]`, () => eq(deliveryKey(unhex(t.pair_key), unhex(t.owner)), unhex(t.key)) && deliveryRkey(unhex(t.pair_key), unhex(t.owner)) === t.rkey);
for (const [i, t] of v.derive.lock.entries()) await check(`lock[${i}]`, () => eq(lock(t.keys.map(unhex)), unhex(t.lock)));
await check('lock_candidates', () => { const n = v.derive.lock_candidates.keys; return n + (n * (n - 1)) / 2 + (n * (n - 1) * (n - 2)) / 6 === v.derive.lock_candidates.count; });
for (const [i, t] of v.seal.entries()) {
  const ad = aad(unhex(t.author), t.collection, t.rkey, t.part);
  await check(`seal[${i}]`, () => { const d = derive(unhex(t.key), unhex(t.salt)); return eq(ad, unhex(t.aad)) && eq(d.c, unhex(t.commitment)) && eq(gcm(d.k, d.n, ad).encrypt(unhex(t.plaintext)), unhex(t.ciphertext)); });
}
for (const [i, t] of v.grant.entries()) {
  const run = async () => {
    const seed = unhex(t.reader_kem_seed);
    const sk = await hpke.DeserializePrivateKey(seed, true);
    const pk = await hpke.DeserializePublicKey(ml_kem1024.keygen(seed).publicKey);
    const e = unhex(t.entry);
    return hpke.Open({ privateKey: sk, publicKey: pk }, e.slice(0, 1568), e.slice(1568), { info: info('veil/grant/v1', [unhex(t.owner), unhex(t.reader)]) });
  };
  await check(`grant[${i}]`, async () => (t.expect === 'fail' ? fails(run) : eq(await run(), unhex(t.expect))));
}
for (const [i, t] of v.key_record.entries()) {
  const run = () => verifyKeyRecord(t.record, unhex(t.pinned));
  await check(`key_record[${i}]`, async () => (t.expect === 'fail' ? fails(run) : JSON.stringify(run()) === JSON.stringify(t.expect)));
}
for (const [i, t] of v.head.entries()) {
  const run = () => { const r = t.record; const vk = unhex(t.verification_key);
    if (!eq(identityOf(vk), b64(r.identity))) throw new Error('identity');
    if (!ml_dsa87.verify(b64(r.signature), headSigned(r), vk, ctx('veil/head/v1'))) throw new Error('signature');
    if (r.counter < t.highest_seen) throw new Error('rollback');
    if (!eq(sha384(unhex(t.index)), b64(r.indexHash))) throw new Error('index'); };
  await check(`head[${i}]`, async () => (t.expect === 'fail' ? fails(run) : (run(), true)));
}
for (const [i, t] of v.index.entries()) await check(`index[${i}]`, () => eq(indexBytes(t.entries), unhex(t.bytes)) && eq(sha384(unhex(t.bytes)), unhex(t.hash)));
for (const [i, t] of v.delivery_open.entries()) {
  await check(`delivery_open[${i}]`, () => {
    const r = t.record; const owner = unhex(t.owner);
    const pt = open(deliveryKey(unhex(t.pair_key), owner), b64(r.salt), b64(r.commitment), b64(r.ciphertext), aad(owner, `${NS}.delivery`, t.rkey));
    if (pt.length !== 1968 || pt[0] !== 1) return false;
    const keys = []; for (let s = 0; s < 32; s++) { const o = 1 + s * 33; if (pt[o]) keys.push({ kind: pt[o], key: hex(pt.slice(o + 1, o + 33)) }); }
    return keys.length === t.keys.length && keys.every((k, j) => k.kind === t.keys[j].kind && k.key === t.keys[j].key);
  });
}
for (const [i, t] of v.sealed_open.entries()) {
  await check(`sealed_open[${i}]`, () => { const r = t.record;
    return [1024, 4096, 16384, 65536].includes(b64(r.ciphertext).length) && eq(unpad(open(unhex(t.lock), b64(r.salt), b64(r.commitment), b64(r.ciphertext), aad(unhex(t.author), `${NS}.sealed`, t.rkey))), unhex(t.content)); });
}
for (const [i, t] of v.keyring_open.entries()) {
  await check(`keyring_open[${i}]`, () => { const r = t.record;
    const key = argon2id(enc.encode(t.passphrase), b64(r.kdf.salt), { t: r.kdf.iterations, m: r.kdf.memKib, p: r.kdf.parallelism, dkLen: 32 });
    const pt = open(key, b64(r.salt), b64(r.commitment), b64(r.ciphertext), aad(unhex(t.owner), `${NS}.keyring`, 'self'));
    return eq(key, unhex(t.keyring_key)) && pt.length % 65536 === 65536 - 16 && eq(unpad(pt), unhex(t.cbor)); });
}
for (const [i, t] of v.records.entries()) await check(`records[${i}]`, () => { const c = canonical(t.collection, t.record); return eq(c, unhex(t.canonical)) && eq(sha384(c), unhex(t.hash)); });

console.log(`${ok} checks pass, ${failed.length} fail`);
for (const f of failed) console.log('FAIL', f);
process.exit(failed.length ? 1 : 0);
