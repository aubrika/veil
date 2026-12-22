// Independent check of Veil suite 1 test vectors.
// Built from docs/FORMATS.md with different libraries from the Rust
// reference: @noble/* for ML-DSA, ML-KEM, SHA-384, HKDF, AES-GCM and
// Argon2id, and panva/hpke for HPKE with ML-KEM-1024.
import { readFileSync } from 'node:fs';
import { sha384 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { gcm } from '@noble/ciphers/aes.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import * as H from 'hpke';
import * as N from '@panva/hpke-noble';

// ---- the vector file, as tests/vectors/suite1.json lays it out
type Hex = string;
// Bytes as atproto JSON carries them: base64 under `$bytes`.
interface JsonBytes { $bytes: string }
interface KeyRecordJson {
  suite: number; verificationKey: JsonBytes; encryptionKey: JsonBytes; seq: number; signature: JsonBytes;
  predecessors: { suite: number; verificationKey: JsonBytes; signature: JsonBytes }[];
}
interface HeadJson { suite: number; identity: JsonBytes; counter: number; locator: string; indexHash: JsonBytes; signature: JsonBytes }
interface BoxJson { suite: number; salt: JsonBytes; commitment: JsonBytes; ciphertext: JsonBytes }
interface SealedJson extends BoxJson {
  blobs: { blob: { ref: { $link: string }; size: number }; salt: JsonBytes; commitment: JsonBytes }[];
}
interface KeyringJson extends BoxJson {
  kdf: { alg: string; memKib: number; iterations: number; parallelism: number; salt: JsonBytes };
}
interface GrantJson { suite: number; entries: JsonBytes }
type LinkJson = { veil: string } | { pointer: JsonBytes } | { account: string };
type PartKind = 'record' | 'blob' | 'slot' | 'slotted';
interface Part { kind: PartKind; index: number }
interface KeyRecordExpect { identity: Hex; root: Hex; successions: [Hex, Hex][] }
interface AddressExpect { suite: number; identity: Hex }
interface IndexEntry { collection: string; rkey: string; hash: Hex }

interface Vectors {
  namespace: string;
  identity: { signing_seed: Hex; verification_key: Hex; identity: Hex; address: string; locator: string; address_with_locator: string }[];
  address: { address: string; expect: AddressExpect | 'fail' }[];
  kem: { seed: Hex; encryption_key: Hex }[];
  derive: {
    pair: { pair_root: Hex; owner: Hex; reader: Hex; epoch: number; key: Hex }[];
    matched: { shared: Hex; author: Hex; reader: Hex; key: Hex }[];
    delivery: { pair_key: Hex; owner: Hex; key: Hex; rkey: string }[];
    lock: { keys: Hex[]; lock: Hex }[];
    lock_candidates: { keys: number; count: number };
  };
  seal: { author: Hex; collection: string; rkey: string; part: Part; key: Hex; salt: Hex; aad: Hex; commitment: Hex; plaintext: Hex; ciphertext: Hex }[];
  grant: { reader_kem_seed: Hex; entry: Hex; owner: Hex; reader: Hex; expect: Hex | 'fail' }[];
  key_record: { record: KeyRecordJson; pinned: Hex; pinned_suite: number; expect: KeyRecordExpect | 'fail' }[];
  head: { record: HeadJson; verification_key: Hex; highest_seen: number; index: Hex; expect: 'ok' | 'fail' }[];
  index: { entries: IndexEntry[]; bytes: Hex; hash: Hex }[];
  delivery_open: { record: BoxJson; owner: Hex; pair_key: Hex; rkey: string; keys: { kind: number; key: Hex }[] }[];
  sealed_open: { record: SealedJson; lock: Hex; author: Hex; rkey: string; content: Hex }[];
  slotted_open: {
    record: SealedJson; lock: Hex; author: Hex; rkey: string; content: Hex; slot_count: number; slot_size: number;
    slots: { index: number; lock: Hex; content: Hex }[];
  }[];
  keyring_open: { record: KeyringJson; passphrase: string; owner: Hex; keyring_key: Hex; cbor: Hex }[];
  records: { collection: string; record: unknown; canonical: Hex; hash: Hex }[];
}

const v = JSON.parse(readFileSync(process.argv[2] ?? '../vectors/suite1.json', 'utf8')) as Vectors;
const NS = v.namespace;
const enc = new TextEncoder();
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const unhex = (s: Hex): Uint8Array => Uint8Array.from(Buffer.from(s, 'hex'));
const eq = (a: Uint8Array, b: Uint8Array): boolean => hex(a) === hex(b);
const b64 = (o: JsonBytes): Uint8Array => Uint8Array.from(Buffer.from(o.$bytes, 'base64'));
const cmp = (a: Uint8Array, b: Uint8Array): number => Buffer.compare(a, b);
const cat = (...a: Uint8Array[]): Uint8Array => {
  const o = new Uint8Array(a.reduce((s, x) => s + x.length, 0));
  let p = 0;
  for (const x of a) { o.set(x, p); p += x.length; }
  return o;
};

// ---- canonical encoding: big-endian integers, length-prefixed byte strings
class Writer {
  private readonly parts: Uint8Array[] = [];
  static tagged(t: string): Writer { return new Writer().bytes(enc.encode(t)); }
  u8(x: number): this { this.parts.push(Uint8Array.of(x)); return this; }
  u32(x: number): this { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, x); this.parts.push(b); return this; }
  u64(x: number): this { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(x)); this.parts.push(b); return this; }
  bytes(b: Uint8Array): this { this.u32(b.length); this.parts.push(b); return this; }
  str(s: string): this { return this.bytes(enc.encode(s)); }
  raw(b: Uint8Array): this { this.parts.push(b); return this; }
  done(): Uint8Array { return cat(...this.parts); }
}
// HKDF info: the tagged label, the suite, then each field length-prefixed.
const info = (label: string, fields: Uint8Array[]): Uint8Array => {
  const w = Writer.tagged(label).u8(1);
  for (const f of fields) w.bytes(f);
  return w.done();
};
const be32 = (x: number): Uint8Array => new Writer().u32(x).done();

// ---- primitives as Veil uses them
// This checker has suite 1 only.
const SUITE = 1;
const requireSuite = (suite: number): void => {
  if (suite !== SUITE) throw new Error('unsupported suite ' + suite);
};
const identityOf = (vk: Uint8Array): Uint8Array => sha384(cat(Uint8Array.of(SUITE), vk));
// Lowercase RFC 4648 base32, without padding.
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const base32 = (b: Uint8Array): string => {
  let bits = 0, val = 0, out = '';
  for (const x of b) {
    // At most 12 bits are pending here, so 16 bits of `val` are enough.
    val = ((val << 8) | x) & 0xffff;
    bits += 8;
    while (bits >= 5) { out += BASE32_ALPHABET[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += BASE32_ALPHABET[(val << (5 - bits)) & 31];
  return out;
};
const unbase32 = (s: string): Uint8Array => {
  let bits = 0, val = 0;
  const out: number[] = [];
  for (const c of s) {
    const x = BASE32_ALPHABET.indexOf(c);
    if (x < 0) throw new Error('base32');
    val = ((val << 5) | x) & 0xffff;
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  // What is left over is padding: fewer than 5 bits, all zero.
  if (bits >= 5 || (val & ((1 << bits) - 1)) !== 0) throw new Error('base32 padding');
  return Uint8Array.from(out);
};
// An address is the suite byte, the identity and a 4-byte checksum in base32,
// then the locator, if there is one.
const addressChecksum = (body: Uint8Array): Uint8Array => sha384(cat(enc.encode('veil/address/v1'), body)).slice(0, 4);
const address = (id: Uint8Array, loc?: string): string => {
  const body = cat(Uint8Array.of(SUITE), id);
  const base = 'veil:' + base32(cat(body, addressChecksum(body)));
  return loc ? `${base}@${loc}` : base;
};
const parseAddress = (s: string): AddressExpect & { locator?: string } => {
  if (!s.startsWith('veil:')) throw new Error('prefix');
  const [text, locator, ...more] = s.slice(5).split('@');
  if (text === undefined || more.length > 0) throw new Error('address');
  if (locator !== undefined && !locator.startsWith('did:')) throw new Error('locator');
  const raw = unbase32(text.toLowerCase());
  if (raw.length !== 1 + 48 + 4) throw new Error('length');
  const body = raw.slice(0, 49);
  if (!eq(raw.slice(49), addressChecksum(body))) throw new Error('checksum');
  const suite = body[0];
  if (suite === undefined) throw new Error('length');
  requireSuite(suite);
  return { suite, identity: hex(body.slice(1)), ...(locator === undefined ? {} : { locator }) };
};
// One key and salt give the AES-256-GCM key, the nonce, and the commitment.
interface Derived { key: Uint8Array; nonce: Uint8Array; commitment: Uint8Array }
const derive = (key: Uint8Array, salt: Uint8Array): Derived => {
  const o = hkdf(sha384, key, salt, info('veil/seal/v1', []), 76);
  return { key: o.slice(0, 32), nonce: o.slice(32, 44), commitment: o.slice(44, 76) };
};
const PART: Record<PartKind, number> = { record: 0, blob: 1, slot: 2, slotted: 3 };
const aad = (author: Uint8Array, coll: string, rkey: string, part: Part = { kind: 'record', index: 0 }): Uint8Array =>
  Writer.tagged('veil/aad/v1').u8(1).raw(author).str(coll).str(rkey).u8(PART[part.kind]).u32(part.index).done();
const open = (key: Uint8Array, salt: Uint8Array, commitment: Uint8Array, ct: Uint8Array, ad: Uint8Array): Uint8Array => {
  const d = derive(key, salt);
  if (!eq(d.commitment, commitment)) throw new Error('commitment');
  return gcm(d.key, d.nonce, ad).decrypt(ct);
};
// Padded content is a 4-byte length, the content, then zeros.
const unpad = (p: Uint8Array): Uint8Array => {
  const n = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(0);
  if (p.slice(4 + n).some((x) => x !== 0)) throw new Error('padding');
  return p.slice(4, 4 + n);
};
const lock = (keys: Uint8Array[]): Uint8Array => {
  const s = [...keys].sort(cmp);
  return hkdf(sha384, cat(...s), undefined, info('veil/lock/v1', [Uint8Array.of(s.length)]), 32);
};
const pairKey = (root: Uint8Array, owner: Uint8Array, reader: Uint8Array, epoch: number): Uint8Array =>
  hkdf(sha384, root, undefined, info('veil/pair/v1', [owner, reader, be32(epoch)]), 32);
const matchedKey = (shared: Uint8Array, author: Uint8Array, reader: Uint8Array): Uint8Array =>
  hkdf(sha384, shared, undefined, info('veil/matched/v1', [author, reader]), 32);
const deliveryKey = (pk: Uint8Array, owner: Uint8Array): Uint8Array =>
  hkdf(sha384, pk, undefined, info('veil/delivery-key/v1', [owner]), 32);
const deliveryRkey = (pk: Uint8Array, owner: Uint8Array): string =>
  base32(hkdf(sha384, pk, undefined, info('veil/delivery-rkey/v1', [owner]), 16));
const hpke = new H.CipherSuite(N.KEM_ML_KEM_1024, H.KDF_HKDF_SHA384, H.AEAD_AES_256_GCM);

// ---- records
const keySigned = (r: KeyRecordJson): Uint8Array => {
  const w = Writer.tagged('veil/key-record/v1').u8(r.suite).bytes(b64(r.verificationKey)).bytes(b64(r.encryptionKey))
    .u64(r.seq).u32(r.predecessors.length);
  for (const p of r.predecessors) w.u8(p.suite).bytes(b64(p.verificationKey)).bytes(b64(p.signature));
  return w.done();
};
const headSigned = (r: HeadJson): Uint8Array =>
  Writer.tagged('veil/head/v1').u8(r.suite).raw(b64(r.identity)).u64(r.counter).str(r.locator).raw(b64(r.indexHash)).done();
const box = (w: Writer, r: BoxJson): Writer => w.raw(b64(r.salt)).raw(b64(r.commitment)).bytes(b64(r.ciphertext));
function canonical(coll: string, record: unknown): Uint8Array {
  switch (coll.slice(NS.length + 1)) {
    case 'key': {
      const r = record as KeyRecordJson;
      return cat(keySigned(r), new Writer().bytes(b64(r.signature)).done());
    }
    case 'head': {
      const r = record as HeadJson;
      return cat(headSigned(r), new Writer().bytes(b64(r.signature)).done());
    }
    case 'grant': {
      const r = record as GrantJson;
      return Writer.tagged('veil/grant-record/v1').u8(r.suite).bytes(b64(r.entries)).done();
    }
    case 'delivery': {
      const r = record as BoxJson;
      return box(Writer.tagged('veil/delivery-record/v1').u8(r.suite), r).done();
    }
    case 'sealed': {
      const r = record as SealedJson;
      const w = box(Writer.tagged('veil/sealed-record/v1').u8(r.suite), r).u32(r.blobs.length);
      for (const b of r.blobs) w.str(b.blob.ref.$link).u64(b.blob.size).raw(b64(b.salt)).raw(b64(b.commitment));
      return w.done();
    }
    case 'keyring': {
      const r = record as KeyringJson;
      const k = r.kdf;
      return box(Writer.tagged('veil/keyring-record/v1').u8(r.suite).str('argon2id').u32(k.memKib).u32(k.iterations)
        .u32(k.parallelism).raw(b64(k.salt)), r).done();
    }
    case 'link': {
      const r = record as LinkJson;
      const w = Writer.tagged('veil/link/v1');
      if ('veil' in r) w.u8(1).str(r.veil);
      else if ('pointer' in r) w.u8(2).raw(b64(r.pointer));
      else w.u8(3).str(r.account);
      return w.done();
    }
    default:
      throw new Error('collection ' + coll);
  }
}
const ctx = (s: string): { context: Uint8Array } => ({ context: enc.encode(s) });
function verifyKeyRecord(r: KeyRecordJson, pinned: Uint8Array, pinnedSuite: number): KeyRecordExpect {
  // Every key in the record, oldest first and ending with the current one.
  // Each has its own suite. This checker has one suite, so it refuses a
  // record that holds a key of any other.
  const chain = [...r.predecessors, r].map((k) => {
    requireSuite(k.suite);
    const vk = b64(k.verificationKey);
    return { suite: k.suite, vk, id: identityOf(vk) };
  });
  if (!ml_dsa87.verify(b64(r.signature), keySigned(r), b64(r.verificationKey), ctx('veil/key/v1'))) throw new Error('self-signature');
  // Every link is checked, not only those after the pinned identity: the
  // first identity is the root that derivations bind, so it must be proven.
  for (const [i, p] of r.predecessors.entries()) {
    const key = chain[i];
    const next = chain[i + 1];
    if (!key || !next) throw new Error('chain');
    if (chain.slice(0, i).some((earlier) => eq(earlier.id, key.id))) throw new Error('chain repeats a key');
    // Each key signed its own suite, and the suite and key that succeeded it.
    const msg = Writer.tagged('veil/succession-message/v1').u8(key.suite).u8(next.suite).bytes(next.vk).done();
    if (!ml_dsa87.verify(b64(p.signature), msg, key.vk, ctx('veil/succession/v1'))) throw new Error('succession');
  }
  const start = chain.findIndex((k) => eq(k.id, pinned));
  const pinnedKey = chain[start];
  if (!pinnedKey) throw new Error('identity');
  // The pinned identity is the identity of a key of the pinned suite.
  if (pinnedKey.suite !== pinnedSuite) throw new Error('pinned under another suite');
  const successions: [Hex, Hex][] = [];
  for (let i = start; i + 1 < chain.length; i++) {
    const from = chain[i];
    const to = chain[i + 1];
    if (!from || !to) throw new Error('chain');
    successions.push([hex(from.id), hex(to.id)]);
  }
  const root = chain[0];
  const last = chain.at(-1);
  if (!root || !last) throw new Error('chain');
  if (chain.slice(0, -1).some((earlier) => eq(earlier.id, last.id))) throw new Error('chain repeats a key');
  return { identity: hex(last.id), root: hex(root.id), successions };
}
const indexBytes = (entries: IndexEntry[]): Uint8Array => {
  const key = (e: IndexEntry): Uint8Array => enc.encode(e.collection + '\0' + e.rkey);
  const s = [...entries].sort((a, b) => cmp(key(a), key(b)));
  const w = Writer.tagged('veil/index/v1').u32(s.length);
  for (const e of s) w.str(e.collection).str(e.rkey).raw(unhex(e.hash));
  return w.done();
};
const sameExpect = (a: KeyRecordExpect, b: KeyRecordExpect): boolean =>
  a.identity === b.identity && a.root === b.root && a.successions.length === b.successions.length &&
  a.successions.every(([f, t], i) => f === b.successions[i]?.[0] && t === b.successions[i]?.[1]);

// ---- run
let ok = 0;
const failed: string[] = [];
const check = async (name: string, f: () => boolean | Promise<boolean>): Promise<void> => {
  try {
    if (await f()) ok++;
    else failed.push(name);
  } catch (e) {
    failed.push(`${name} (${e instanceof Error ? e.message : String(e)})`);
  }
};
const fails = async (f: () => unknown): Promise<boolean> => {
  try { await f(); return false; } catch { return true; }
};

for (const [i, t] of v.identity.entries()) {
  const vk = ml_dsa87.keygen(unhex(t.signing_seed)).publicKey;
  await check(`identity[${i}]`, () => eq(vk, unhex(t.verification_key)) && eq(identityOf(vk), unhex(t.identity)) &&
    address(identityOf(vk)) === t.address && address(identityOf(vk), t.locator) === t.address_with_locator);
}
for (const [i, t] of v.address.entries()) {
  const expect = t.expect;
  await check(`address[${i}]`, async () => {
    if (expect === 'fail') return fails(() => parseAddress(t.address));
    const a = parseAddress(t.address);
    return a.suite === expect.suite && a.identity === expect.identity;
  });
}
for (const [i, t] of v.kem.entries()) {
  await check(`kem[${i}]`, () => eq(ml_kem1024.keygen(unhex(t.seed)).publicKey, unhex(t.encryption_key)));
}
for (const [i, t] of v.derive.pair.entries()) {
  await check(`pair[${i}]`, () => eq(pairKey(unhex(t.pair_root), unhex(t.owner), unhex(t.reader), t.epoch), unhex(t.key)));
}
for (const [i, t] of v.derive.matched.entries()) {
  await check(`matched[${i}]`, () => eq(matchedKey(unhex(t.shared), unhex(t.author), unhex(t.reader)), unhex(t.key)));
}
for (const [i, t] of v.derive.delivery.entries()) {
  await check(`delivery[${i}]`, () => eq(deliveryKey(unhex(t.pair_key), unhex(t.owner)), unhex(t.key)) &&
    deliveryRkey(unhex(t.pair_key), unhex(t.owner)) === t.rkey);
}
for (const [i, t] of v.derive.lock.entries()) {
  await check(`lock[${i}]`, () => eq(lock(t.keys.map(unhex)), unhex(t.lock)));
}
await check('lock_candidates', () => {
  const n = v.derive.lock_candidates.keys;
  return n + (n * (n - 1)) / 2 + (n * (n - 1) * (n - 2)) / 6 === v.derive.lock_candidates.count;
});
for (const [i, t] of v.seal.entries()) {
  const ad = aad(unhex(t.author), t.collection, t.rkey, t.part);
  await check(`seal[${i}]`, () => {
    const d = derive(unhex(t.key), unhex(t.salt));
    return eq(ad, unhex(t.aad)) && eq(d.commitment, unhex(t.commitment)) &&
      eq(gcm(d.key, d.nonce, ad).encrypt(unhex(t.plaintext)), unhex(t.ciphertext));
  });
}
for (const [i, t] of v.grant.entries()) {
  const run = async (): Promise<Uint8Array> => {
    const seed = unhex(t.reader_kem_seed);
    const sk = await hpke.DeserializePrivateKey(seed, true);
    const pk = await hpke.DeserializePublicKey(ml_kem1024.keygen(seed).publicKey);
    const e = unhex(t.entry);
    const pt = await hpke.Open({ privateKey: sk, publicKey: pk }, e.slice(0, 1568), e.slice(1568),
      { info: info('veil/grant/v1', [unhex(t.owner), unhex(t.reader)]) });
    return new Uint8Array(pt);
  };
  const want = t.expect;
  await check(`grant[${i}]`, async () => (want === 'fail' ? fails(run) : eq(await run(), unhex(want))));
}
for (const [i, t] of v.key_record.entries()) {
  const run = (): KeyRecordExpect => verifyKeyRecord(t.record, unhex(t.pinned), t.pinned_suite);
  const want = t.expect;
  await check(`key_record[${i}]`, async () => (want === 'fail' ? fails(run) : sameExpect(run(), want)));
}
for (const [i, t] of v.head.entries()) {
  const run = (): void => {
    const r = t.record;
    const vk = unhex(t.verification_key);
    if (!eq(identityOf(vk), b64(r.identity))) throw new Error('identity');
    if (!ml_dsa87.verify(b64(r.signature), headSigned(r), vk, ctx('veil/head/v1'))) throw new Error('signature');
    if (r.counter < t.highest_seen) throw new Error('rollback');
    if (!eq(sha384(unhex(t.index)), b64(r.indexHash))) throw new Error('index');
  };
  await check(`head[${i}]`, async () => {
    if (t.expect === 'fail') return fails(run);
    run();
    return true;
  });
}
for (const [i, t] of v.index.entries()) {
  await check(`index[${i}]`, () => eq(indexBytes(t.entries), unhex(t.bytes)) && eq(sha384(unhex(t.bytes)), unhex(t.hash)));
}
for (const [i, t] of v.delivery_open.entries()) {
  await check(`delivery_open[${i}]`, () => {
    const r = t.record;
    const owner = unhex(t.owner);
    const pt = open(deliveryKey(unhex(t.pair_key), owner), b64(r.salt), b64(r.commitment), b64(r.ciphertext),
      aad(owner, `${NS}.delivery`, t.rkey));
    // A delivery is a version byte, then 32 slots of a kind byte and a
    // 32-byte key. Kind 0 marks an empty slot.
    if (pt.length !== 1968 || pt[0] !== 1) return false;
    const keys: { kind: number; key: Hex }[] = [];
    for (let s = 0; s < 32; s++) {
      const o = 1 + s * 33;
      const kind = pt[o] ?? 0;
      if (kind !== 0) keys.push({ kind, key: hex(pt.slice(o + 1, o + 33)) });
    }
    return keys.length === t.keys.length && keys.every((k, j) => k.kind === t.keys[j]?.kind && k.key === t.keys[j]?.key);
  });
}
for (const [i, t] of v.sealed_open.entries()) {
  await check(`sealed_open[${i}]`, () => {
    const r = t.record;
    return [1024, 4096, 16384, 65536].includes(b64(r.ciphertext).length) &&
      eq(unpad(open(unhex(t.lock), b64(r.salt), b64(r.commitment), b64(r.ciphertext), aad(unhex(t.author), `${NS}.sealed`, t.rkey))),
        unhex(t.content));
  });
}
for (const [i, t] of v.slotted_open.entries()) {
  await check(`slotted_open[${i}]`, async () => {
    const r = t.record;
    const author = unhex(t.author);
    const at = (part: Part): Uint8Array => aad(author, `${NS}.sealed`, t.rkey, part);
    const outer = (part: Part): Uint8Array =>
      open(unhex(t.lock), b64(r.salt), b64(r.commitment), b64(r.ciphertext), at(part));
    // A record with slots is sealed as part 3, so the plain layout (part 0)
    // does not open it.
    if (!(await fails(() => outer({ kind: 'record', index: 0 })))) return false;
    // body = u8(count) ‖ u32(slot size) ‖ count × slot ‖ content
    const body = unpad(outer({ kind: 'slotted', index: 0 }));
    const count = body[0] ?? 0;
    const size = new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(1);
    if (count !== t.slot_count || size !== t.slot_size) return false;
    // A slot is salt(32) ‖ commitment(32) ‖ ciphertext(size), sealed as part 2.
    const slot = (index: number, lock: Uint8Array): Uint8Array => {
      const s = body.slice(5 + index * (64 + size), 5 + (index + 1) * (64 + size));
      return unpad(open(lock, s.slice(0, 32), s.slice(32, 64), s.slice(64), at({ kind: 'slot', index })));
    };
    if (!eq(body.slice(5 + count * (64 + size)), unhex(t.content))) return false;
    // Each listed slot opens with its lock, and no slot opens with another's.
    for (let index = 0; index < count; index++) {
      for (const l of t.slots) {
        const used = t.slots.find((u) => u.index === index);
        if (used !== undefined && used.lock === l.lock) {
          if (!eq(slot(index, unhex(l.lock)), unhex(used.content))) return false;
        } else if (!(await fails(() => slot(index, unhex(l.lock))))) {
          return false;
        }
      }
    }
    return true;
  });
}
for (const [i, t] of v.keyring_open.entries()) {
  await check(`keyring_open[${i}]`, () => {
    const r = t.record;
    const key = argon2id(enc.encode(t.passphrase), b64(r.kdf.salt), { t: r.kdf.iterations, m: r.kdf.memKib, p: r.kdf.parallelism, dkLen: 32 });
    const pt = open(key, b64(r.salt), b64(r.commitment), b64(r.ciphertext), aad(unhex(t.owner), `${NS}.keyring`, 'self'));
    return eq(key, unhex(t.keyring_key)) && pt.length % 65536 === 65536 - 16 && eq(unpad(pt), unhex(t.cbor));
  });
}
for (const [i, t] of v.records.entries()) {
  await check(`records[${i}]`, () => {
    const c = canonical(t.collection, t.record);
    return eq(c, unhex(t.canonical)) && eq(sha384(c), unhex(t.hash));
  });
}

console.log(`${ok} checks pass, ${failed.length} fail`);
for (const f of failed) console.log('FAIL', f);
process.exit(failed.length ? 1 : 0);
