// How long a key, and how many keys, are read.

import { test } from "node:test";
import assert from "node:assert/strict";
import * as didKey from "../src/did-key.js";
import * as didPeer from "../src/did-peer.js";
import * as mlKem from "../src/ml-kem.js";
import { selectPqKey } from "../src/pq-hybrid.js";
import { X25519, publicKeyOf, selectKey } from "../src/verification-method.js";
import { MAX_BASE58_LEN, MAX_MULTIKEY_LEN, MULTICODEC, base58btcDecode, base58btcEncode, decodeMultikey, encodeMultikey } from "../src/multibase.js";

const DID = "did:web:a.example";
const method = (id, publicKeyMultibase) => ({ id, type: "Multikey", controller: DID, publicKeyMultibase });

test("base58 is read up to MAX_BASE58_LEN characters", () => {
  assert.doesNotThrow(() => base58btcDecode("z".repeat(MAX_BASE58_LEN)));
  assert.throws(() => base58btcDecode("z".repeat(MAX_BASE58_LEN + 1)), /more than the 8192 accepted/);
});

test("the longest keys and signatures fit", () => {
  const signature = new Uint8Array(4627).fill(255); // ML-DSA-87
  const text = base58btcEncode(signature);
  assert.equal(text.length, 6319);
  assert.deepEqual(base58btcDecode(text), signature);
  const key = new Uint8Array(2592).fill(255);
  assert.equal(publicKeyOf(method("#1", encodeMultikey(MULTICODEC.MLDSA87_PUB, key))).crv, "ML-DSA-87");
});

test("a did:peer is resolved up to MAX_DID_LEN characters", () => {
  const key = encodeMultikey(MULTICODEC.ED25519_PUB, new Uint8Array(32).fill(7));
  const kem1024 = encodeMultikey(new Uint8Array([0x8d, 0x24]), new Uint8Array(1568).fill(255));
  const start = `did:peer:2.V${key}.E${kem1024}`;
  assert.doesNotThrow(() => didPeer.resolve(start));
  // A service of the length that is left.
  const upTo = (length) => {
    const left = length - start.length - 2;
    for (let n = 0; ; n++) {
      const s = Buffer.from(JSON.stringify({ t: "dm", s: "x".repeat(n) })).toString("base64url");
      if (s.length >= left) return `${start}.S${s}`;
    }
  };
  const longest = upTo(didPeer.MAX_DID_LEN);
  assert.equal(longest.length, didPeer.MAX_DID_LEN);
  assert.doesNotThrow(() => didPeer.resolve(longest));
  assert.throws(() => didPeer.resolve(`${longest}A`), /more than the 8192 accepted/);
});

test("a long value is refused at once, wherever one is read", () => {
  const long = "z".repeat(1_000_000);
  const start = performance.now();
  assert.throws(() => didKey.resolve(`did:key:${long}`), /accepted/);
  assert.throws(() => didPeer.resolve(`did:peer:2.V${long}`), /accepted/);
  assert.throws(() => publicKeyOf(method("#1", long)), /accepted/);
  assert.ok(performance.now() - start < 200);
});

test("a multikey is read up to MAX_MULTIKEY_LEN characters", () => {
  assert.throws(() => decodeMultikey("z".repeat(MAX_MULTIKEY_LEN + 1)), /more than the 4096 accepted/);
  assert.doesNotThrow(() => decodeMultikey("z".repeat(MAX_MULTIKEY_LEN)));
});

const x25519 = method(`${DID}#good`, encodeMultikey(MULTICODEC.X25519_PUB, new Uint8Array(32).fill(9)));
const pq = method(`${DID}#pq`, mlKem.publicKeyMultibase(mlKem.generateKeyPair().publicKey));
const options = { curves: [X25519] };
const x25519Of = (doc, more) => selectKey(doc, DID, "keyAgreement", { ...options, ...more }).kid;
/** A document with these keys, listed in this order. */
const listing = (...methods) => ({ id: DID, verificationMethod: [...new Set(methods)], keyAgreement: methods.map((m) => m.id) });
const others = (n, text) => Array.from({ length: n }, (_, i) => method(`${DID}#other-${i}`, text));
const ED25519 = encodeMultikey(MULTICODEC.ED25519_PUB, new Uint8Array(32).fill(7));

test("an entry that is listed twice counts twice", () => {
  const [short] = others(1, ED25519);
  const again = (n, m) => listing(...Array(n).fill(m), x25519, pq);
  assert.equal(x25519Of(again(62, short)), x25519.id);
  assert.throws(() => x25519Of(again(63, short)), /more than 64/);
  assert.equal(selectPqKey(again(7, pq), DID).pqKid, pq.id);
  assert.throws(() => selectPqKey(again(8, pq), DID), /more than 8/);
});

test("a relationship is searched up to 64 keys", () => {
  const most = listing(...others(62, ED25519), x25519, pq);
  assert.equal(x25519Of(most), x25519.id);
  assert.equal(selectPqKey(most, DID).pqKid, pq.id);
  const more = listing(...others(63, ED25519), x25519, pq);
  assert.throws(() => x25519Of(more), /more than 64 keyAgreement keys/);
  assert.throws(() => selectPqKey(more, DID), /more than 64 keyAgreement keys/);
  assert.throws(() => x25519Of(more, { kid: x25519.id }), /more than 64 keyAgreement keys/, "a named key");
});

test("up to 8 of them may be long", () => {
  const most = listing(...others(7, "z".repeat(201)), x25519, pq);
  assert.equal(x25519Of(most), x25519.id);
  assert.equal(selectPqKey(most, DID).pqKid, pq.id);
  const more = listing(...others(8, "z".repeat(201)), x25519, pq);
  assert.throws(() => x25519Of(more), /more than 8 keyAgreement keys of over 200 characters/);
  assert.throws(() => selectPqKey(more, DID), /more than 8 keyAgreement keys of over 200 characters/);
  assert.throws(() => x25519Of(more, { kid: x25519.id }), /more than 8 keyAgreement keys/, "a named key");
  assert.equal(x25519Of(listing(...others(62, "z".repeat(200)), x25519, pq)), x25519.id);
});
