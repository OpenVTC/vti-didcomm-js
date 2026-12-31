// How long a key, and how many keys, are read.

import { test } from "node:test";
import assert from "node:assert/strict";
import * as didKey from "../src/did-key.js";
import * as didPeer from "../src/did-peer.js";
import * as mlKem from "../src/ml-kem.js";
import { selectPqKey } from "../src/pq-hybrid.js";
import { MAX_ENTRIES_READ, X25519, publicKeyOf, selectKey } from "../src/verification-method.js";
import { MAX_BASE58_LEN, MULTICODEC, base58btcDecode, base58btcEncode, encodeMultikey } from "../src/multibase.js";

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

test("each listed key is read once, up to MAX_ENTRIES_READ", () => {
  const x25519 = method(`${DID}#good`, encodeMultikey(MULTICODEC.X25519_PUB, new Uint8Array(32).fill(9)));
  const { publicKey } = mlKem.generateKeyPair();
  const pq = method(`${DID}#pq`, mlKem.publicKeyMultibase(publicKey));
  const other = (i) => method(`${DID}#other-${i}`, encodeMultikey(MULTICODEC.MLDSA87_PUB, new Uint8Array(2592).fill(255)));
  const others = Array.from({ length: MAX_ENTRIES_READ }, (_, i) => other(i));
  const doc = (...ids) => ({ id: DID, verificationMethod: [x25519, pq, ...others], keyAgreement: ids.map((i) => `${DID}#${i}`) });
  const options = { curves: [X25519] };

  const start = performance.now();
  const repeated = Array(20_000).fill("other-0");
  assert.equal(selectKey(doc(...repeated, "good"), DID, "keyAgreement", options).kid, x25519.id);
  assert.equal(selectPqKey(doc(...repeated, "pq"), DID).pqKid, pq.id);
  assert.ok(performance.now() - start < 2_000);

  const ids = others.map((_, i) => `other-${i}`);
  assert.equal(selectKey(doc(...ids.slice(1), "good"), DID, "keyAgreement", options).kid, x25519.id);
  assert.throws(() => selectKey(doc(...ids, "good"), DID, "keyAgreement", options), /the first 64 keyAgreement entries/);
  assert.equal(selectKey(doc(...ids, "good"), DID, "keyAgreement", { ...options, kid: x25519.id }).kid, x25519.id, "a named key");
  assert.equal(selectPqKey(doc(...ids.slice(1), "pq"), DID).pqKid, pq.id);
  assert.throws(() => selectPqKey(doc(...ids, "pq"), DID), /more than 64/);
});
