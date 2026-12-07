// Interop of the opt-in hybrid post-quantum envelope and ML-DSA-65 JWS with
// `affinidi-messaging-didcomm` 0.17.1.
//
// Rust → JS: `test/fixtures/pq-didcomm/rust-vectors.json` holds messages the
// Rust crate made with fixed test keys; JS must derive the same public keys
// and open every message.
//
// JS → Rust: messages JS makes with the same keys are opened by the Rust
// crate through `tools/pq-vectors` (`pq-didcomm-vectors open`). That half
// skips itself when the helper is not built; set `PQ_VECTORS_BIN` to use a
// binary built elsewhere.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import * as b64u from "../src/base64url.js";
import * as jwk from "../src/jwk.js";
import * as mlKem from "../src/ml-kem.js";
import * as x25519 from "../src/x25519.js";
import { unpack } from "../src/unpack.js";
import { packPq } from "../src/pq-hybrid.js";
import { generateKeyPair as mlDsaKeyPair, signMlDsa65, verifyMlDsa65Bound } from "../src/jws-ml-dsa.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(resolve(HERE, "fixtures", "pq-didcomm", "rust-vectors.json"), "utf8"));
const { alice, bob } = V.keys;

const alicePriv = b64u.decode(alice.x25519_private);
const bobPriv = b64u.decode(bob.x25519_private);
const bobPqSeed = b64u.decode(bob.mlkem768_seed);
const aliceSigSeed = b64u.decode(alice.mldsa65_seed);

const bobOpener = {
  kid: bob.kid,
  privateJwk: jwk.privateJwk("X25519", bobPriv, x25519.publicKeyFrom(bobPriv)),
  pqSecretKey: mlKem.generateKeyPair(bobPqSeed).secretKey,
};
const aliceSender = { publicJwk: jwk.publicJwk("X25519", b64u.decode(alice.x25519_public)) };

test("JS derives the Rust public keys and multikeys from the same seeds", () => {
  assert.deepEqual(x25519.publicKeyFrom(alicePriv), b64u.decode(alice.x25519_public));
  assert.deepEqual(x25519.publicKeyFrom(bobPriv), b64u.decode(bob.x25519_public));
  const pq = mlKem.generateKeyPair(bobPqSeed);
  assert.equal(mlKem.publicKeyMultibase(pq.publicKey), bob.mlkem768_public_multibase);
  assert.equal(mlKem.secretKeyMultibase(pq.secretKey), bob.mlkem768_private_multibase);
  assert.deepEqual(mlDsaKeyPair(aliceSigSeed).publicKey, b64u.decode(alice.mldsa65_public));
});

test("Rust → JS: hybrid authcrypt opens and is bound to Alice", async () => {
  const out = await unpack(V.authcrypt_pq, bobOpener, aliceSender);
  assert.deepEqual(out.message, JSON.parse(V.plaintext));
  assert.equal(out.postQuantum, true);
  assert.equal(out.authenticated, true);
  assert.equal(out.senderKid, alice.kid);
});

test("Rust → JS: hybrid anoncrypt opens", async () => {
  const out = await unpack(V.anoncrypt_pq, bobOpener);
  assert.deepEqual(out.message, JSON.parse(V.plaintext));
  assert.equal(out.postQuantum, true);
  assert.equal(out.authenticated, false);
});

test("Rust → JS: the ML-DSA-65 JWS verifies", () => {
  const out = verifyMlDsa65Bound(V.ml_dsa_65_jws, alice.sig_kid, b64u.decode(alice.mldsa65_public));
  assert.equal(new TextDecoder().decode(out.payload), V.plaintext);
});

test("Rust → JS: a Rust envelope does not open without Bob's ML-KEM key", async () => {
  await assert.rejects(unpack(V.anoncrypt_pq, { ...bobOpener, pqSecretKey: undefined }), /ML-KEM-768 key/);
  await assert.rejects(unpack(V.anoncrypt_pq, { ...bobOpener, pqSecretKey: mlKem.generateKeyPair().secretKey }));
});

const HELPER =
  process.env.PQ_VECTORS_BIN ||
  resolve(process.env.CARGO_TARGET_DIR || resolve(HERE, "..", "tools", "pq-vectors", "target"), "debug", "pq-didcomm-vectors");

function rustOpen(kind, message) {
  const r = spawnSync(HELPER, ["open"], { input: JSON.stringify({ kind, message }), encoding: "utf8" });
  if (r.status !== 0) throw new Error(`pq-didcomm-vectors exited ${r.status}: ${r.stderr}`);
  return JSON.parse(r.stdout);
}

if (!existsSync(HELPER)) {
  test("JS → Rust: pq-didcomm-vectors helper not built — skipping", { skip: true }, () => {});
} else {
  const message = JSON.parse(V.plaintext);
  const recipient = {
    kid: bob.kid,
    publicJwk: jwk.publicJwk("X25519", b64u.decode(bob.x25519_public)),
    pqKid: bob.pq_kid,
    pqPublicKey: mlKem.fromMultibase(bob.mlkem768_public_multibase).key,
  };

  test("JS → Rust: hybrid authcrypt opens in affinidi-messaging-didcomm", async () => {
    const jwe = await packPq({
      message,
      sender: { kid: alice.kid, privateJwk: jwk.privateJwk("X25519", alicePriv, x25519.publicKeyFrom(alicePriv)) },
      recipient,
    });
    const out = rustOpen("authcrypt_pq", jwe);
    assert.equal(out.ok, true, out.error);
    assert.deepEqual(JSON.parse(out.plaintext), message);
  });

  test("JS → Rust: hybrid anoncrypt opens in affinidi-messaging-didcomm", async () => {
    const out = rustOpen("anoncrypt_pq", await packPq({ message, recipient }));
    assert.equal(out.ok, true, out.error);
    assert.deepEqual(JSON.parse(out.plaintext), message);
  });

  test("JS → Rust: the ML-DSA-65 JWS verifies in affinidi-messaging-didcomm", () => {
    const jws = signMlDsa65(new TextEncoder().encode(V.plaintext), alice.sig_kid, aliceSigSeed);
    const out = rustOpen("ml_dsa_65_jws", jws);
    assert.equal(out.ok, true, out.error);
    assert.equal(out.plaintext, V.plaintext);
  });

  test("JS → Rust: a tampered JS envelope is refused by Rust", async () => {
    const v = JSON.parse(await packPq({ message, recipient }));
    const ct = b64u.decode(v.recipients[0].header.ek);
    ct[0] ^= 1;
    v.recipients[0].header.ek = b64u.encode(ct);
    assert.equal(rustOpen("anoncrypt_pq", JSON.stringify(v)).ok, false);
  });
}
