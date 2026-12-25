// ML-DSA verification methods (FIPS 204): `Multikey` with the `mldsa-44-pub`
// (0x1210), `mldsa-65-pub` (0x1211) and `mldsa-87-pub` (0x1212) multicodecs,
// and RFC 9964 `AKP` JWKs. The DID document is the one VTI's `vta-signing`
// (PR #3508) writes for a hybrid VTA (`fixtures/ml-dsa-keys/rust-vectors.json`);
// each key is regenerated here from its seed, so a multicodec or a length
// that disagreed with the Rust side would fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve as pathResolve } from "node:path";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

import * as b64u from "../src/base64url.js";
import * as multibase from "../src/multibase.js";
import {
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  isMlDsa,
  publicKeyOf,
  selectKey,
} from "../src/verification-method.js";

const V = JSON.parse(
  readFileSync(pathResolve(import.meta.dirname, "fixtures", "ml-dsa-keys", "rust-vectors.json"), "utf8"),
);
const DOC = V.didDocument;
const DID = V.did;
const byId = (f) => DOC.verificationMethod.find((vm) => vm.id === `${DID}#${f}`);
const SETS = { [ML_DSA_44]: ml_dsa44, [ML_DSA_65]: ml_dsa65, [ML_DSA_87]: ml_dsa87 };
const LEN = { [ML_DSA_44]: 1312, [ML_DSA_65]: 1952, [ML_DSA_87]: 2592 };
const publicOf = (crv) => SETS[crv].keygen(new Uint8Array(32).fill(V.seeds[crv])).publicKey;

test("publicKeyOf: reads the Rust-made ML-DSA-44 / -65 / -87 multikeys", () => {
  for (const [frag, crv] of [["key-44", ML_DSA_44], ["key-65", ML_DSA_65], ["key-87", ML_DSA_87]]) {
    const key = publicKeyOf(byId(frag));
    assert.equal(key.crv, crv);
    assert.equal(key.publicKey.length, LEN[crv]);
    assert.deepEqual(key.publicKey, publicOf(crv), `${crv} key matches its seed`);
    assert.ok(isMlDsa(key.crv));
  }
});

test("multibase: the ML-DSA multicodecs are 0x1210 / 0x1211 / 0x1212", () => {
  assert.deepEqual([...multibase.MULTICODEC.MLDSA44_PUB], [0x90, 0x24]);
  assert.deepEqual([...multibase.MULTICODEC.MLDSA65_PUB], [0x91, 0x24]);
  assert.deepEqual([...multibase.MULTICODEC.MLDSA87_PUB], [0x92, 0x24]);
  const { codec } = multibase.decodeMultikey(byId("key-65").publicKeyMultibase);
  assert.deepEqual(codec, multibase.MULTICODEC.MLDSA65_PUB);
});

test("publicKeyOf: reads an RFC 9964 AKP JWK, the same key as its multikey", () => {
  const key = publicKeyOf(byId("key-65-jwk"));
  assert.equal(key.crv, ML_DSA_65);
  assert.deepEqual(key.publicKey, publicKeyOf(byId("key-65")).publicKey);
  const k44 = publicOf(ML_DSA_44);
  assert.equal(
    publicKeyOf({ id: "#a", type: "JsonWebKey2020", publicKeyJwk: { kty: "AKP", alg: "ML-DSA-44", pub: b64u.encode(k44) } }).crv,
    ML_DSA_44,
  );
});

test("selectKey: chooses an ML-DSA authentication key by id or by curve, with its AKP JWK", () => {
  const named = selectKey(DOC, DID, "authentication", { kid: `${DID}#key-87` });
  assert.equal(named.crv, ML_DSA_87);
  assert.deepEqual(named.publicJwk, { kty: "AKP", alg: "ML-DSA-87", pub: b64u.encode(publicOf(ML_DSA_87)) });
  assert.equal(selectKey(DOC, DID, "authentication", { curves: [ML_DSA_65] }).kid, `${DID}#key-65`);
  assert.equal(selectKey(DOC, DID, "authentication", { curves: ["Ed25519"] }).kid, `${DID}#key-0`);
  // A named ML-DSA key is refused where another curve is wanted, never substituted.
  assert.throws(
    () => selectKey(DOC, DID, "authentication", { kid: `${DID}#key-65`, curves: ["Ed25519"] }),
    /is ML-DSA-65, not Ed25519/,
  );
  // Listed only under authentication: not an assertionMethod key.
  assert.throws(() => selectKey(DOC, DID, "assertionMethod", { kid: `${DID}#key-65` }), /lists no assertionMethod key/);
});

test("publicKeyOf: fails closed on an ML-DSA key it cannot read unambiguously", () => {
  const k65 = publicOf(ML_DSA_65);
  const pub = b64u.encode(k65);
  const mk = (codec, bytes) => multibase.encodeMultikey(codec, bytes);
  const cases = [
    // A key of another parameter set's length under a codec.
    [{ id: "#a", type: "Multikey", publicKeyMultibase: mk(multibase.MULTICODEC.MLDSA44_PUB, k65) }, /ML-DSA-44 key must be 1312 bytes, got 1952/],
    [{ id: "#a", type: "Multikey", publicKeyMultibase: mk(multibase.MULTICODEC.MLDSA87_PUB, k65) }, /ML-DSA-87 key must be 2592 bytes/],
    // An ML-DSA key is not an Ed25519 verification key.
    [{ id: "#a", type: "Ed25519VerificationKey2020", publicKeyMultibase: mk(multibase.MULTICODEC.MLDSA65_PUB, k65) }, /holding a ML-DSA-65 key/],
    // AKP: alg must name the set, `pub` its length, and no private member.
    [{ id: "#a", type: "JsonWebKey", publicKeyJwk: { kty: "AKP", alg: "ML-DSA-44", pub } }, /ML-DSA-44 key must be 1312 bytes/],
    [{ id: "#a", type: "JsonWebKey", publicKeyJwk: { kty: "AKP", alg: "EdDSA", pub } }, /AKP key with alg "EdDSA"/],
    [{ id: "#a", type: "JsonWebKey", publicKeyJwk: { kty: "AKP", pub } }, /AKP key with alg undefined/],
    [{ id: "#a", type: "JsonWebKey", publicKeyJwk: { kty: "AKP", alg: "ML-DSA-65" } }, /'pub' must be a string/],
    [{ id: "#a", type: "JsonWebKey", publicKeyJwk: { kty: "AKP", alg: "ML-DSA-65", pub: "A" } }, /not base64url/],
    [{ id: "#a", type: "JsonWebKey", publicKeyJwk: { kty: "AKP", alg: "ML-DSA-65", pub, priv: "AAAA" } }, /private key material/],
    // AKP is a JWK form only; a multikey type carrying one is refused.
    [{ id: "#a", type: "Multikey", publicKeyJwk: { kty: "AKP", alg: "ML-DSA-65", pub } }, /without publicKeyMultibase/],
    [{ ...byId("key-65"), revoked: "2026-12-01T00:00:00Z" }, /revoked/],
  ];
  for (const [vm, pattern] of cases) {
    assert.throws(() => publicKeyOf(vm), pattern, JSON.stringify(vm).slice(0, 120));
  }
});
