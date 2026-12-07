// Opt-in hybrid post-quantum envelope, ML-KEM-768 keys, ML-DSA-65 JWS and
// DID-document opt-in detection. Interop with the Rust crate is in
// `pq-interop-rust.test.js`.

import { test } from "node:test";
import assert from "node:assert/strict";

import * as b64u from "../src/base64url.js";
import * as jwk from "../src/jwk.js";
import * as mlKem from "../src/ml-kem.js";
import * as multibase from "../src/multibase.js";
import * as x25519 from "../src/x25519.js";
import * as p256 from "../src/p256.js";
import { pack } from "../src/pack.js";
import { packAnoncrypt } from "../src/anoncrypt.js";
import { recipientPqKid, unpack } from "../src/unpack.js";
import {
  ALG_ANONCRYPT_PQ,
  ALG_AUTHCRYPT_PQ,
  PQ_HYBRID_PROFILE,
  advertisesPqHybrid,
  apv,
  packPq,
  recipientPqKey,
  selectPqKey,
  senderOptsIn,
} from "../src/pq-hybrid.js";
import { generateKeyPair as mlDsaKeyPair, signMlDsa65, verifyMlDsa65Bound } from "../src/jws-ml-dsa.js";

const ALICE = "did:example:alice";
const BOB = "did:example:bob";

function party(did, crv = "X25519") {
  const kp = crv === "X25519" ? x25519.generateKeyPair() : p256.generateKeyPair();
  const pq = mlKem.generateKeyPair();
  return {
    did,
    kid: `${did}#key-ka`,
    pqKid: `${did}#key-pq`,
    privateJwk: jwk.privateJwk(crv, kp.privateKey, kp.publicKey),
    publicJwk: jwk.publicJwk(crv, kp.publicKey),
    pq,
  };
}

const asRecipient = (p) => ({ kid: p.kid, publicJwk: p.publicJwk, pqKid: p.pqKid, pqPublicKey: p.pq.publicKey });
const opener = (p) => ({ kid: p.kid, privateJwk: p.privateJwk, pqSecretKey: p.pq.secretKey });
const header = (jwe) => JSON.parse(new TextDecoder().decode(b64u.decode(JSON.parse(jwe).protected)));
const msg = (from) => ({ id: "m-1", type: "https://example.com/t", from, to: [BOB], body: { hi: "pq" } });

// ─── ML-KEM-768 ─────────────────────────────────────────────────────────

test("ML-KEM-768: sizes, determinism, round trip, wrong key", () => {
  const seed = new Uint8Array(64).fill(3);
  const a = mlKem.generateKeyPair(seed);
  const b = mlKem.generateKeyPair(seed);
  assert.equal(a.publicKey.length, 1184);
  assert.equal(a.secretKey.length, 2400);
  assert.deepEqual(a.publicKey, b.publicKey);
  assert.deepEqual(mlKem.publicKeyOf(a.secretKey), a.publicKey);

  const { cipherText, sharedSecret } = mlKem.encapsulate(a.publicKey);
  assert.equal(cipherText.length, 1088);
  assert.deepEqual(mlKem.decapsulate(cipherText, a.secretKey), sharedSecret);
  assert.deepEqual(mlKem.decapsulate(cipherText, seed), sharedSecret, "a seed works as the secret key");
  assert.notDeepEqual(mlKem.decapsulate(cipherText, mlKem.generateKeyPair().secretKey), sharedSecret);
});

test("ML-KEM-768: lengths are checked and a tampered expanded key is refused", () => {
  const kp = mlKem.generateKeyPair();
  assert.throws(() => mlKem.encapsulate(kp.publicKey.subarray(1)), /1184 bytes/);
  assert.throws(() => mlKem.decapsulate(new Uint8Array(10), kp.secretKey), /1088 bytes/);
  assert.throws(() => mlKem.secretKeyFrom(new Uint8Array(10)), /seed or 2400-byte/);
  const tampered = kp.secretKey.slice();
  tampered[2400 - 40] ^= 1; // inside H(ek)
  assert.throws(() => mlKem.secretKeyFrom(tampered), /hash check/);
  const bad = kp.publicKey.slice();
  bad[0] = 0xff;
  bad[1] = 0xff; // a coefficient ≥ q
  assert.throws(() => mlKem.encapsulate(bad), /modulus/);
});

test("ML-KEM-768: multikey round trip", () => {
  const kp = mlKem.generateKeyPair();
  const pub = mlKem.publicKeyMultibase(kp.publicKey);
  assert.deepEqual(mlKem.fromMultibase(pub), { kind: "public", key: kp.publicKey });
  const sec = mlKem.secretKeyMultibase(kp.secretKey);
  assert.deepEqual(mlKem.fromMultibase(sec), { kind: "secret", key: kp.secretKey });
});

// ─── Envelope ───────────────────────────────────────────────────────────

for (const crv of ["X25519", "P-256"]) {
  test(`hybrid authcrypt round trip (${crv})`, async () => {
    const alice = party(ALICE, crv);
    const bob = party(BOB, crv);
    const jwe = await packPq({
      message: msg(ALICE),
      sender: { kid: alice.kid, privateJwk: alice.privateJwk },
      recipient: asRecipient(bob),
    });
    const h = header(jwe);
    assert.equal(h.alg, ALG_AUTHCRYPT_PQ);
    assert.equal(h.skid, alice.kid);
    assert.deepEqual(b64u.decode(h.apv), await apv([bob.kid, bob.pqKid]));
    const entry = JSON.parse(jwe).recipients[0].header;
    assert.equal(entry.pq_kid, bob.pqKid);
    assert.equal(b64u.decode(entry.ek).length, 1088);
    assert.equal(recipientPqKid(jwe, bob.kid), bob.pqKid);

    const out = await unpack(jwe, opener(bob), { publicJwk: alice.publicJwk });
    assert.deepEqual(out.message.body, { hi: "pq" });
    assert.equal(out.authenticated, true);
    assert.equal(out.postQuantum, true);
    assert.equal(out.senderDid, ALICE);
  });
}

test("hybrid anoncrypt round trip", async () => {
  const bob = party(BOB);
  const jwe = await packPq({ message: msg(undefined), recipient: asRecipient(bob) });
  const h = header(jwe);
  assert.equal(h.alg, ALG_ANONCRYPT_PQ);
  assert.equal(h.skid, undefined);
  assert.equal(h.apu, undefined);
  const out = await unpack(jwe, opener(bob));
  assert.equal(out.authenticated, false);
  assert.equal(out.postQuantum, true);
});

test("classical envelopes carry no PQ fields and report postQuantum false", async () => {
  const alice = party(ALICE);
  const bob = party(BOB);
  const authcrypt = await pack({
    message: msg(ALICE),
    sender: { kid: alice.kid, privateJwk: alice.privateJwk },
    recipient: { kid: bob.kid, publicJwk: bob.publicJwk },
  });
  const anon = await packAnoncrypt({ message: msg(undefined), recipient: { kid: bob.kid, publicJwk: bob.publicJwk } });
  for (const jwe of [authcrypt, anon]) {
    assert.ok(!jwe.includes("pq_kid") && !jwe.includes('"ek"'));
    assert.equal(recipientPqKid(jwe, bob.kid), null);
  }
  // A classical envelope opens with or without an ML-KEM key.
  const out = await unpack(authcrypt, opener(bob), { publicJwk: alice.publicJwk });
  assert.equal(out.postQuantum, false);
});

test("a hybrid envelope needs the ML-KEM key, and each half alone fails", async () => {
  const bob = party(BOB);
  const jwe = await packPq({ message: msg(undefined), recipient: asRecipient(bob) });
  await assert.rejects(unpack(jwe, { kid: bob.kid, privateJwk: bob.privateJwk }), /ML-KEM-768 key/);
  await assert.rejects(unpack(jwe, { ...opener(bob), pqSecretKey: mlKem.generateKeyPair().secretKey }));
  const wrongKa = party(BOB);
  await assert.rejects(unpack(jwe, { ...opener(wrongKa), pqSecretKey: bob.pq.secretKey }));
  await assert.rejects(unpack(jwe, { ...opener(bob), pqKid: "did:example:bob#other" }), /names ML-KEM key/);
});

test("a tampered, truncated or missing ek is refused", async () => {
  const bob = party(BOB);
  const jwe = await packPq({ message: msg(undefined), recipient: asRecipient(bob) });
  const tamper = (f) => {
    const v = JSON.parse(jwe);
    f(v.recipients[0].header);
    return JSON.stringify(v);
  };
  const flipped = tamper((h) => {
    const ct = b64u.decode(h.ek);
    ct[10] ^= 1;
    h.ek = b64u.encode(ct);
  });
  await assert.rejects(unpack(flipped, opener(bob)));
  await assert.rejects(unpack(tamper((h) => (h.ek = "AAAA")), opener(bob)), /1088 bytes/);
  await assert.rejects(unpack(tamper((h) => delete h.ek), opener(bob)), /no `ek`/);
  await assert.rejects(unpack(tamper((h) => delete h.pq_kid), opener(bob)), /no `pq_kid`/);
});

test("hybrid authcrypt binds the sender", async () => {
  const alice = party(ALICE);
  const bob = party(BOB);
  const mallory = party("did:example:mallory");
  const jwe = await packPq({
    message: msg(ALICE),
    sender: { kid: alice.kid, privateJwk: alice.privateJwk },
    recipient: asRecipient(bob),
  });
  await assert.rejects(unpack(jwe, opener(bob)), /sender.publicJwk required/);
  await assert.rejects(unpack(jwe, opener(bob), { publicJwk: mallory.publicJwk }));
  // `from` must be the skid's DID.
  const forged = await packPq({
    message: msg("did:example:mallory"),
    sender: { kid: alice.kid, privateJwk: alice.privateJwk },
    recipient: asRecipient(bob),
  });
  await assert.rejects(unpack(forged, opener(bob), { publicJwk: alice.publicJwk }), { code: "E_SENDER_MISMATCH" });
});

// ─── ML-DSA-65 JWS ──────────────────────────────────────────────────────

test("ML-DSA-65 JWS round trip and kid / alg / key binding", () => {
  const KID = `${ALICE}#key-mldsa`;
  const { seed, publicKey } = mlDsaKeyPair();
  const payload = new TextEncoder().encode('{"type":"pq"}');
  const jws = signMlDsa65(payload, KID, seed);
  const sig = JSON.parse(jws).signatures[0];
  assert.equal(b64u.decode(sig.signature).length, 3309);
  assert.equal(JSON.parse(new TextDecoder().decode(b64u.decode(sig.protected))).alg, "ML-DSA-65");

  const out = verifyMlDsa65Bound(jws, KID, publicKey);
  assert.deepEqual(out.payload, payload);
  assert.equal(out.signerKid, KID);

  assert.throws(() => verifyMlDsa65Bound(jws, `${ALICE}#other`, publicKey), { code: "E_SIGNER_BINDING" });
  assert.throws(() => verifyMlDsa65Bound(jws, KID, mlDsaKeyPair().publicKey), { code: "E_VERIFICATION" });

  const v = JSON.parse(jws);
  v.payload = b64u.encode(new TextEncoder().encode('{"type":"evil"}'));
  assert.throws(() => verifyMlDsa65Bound(JSON.stringify(v), KID, publicKey), { code: "E_VERIFICATION" });

  const eddsa = JSON.parse(jws);
  eddsa.signatures[0].protected = b64u.encode(
    new TextEncoder().encode(JSON.stringify({ typ: "application/didcomm-signed+json", alg: "EdDSA", kid: KID })),
  );
  assert.throws(() => verifyMlDsa65Bound(JSON.stringify(eddsa), KID, publicKey), { code: "E_UNSUPPORTED_ALG" });
});

// ─── DID document opt-in ────────────────────────────────────────────────

function didDoc({ pqKey = true, service } = {}) {
  const x = x25519.generateKeyPair();
  const doc = { id: BOB, verificationMethod: [], keyAgreement: [`${BOB}#key-ka`] };
  doc.verificationMethod.push({
    id: `${BOB}#key-ka`,
    type: "Multikey",
    controller: BOB,
    publicKeyMultibase: multibase.encodeMultikey(multibase.MULTICODEC.X25519_PUB, x.publicKey),
  });
  if (pqKey) {
    doc.verificationMethod.push({
      id: `${BOB}#key-pq`,
      type: "Multikey",
      controller: BOB,
      publicKeyMultibase: mlKem.publicKeyMultibase(mlKem.generateKeyPair().publicKey),
    });
    doc.keyAgreement.push(`${BOB}#key-pq`);
  }
  if (service) doc.service = [service];
  return doc;
}

const svc = (endpoint, extra = {}) => ({ id: `${BOB}#didcomm`, type: "DIDCommMessaging", serviceEndpoint: endpoint, ...extra });

test("opt-in needs both the ML-KEM key and the accept profile", () => {
  const both = didDoc({ service: svc({ uri: "https://x", accept: ["didcomm/v2", PQ_HYBRID_PROFILE] }) });
  assert.equal(recipientPqKey(both, BOB).pqKid, `${BOB}#key-pq`);
  assert.equal(senderOptsIn(both, BOB), true);

  assert.equal(recipientPqKey(didDoc({ service: svc({ uri: "https://x", accept: ["didcomm/v2"] }) }), BOB), null);
  assert.equal(recipientPqKey(didDoc({ pqKey: false, service: svc({ uri: "https://x", accept: [PQ_HYBRID_PROFILE] }) }), BOB), null);
  assert.equal(recipientPqKey(didDoc({}), BOB), null);
});

test("the accept profile is read from an endpoint array and the legacy service-level accept", () => {
  assert.ok(advertisesPqHybrid(didDoc({ service: svc([{ uri: "https://a" }, { uri: "https://b", accept: [PQ_HYBRID_PROFILE] }]) })));
  assert.ok(advertisesPqHybrid(didDoc({ service: svc("https://x", { accept: [PQ_HYBRID_PROFILE] }) })));
  assert.ok(advertisesPqHybrid(didDoc({ service: { ...svc({ uri: "https://x", accept: [PQ_HYBRID_PROFILE] }), type: ["DIDCommMessaging"] } })));
  // Only DIDCommMessaging services count.
  assert.ok(!advertisesPqHybrid(didDoc({ service: { ...svc({ uri: "https://x", accept: [PQ_HYBRID_PROFILE] }), type: "LinkedDomains" } })));
});

test("an invalid ML-KEM key is skipped, and relative ids resolve", () => {
  const doc = didDoc({ pqKey: false });
  const bad = new Uint8Array(1184).fill(0xff); // coefficients ≥ q
  doc.verificationMethod.push({ id: "#key-bad", type: "Multikey", publicKeyMultibase: mlKem.publicKeyMultibase(bad) });
  const good = mlKem.generateKeyPair().publicKey;
  doc.verificationMethod.push({ id: "#key-pq2", type: "Multikey", publicKeyMultibase: mlKem.publicKeyMultibase(good) });
  doc.keyAgreement.push("#key-bad", "#key-pq2");
  const sel = selectPqKey(doc, BOB);
  assert.equal(sel.pqKid, `${BOB}#key-pq2`);
  assert.deepEqual(sel.pqPublicKey, good);
});
