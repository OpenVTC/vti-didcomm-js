// The same DID documents are accepted as by affinidi-did-common.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { base58btcEncode } from "../src/multibase.js";
import { createResolver } from "../src/resolver.js";
import { checkKeyLimits, listedKeys, selectKey } from "../src/verification-method.js";
import { cases } from "./fixtures/key-limits/cases.js";

const verdicts = JSON.parse(readFileSync(new URL("./fixtures/key-limits/rust-verdicts.json", import.meta.url), "utf8"));
const named = (name) => cases.find((c) => c.name === name);

const ed25519Multikey = (byte) => `z${base58btcEncode(new Uint8Array([0xed, 0x01, ...new Uint8Array(32).fill(byte)]))}`;

const verdict = (document, did) => {
  try {
    checkKeyLimits(document, did);
    return "accepted";
  } catch (e) {
    const [, max, list, long] = e.message.match(/ lists more than (\d+) (\w+) keys( of over 200 characters)?$/);
    return { list, long: long !== undefined, max: Number(max) };
  }
};

test("the Rust library answered for these documents", () => {
  const hash = (document) => createHash("sha256").update(JSON.stringify(document)).digest("hex");
  assert.deepEqual(
    cases.map((c) => [c.name, hash(c.document)]),
    verdicts.map((v) => [v.name, v.sha256]),
  );
});

for (const [i, { name, did, document }] of cases.entries()) {
  test(`as in Rust: ${name}`, () => assert.deepEqual(verdict(document, did), verdicts[i].rust));
}

test("a reader gets the methods that were counted", () => {
  const isLong = (vm) => vm?.publicKeyMultibase?.length > 200;
  for (const { name, did, document } of cases.filter((_, i) => verdicts[i].rust === "accepted")) {
    for (const list of ["authentication", "assertionMethod", "keyAgreement", "capabilityInvocation", "capabilityDelegation"]) {
      assert.ok(listedKeys(document, did, list).filter(({ vm }) => isLong(vm)).length <= 8, `${name}, ${list}`);
    }
  }
});

test("of two methods with one id, however it is written, a reader gets the first", () => {
  const did = "did:web:keys.example";
  const method = (id, key) => ({ id, type: "Multikey", controller: did, publicKeyMultibase: ed25519Multikey(key) });
  const spellings = ["k", "#k", `${did}#k`];
  for (const first of spellings) {
    for (const second of spellings) {
      for (const entry of spellings) {
        const document = { id: did, verificationMethod: [method(first, 1), method(second, 2)], authentication: [entry] };
        for (const options of [{}, { kid: `${did}#k` }]) {
          const { kid, publicKey } = selectKey(document, did, "authentication", options);
          assert.deepEqual([kid, publicKey[0]], [`${did}#k`, 1], `${first} ${second} ${entry}`);
        }
      }
    }
  }
});

test("a document over a limit in another list gives no key, a named one neither", () => {
  const { did, document } = named("capabilityDelegation: 65 keys");
  const kid = `${did}#k0`;
  const doc = { ...document, keyAgreement: [kid], authentication: [kid] };
  const refused = /lists more than 64 capabilityDelegation keys/;
  assert.throws(() => selectKey(doc, did, "authentication"), refused);
  assert.throws(() => selectKey(doc, did, "authentication", { kid }), refused);
  assert.throws(() => listedKeys(doc, did, "keyAgreement"), refused);
});

test("the resolver refuses such a document, and does not cache it", async () => {
  let document = named("321 methods").document;
  let calls = 0;
  const resolve = async () => (calls++, { didDocument: document, didResolutionMetadata: {}, didDocumentMetadata: {} });
  const resolver = createResolver({ web: { resolve } });
  const { did } = named("321 methods");
  await assert.rejects(resolver.resolve(did), /lists more than 320 verificationMethod keys/);
  await assert.rejects(resolver.resolve(did, { versionTime: new Date() }), /lists more than 320/);
  assert.equal(resolver.size(), 0);
  document = named("320 methods, 40 long").document;
  assert.equal((await resolver.resolve(did)).didDocument, document);
  assert.equal(calls, 3);
});

test("the resolver counts references relative to the DID without its query", async () => {
  const { did, document } = named("relative references, 9");
  const resolver = createResolver({ web: { resolve: async () => ({ didDocument: document }) } });
  await assert.rejects(resolver.resolve(`${did}?versionId=3`), /lists more than 8 authentication keys/);
});

test("a large document is refused at once", () => {
  const { did, document } = named("one long key 9 times");
  const start = performance.now();
  assert.throws(() => checkKeyLimits({ ...document, keyAgreement: Array(40_000).fill(`${did}#k0`) }, did), /more than 64/);
  checkKeyLimits(named("every list full").document, did);
  assert.ok(performance.now() - start < 1000);
});
