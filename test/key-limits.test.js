// The same DID documents are accepted as by affinidi-did-common.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createResolver } from "../src/resolver.js";
import { checkKeyLimits, listedKeys, selectKey } from "../src/verification-method.js";
import { cases } from "./fixtures/key-limits/cases.js";

const verdicts = JSON.parse(readFileSync(new URL("./fixtures/key-limits/rust-verdicts.json", import.meta.url), "utf8"));
const named = (name) => cases.find((c) => c.name === name);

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
