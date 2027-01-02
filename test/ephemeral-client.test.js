import { test } from "node:test";
import assert from "node:assert/strict";

import { generateEphemeralClient } from "../src/ephemeral-client.js";

test("generateEphemeralClient: produces a valid X25519 did:key", () => {
  const c = generateEphemeralClient();
  assert.ok(c.did.startsWith("did:key:z"));
  assert.equal(c.privateKey.length, 32);
  assert.equal(c.publicKey.length, 32);
  assert.equal(c.kid, `${c.did}#${c.did.slice("did:key:".length)}`);
  // Two consecutive calls produce different keys.
  const d = generateEphemeralClient();
  assert.notDeepEqual(c.publicKey, d.publicKey);
});
