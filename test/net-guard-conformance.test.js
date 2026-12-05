// Shared egress-guard conformance vectors.
//
// test/fixtures/net-guard/egress-vectors.v1.json is a verbatim copy of
// affinidi-net-guard's `conformance/egress-vectors.v1.json` (0.1.4). When the
// crate changes that file, copy it again and port the change; a vector that
// disagrees is a bug in one of the two guards, never one to delete.
//
// The file's rules: run every section and vector whose `requires` names only
// capabilities this implementation declares, skip the rest, and treat an
// unknown section or capability as a failure, so new vectors cannot be
// silently ignored.
//
// This guard's policy model is narrower than the crate's (`allowPrivate` /
// `allowHosts` instead of `devLoopback`, `allowCidrs`, `ports` and origin
// allow-lists), so a vet or dns vector that carries a `policy` is skipped,
// as long as every field it uses is one the file documents.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { BLOCKED_ENDPOINT, BlockedEndpointError, assertSafeEndpoint, classifyIp, isBlockedIp } from "../src/net-guard.js";
import { guardedLookup } from "../src/net-guard-node.js";

const VECTORS = JSON.parse(
  readFileSync(new URL("./fixtures/net-guard/egress-vectors.v1.json", import.meta.url), "utf8"),
);

const DECLARED = new Set(["classify", "vet", "dns"]);
const KNOWN_SECTIONS = new Set(["ip", "url", "names", "scheme", "webvh", "mediatorDoc", "dns", "rebinding", "redirect"]);
const REASON = { address: "private_address", name: "private_name", scheme: "scheme", userinfo: "userinfo" };

const runs = (requires = []) => requires.every((cap) => DECLARED.has(cap));
const skipsForPolicy = (v) => {
  if (v.policy === undefined) return false;
  for (const field of Object.keys(v.policy)) {
    assert.ok(field in VECTORS.policyFields, `unknown policy field ${field} in ${JSON.stringify(v)}`);
  }
  return true;
};

test("conformance file: version 1, known sections and capabilities only", () => {
  assert.equal(VECTORS.version, 1);
  const caps = new Set(Object.keys(VECTORS.capabilities));
  for (const cap of DECLARED) assert.ok(caps.has(cap), cap);
  for (const [name, section] of Object.entries(VECTORS.sections)) {
    assert.ok(KNOWN_SECTIONS.has(name), `unknown section ${name}`);
    for (const cap of section.requires ?? []) assert.ok(caps.has(cap), `${name}: unknown capability ${cap}`);
    for (const v of section.vectors) {
      for (const cap of v.requires ?? []) assert.ok(caps.has(cap), `${name}: unknown capability ${cap}`);
    }
  }
});

test("conformance ip: class and verdict of every vector", () => {
  const section = VECTORS.sections.ip;
  assert.ok(runs(section.requires));
  const failures = [];
  for (const v of section.vectors) {
    const want = v.class === "embedded" ? `${v.inner} via ${v.via}` : v.class;
    const got = classifyIp(v.input);
    if (got !== want) failures.push(`${v.input}: class ${got}, want ${want}`);
    const blocked = isBlockedIp(v.input);
    if (blocked !== (v.expect === "block")) failures.push(`${v.input}: blocked=${blocked}, want ${v.expect}`);
  }
  assert.deepEqual(failures, []);
});

function vet(input) {
  try {
    assertSafeEndpoint(input);
    return { verdict: "allow" };
  } catch (err) {
    assert.ok(err instanceof BlockedEndpointError, `${input}: ${err}`);
    assert.equal(err.code, BLOCKED_ENDPOINT);
    return { verdict: err.reason === "invalid_url" ? "invalid" : "block", err };
  }
}

for (const name of ["url", "names", "scheme"]) {
  test(`conformance ${name}: every policy-free vector`, () => {
    const section = VECTORS.sections[name];
    assert.ok(runs(section.requires));
    let ran = 0;
    for (const v of section.vectors) {
      if (!runs(v.requires) || skipsForPolicy(v)) continue;
      ran++;
      const { verdict, err } = vet(v.input);
      assert.equal(verdict, v.expect, v.input);
      if (verdict !== "block") continue;
      if (v.reason) assert.equal(err.reason, REASON[v.reason], `${v.input}: reason`);
      if (v.host && err.host !== undefined) {
        assert.equal(err.host, v.host.replace(/^\[(.*)\]$/, "$1"), `${v.input}: host`);
      }
    }
    assert.ok(ran > 0, `${name}: no vector ran`);
  });
}

test("conformance dns: every policy-free, offline vector", async () => {
  const section = VECTORS.sections.dns;
  assert.ok(runs(section.requires));
  let ran = 0;
  for (const v of section.vectors) {
    if (!runs(v.requires) || skipsForPolicy(v)) continue;
    ran++;
    const lookup = (_host, _opts, cb) =>
      process.nextTick(cb, null, v.answers.map((address) => ({ address, family: address.includes(":") ? 6 : 4 })));
    const outcome = await new Promise((resolve) => {
      guardedLookup({ lookup })(v.name, {}, (err) => {
        if (!err) resolve("allow");
        else if (err.code === BLOCKED_ENDPOINT) resolve("block");
        else resolve("error");
      });
    });
    assert.equal(outcome, v.expect, `${v.name} -> ${JSON.stringify(v.answers)}`);
  }
  assert.ok(ran > 0);
});
