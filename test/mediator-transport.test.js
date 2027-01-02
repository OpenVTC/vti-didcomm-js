import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildLiveDeliveryChange,
  buildMessagesReceived,
  peekSkid,
  unpackInbound,
  MediatorSession,
  LIVE_DELIVERY_CHANGE_TYPE,
  TRUST_TASK_ENVELOPE_TYPE,
  threadOf,
} from "../src/mediator-transport.js";
import { pack } from "../src/pack.js";
import { generateEphemeralClient } from "../src/ephemeral-client.js";
import * as x25519 from "../src/x25519.js";
import * as multibase from "../src/multibase.js";
import * as jwk from "../src/jwk.js";
import * as base64url from "../src/base64url.js";

function keypairDid() {
  const kp = x25519.generateKeyPair();
  const mb = multibase.encodeMultikey(multibase.MULTICODEC.X25519_PUB, kp.publicKey);
  return {
    did: `did:key:${mb}`,
    kid: `did:key:${mb}#${mb}`,
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
  };
}

// Minimal browser-WebSocket stand-in: records sent frames, fires
// onopen on the next tick, and lets the test push inbound frames.
class FakeWebSocket {
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.sent = [];
    this.closed = false;
    this.readyState = 0; // CONNECTING
    this.onopen = null;
    this.onmessage = null;
    this.onerror = null;
    this.onclose = null;
    FakeWebSocket.last = this;
    setTimeout(() => {
      this.readyState = 1; // OPEN
      this.onopen && this.onopen();
    }, 0);
  }
  addEventListener() {}
  send(data) {
    this.sent.push(data);
  }
  close() {
    this.closed = true;
    this.readyState = 3; // CLOSED
    this.onclose && this.onclose();
  }
  // Test helper: simulate the mediator pushing a frame.
  inject(data) {
    this.onmessage && this.onmessage({ data });
  }
}

test("buildLiveDeliveryChange: correct type, body, return_route", () => {
  const m = buildLiveDeliveryChange({ from: "did:key:zC", mediatorDid: "did:key:zM" });
  assert.equal(m.type, LIVE_DELIVERY_CHANGE_TYPE);
  assert.equal(m.body.live_delivery, true);
  assert.equal(m.return_route, "all");
  assert.equal(m.from, "did:key:zC");
  assert.deepEqual(m.to, ["did:key:zM"]);
});

test("peekSkid: reads skid from a packed authcrypt JWE", async () => {
  const client = generateEphemeralClient();
  const recip = keypairDid();
  const jwe = await pack({
    message: { id: "1", type: "t", from: client.did, to: [recip.did], body: {} },
    sender: {
      kid: client.kid,
      privateJwk: jwk.privateJwk("X25519", client.privateKey, client.publicKey),
    },
    recipient: { kid: recip.kid, publicJwk: jwk.publicJwk("X25519", recip.publicKey) },
  });
  assert.equal(peekSkid(jwe), client.kid);
  assert.equal(peekSkid("not json"), null);
});

test("unpackInbound: dispatches by skid to the right sender key", async () => {
  // Two senders: a 'VTA' and a 'mediator'. A frame from each must
  // unpack via its own seeded key.
  const me = keypairDid();
  const vta = generateEphemeralClient();
  const med = generateEphemeralClient();

  const senderKeys = new Map([
    [vta.did, { kid: vta.kid, publicJwk: jwk.publicJwk("X25519", vta.publicKey) }],
    [med.did, { kid: med.kid, publicJwk: jwk.publicJwk("X25519", med.publicKey) }],
  ]);
  const recipient = {
    kid: me.kid,
    privateJwk: jwk.privateJwk("X25519", me.privateKey, me.publicKey),
  };

  const fromVta = await pack({
    message: { id: "r1", type: "resp", thid: "req1", from: vta.did, to: [me.did], body: { ok: 1 } },
    sender: { kid: vta.kid, privateJwk: jwk.privateJwk("X25519", vta.privateKey, vta.publicKey) },
    recipient: { kid: me.kid, publicJwk: jwk.publicJwk("X25519", me.publicKey) },
  });
  const out = await unpackInbound(fromVta, { recipient, senderKeys });
  assert.equal(out.message.thid, "req1");
  assert.equal(out.message.body.ok, 1);
  assert.equal(out.senderKid, vta.kid);
});

test("unpackInbound: errors on unknown sender (no key, no resolver)", async () => {
  const me = keypairDid();
  const stranger = generateEphemeralClient();
  const jwe = await pack({
    message: { id: "x", type: "t", from: stranger.did, to: [me.did], body: {} },
    sender: {
      kid: stranger.kid,
      privateJwk: jwk.privateJwk("X25519", stranger.privateKey, stranger.publicKey),
    },
    recipient: { kid: me.kid, publicJwk: jwk.publicJwk("X25519", me.publicKey) },
  });
  await assert.rejects(
    () =>
      unpackInbound(jwe, {
        recipient: { kid: me.kid, privateJwk: jwk.privateJwk("X25519", me.privateKey, me.publicKey) },
        senderKeys: new Map(),
      }),
    /no key .* for sender/,
  );
});

test("MediatorSession: connect sends live-delivery-change; waitFor resolves on matching thid", async () => {
  const client = generateEphemeralClient();
  const vta = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const mediator = {
    did: mediatorKp.did,
    kid: mediatorKp.kid,
    x25519Pub: mediatorKp.publicKey,
    wsEndpoint: "wss://mediator.test/ws",
  };

  const session = new MediatorSession({
    mediator,
    mediatorJwt: "med.jwt.token",
    client,
    senderKeys: new Map([[vta.did, { kid: vta.kid, publicJwk: jwk.publicJwk("X25519", vta.publicKey) }]]),
    WebSocketImpl: FakeWebSocket,
  });

  await session.connect();
  const ws = FakeWebSocket.last;

  // Subprotocol bearer + a non-bearer app entry (so the mediator can
  // echo one back and a spec-strict client accepts the 101).
  assert.equal(ws.protocols[0], "bearer.med.jwt.token");
  assert.equal(ws.protocols.length, 2);
  assert.ok(!ws.protocols[1].startsWith("bearer."));
  // connect() sent exactly one frame: the live-delivery-change,
  // authcrypt'd to the mediator. Unpack it as the mediator to verify.
  assert.equal(ws.sent.length, 1);
  const { unpack } = await import("../src/unpack.js");
  const ldc = await unpack(ws.sent[0], {
    kid: mediatorKp.kid,
    privateJwk: jwk.privateJwk("X25519", mediatorKp.privateKey, mediatorKp.publicKey),
  }, { publicJwk: jwk.publicJwk("X25519", client.publicKey) });
  assert.equal(ldc.message.type, LIVE_DELIVERY_CHANGE_TYPE);
  assert.equal(ldc.message.return_route, "all");

  // Now simulate the VTA's response arriving over the socket: a
  // message authcrypt'd VTA→client with thid == our request id.
  const reqId = "urn:uuid:req-42";
  const responseJwe = await pack({
    message: {
      id: "urn:uuid:resp-1",
      type: "https://trusttasks.org/spec/vta/discovery/capabilities/1.0/response",
      thid: reqId,
      from: vta.did,
      to: [client.did],
      body: { capabilities: ["a", "b"] },
    },
    sender: { kid: vta.kid, privateJwk: jwk.privateJwk("X25519", vta.privateKey, vta.publicKey) },
    recipient: { kid: client.kid, publicJwk: jwk.publicJwk("X25519", client.publicKey) },
  });

  const waiter = session.waitFor(reqId, 2000);
  ws.inject(responseJwe);
  const { message: response, sender } = await waiter;
  assert.equal(response.thid, reqId);
  assert.deepEqual(sender, { did: vta.did, kid: vta.kid }, "the waiter is told who sent it");
  assert.deepEqual(response.body.capabilities, ["a", "b"]);

  session.close();
  assert.ok(ws.closed);
});

test("buildMessagesReceived: correct type + message_id_list", () => {
  const m = buildMessagesReceived({
    from: "did:key:zC",
    mediatorDid: "did:key:zM",
    messageIds: ["urn:uuid:a", "urn:uuid:b"],
  });
  assert.equal(m.type, "https://didcomm.org/messagepickup/3.0/messages-received");
  assert.deepEqual(m.body.message_id_list, ["urn:uuid:a", "urn:uuid:b"]);
  assert.equal(m.from, "did:key:zC");
  assert.deepEqual(m.to, ["did:key:zM"]);
});

test("MediatorSession: acks delivered messages with sha256(packed-JWE) so the mediator stops replaying them", async () => {
  const client = generateEphemeralClient();
  const vta = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const mediator = {
    did: mediatorKp.did,
    kid: mediatorKp.kid,
    x25519Pub: mediatorKp.publicKey,
    wsEndpoint: "wss://mediator.test/ws",
  };

  const received = [];
  const session = new MediatorSession({
    mediator,
    mediatorJwt: "med.jwt.token",
    client,
    senderKeys: new Map([[vta.did, { kid: vta.kid, publicJwk: jwk.publicJwk("X25519", vta.publicKey) }]]),
    WebSocketImpl: FakeWebSocket,
    onMessage: (msg) => received.push(msg),
  });

  await session.connect();
  const ws = FakeWebSocket.last;
  assert.equal(ws.sent.length, 1); // live-delivery-change only

  // An unsolicited inbound message (no waiter claims it) — e.g. an
  // RP-initiated confirm request.
  const inboundId = "urn:uuid:inbound-7";
  const inboundJwe = await pack({
    message: {
      id: inboundId,
      type: "https://trusttasks.org/wallet/confirm/1.0",
      from: vta.did,
      to: [client.did],
      body: { challenge: "c1" },
    },
    sender: { kid: vta.kid, privateJwk: jwk.privateJwk("X25519", vta.privateKey, vta.publicKey) },
    recipient: { kid: client.kid, publicJwk: jwk.publicJwk("X25519", client.publicKey) },
  });

  ws.inject(inboundJwe);
  // The ack is packed asynchronously; let microtasks/timers settle.
  await new Promise((r) => setTimeout(r, 100));

  assert.equal(received.length, 1);
  // A second frame was sent: the messages-received ack, authcrypt'd to
  // the mediator. Unpack it as the mediator and check the id list.
  assert.equal(ws.sent.length, 2);
  const { unpack } = await import("../src/unpack.js");
  const ack = await unpack(
    ws.sent[1],
    { kid: mediatorKp.kid, privateJwk: jwk.privateJwk("X25519", mediatorKp.privateKey, mediatorKp.publicKey) },
    { publicJwk: jwk.publicJwk("X25519", client.publicKey) },
  );
  assert.equal(ack.message.type, "https://didcomm.org/messagepickup/3.0/messages-received");
  // The mediator's queue-id is sha256(packed JWE bytes) — the inner
  // message id is set by the original sender and is unknown to the
  // mediator. See memory_store.rs `store_message`.
  const expectedQueueId = await sha256HexUtf8(inboundJwe);
  assert.deepEqual(ack.message.body.message_id_list, [expectedQueueId]);
  // Negative assertion guards the regression — the previous
  // implementation acked with the inner DIDComm id, which 404'd at the
  // mediator and let the message be replayed forever.
  assert.notDeepEqual(ack.message.body.message_id_list, [inboundId]);

  session.close();
});

test("MediatorSession: does NOT ack frames from the mediator itself (status / problem-report)", async () => {
  // Acking a mediator status reply provokes another status reply
  // (the `messages-received` handler always emits one), which is also
  // from the mediator — so an unfiltered ack creates an infinite
  // ack/status ping-pong over the socket. Filter by sender DID.
  const client = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const mediator = {
    did: mediatorKp.did,
    kid: mediatorKp.kid,
    x25519Pub: mediatorKp.publicKey,
    wsEndpoint: "wss://mediator.test/ws",
  };

  const session = new MediatorSession({
    mediator,
    mediatorJwt: "med.jwt.token",
    client,
    WebSocketImpl: FakeWebSocket,
  });

  await session.connect();
  const ws = FakeWebSocket.last;
  assert.equal(ws.sent.length, 1); // live-delivery-change only

  // A status reply from the mediator, addressed to the client.
  const statusJwe = await pack({
    message: {
      id: "urn:uuid:status-1",
      type: "https://didcomm.org/messagepickup/3.0/status",
      thid: "urn:uuid:req-x",
      from: mediatorKp.did,
      to: [client.did],
      body: { message_count: 0, live_delivery: true },
    },
    sender: {
      kid: mediatorKp.kid,
      privateJwk: jwk.privateJwk("X25519", mediatorKp.privateKey, mediatorKp.publicKey),
    },
    recipient: { kid: client.kid, publicJwk: jwk.publicJwk("X25519", client.publicKey) },
  });

  ws.inject(statusJwe);
  await new Promise((r) => setTimeout(r, 100));

  // No second frame — the status was processed silently, no ack sent.
  assert.equal(ws.sent.length, 1);

  session.close();
});

test("MediatorSession: hands the message to onMessage BEFORE acking, and awaits an async handler (R1.6)", async () => {
  const client = generateEphemeralClient();
  const vta = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const mediator = {
    did: mediatorKp.did,
    kid: mediatorKp.kid,
    x25519Pub: mediatorKp.publicKey,
    wsEndpoint: "wss://mediator.test/ws",
  };

  let sentAtHandoff = null;
  let releasePersist;
  const persisted = new Promise((r) => (releasePersist = r));
  const session = new MediatorSession({
    mediator,
    mediatorJwt: "med.jwt.token",
    client,
    senderKeys: new Map([[vta.did, { kid: vta.kid, publicJwk: jwk.publicJwk("X25519", vta.publicKey) }]]),
    WebSocketImpl: FakeWebSocket,
    // Simulate a consumer that persists asynchronously before returning.
    onMessage: async () => {
      sentAtHandoff = FakeWebSocket.last.sent.length;
      await persisted;
    },
  });

  await session.connect();
  const ws = FakeWebSocket.last;
  assert.equal(ws.sent.length, 1); // live-delivery-change only

  const inboundJwe = await pack({
    message: {
      id: "urn:uuid:inbound-durable",
      type: "https://trusttasks.org/wallet/confirm/1.0",
      from: vta.did,
      to: [client.did],
      body: { challenge: "c1" },
    },
    sender: { kid: vta.kid, privateJwk: jwk.privateJwk("X25519", vta.privateKey, vta.publicKey) },
    recipient: { kid: client.kid, publicJwk: jwk.publicJwk("X25519", client.publicKey) },
  });

  ws.inject(inboundJwe);
  await new Promise((r) => setTimeout(r, 50));

  // The handler ran; the ack has NOT been sent because the handler is still
  // persisting. This is the durability guarantee: a teardown here loses
  // nothing, because the mediator still holds its copy.
  assert.equal(sentAtHandoff, 1, "onMessage ran before any ack was sent");
  assert.equal(ws.sent.length, 1, "ack withheld until the handler finishes persisting");

  // Let the handler finish; only now may the ack go out.
  releasePersist();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(ws.sent.length, 2, "ack sent only after durable handoff completes");

  session.close();
});

test("MediatorSession: dedups an at-least-once redelivery — handler fires once, re-acks", async () => {
  const client = generateEphemeralClient();
  const vta = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const mediator = {
    did: mediatorKp.did,
    kid: mediatorKp.kid,
    x25519Pub: mediatorKp.publicKey,
    wsEndpoint: "wss://mediator.test/ws",
  };

  const received = [];
  const session = new MediatorSession({
    mediator,
    mediatorJwt: "med.jwt.token",
    client,
    senderKeys: new Map([[vta.did, { kid: vta.kid, publicJwk: jwk.publicJwk("X25519", vta.publicKey) }]]),
    WebSocketImpl: FakeWebSocket,
    onMessage: (msg) => received.push(msg),
  });

  await session.connect();
  const ws = FakeWebSocket.last;

  const inboundJwe = await pack({
    message: {
      id: "urn:uuid:inbound-dup",
      type: "https://trusttasks.org/wallet/confirm/1.0",
      from: vta.did,
      to: [client.did],
      body: { challenge: "c1" },
    },
    sender: { kid: vta.kid, privateJwk: jwk.privateJwk("X25519", vta.privateKey, vta.publicKey) },
    recipient: { kid: client.kid, publicJwk: jwk.publicJwk("X25519", client.publicKey) },
  });

  // First delivery, then the mediator redelivers the identical stored frame
  // (e.g. our earlier ack never reached it before a reconnect).
  ws.inject(inboundJwe);
  await new Promise((r) => setTimeout(r, 50));
  ws.inject(inboundJwe);
  await new Promise((r) => setTimeout(r, 50));

  // Handler fired exactly once despite two deliveries.
  assert.equal(received.length, 1, "duplicate redelivery is not re-dispatched");

  // Each delivery is still acked (ldc + ack + re-ack = 3), so the mediator
  // eventually drops its copy even if the first ack was lost. Both acks carry
  // the same queue-id.
  assert.equal(ws.sent.length, 3, "the redelivery is re-acked, not swallowed");
  const { unpack } = await import("../src/unpack.js");
  const expectedQueueId = await sha256HexUtf8(inboundJwe);
  for (const frame of [ws.sent[1], ws.sent[2]]) {
    const ack = await unpack(
      frame,
      { kid: mediatorKp.kid, privateJwk: jwk.privateJwk("X25519", mediatorKp.privateKey, mediatorKp.publicKey) },
      { publicJwk: jwk.publicJwk("X25519", client.publicKey) },
    );
    assert.equal(ack.message.type, "https://didcomm.org/messagepickup/3.0/messages-received");
    assert.deepEqual(ack.message.body.message_id_list, [expectedQueueId]);
  }

  session.close();
});

// Match the mediator's `sha256::digest(message.as_bytes())` byte-for-byte:
// lowercase hex over the UTF-8 bytes of the packed JWE text.
async function sha256HexUtf8(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

test("MediatorSession: waitFor times out when no matching frame arrives", async () => {
  const client = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const session = new MediatorSession({
    mediator: { did: mediatorKp.did, kid: mediatorKp.kid, x25519Pub: mediatorKp.publicKey, wsEndpoint: "wss://m.test/ws" },
    mediatorJwt: "jwt",
    client,
    WebSocketImpl: FakeWebSocket,
  });
  await session.connect();
  await assert.rejects(() => session.waitFor("nope", 50), /timeout waiting for response/);
  session.close();
});

test("MediatorSession: requires a wsEndpoint", () => {
  const client = generateEphemeralClient();
  assert.throws(
    () =>
      new MediatorSession({
        mediator: { did: "did:key:zM", kid: "did:key:zM#k", x25519Pub: new Uint8Array(32) },
        mediatorJwt: "jwt",
        client,
        WebSocketImpl: FakeWebSocket,
      }),
    /wsEndpoint required/,
  );
});

// ── Connect-failure diagnostics ────────────────────────────────────
//
// A WebSocket stand-in whose upgrade FAILS: it fires `error` (detail-
// free, like a browser) then `close` with a caller-chosen code/reason,
// without ever firing `onopen`.
class FailingWebSocket {
  static code = 1006;
  static reason = "";
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.onopen = null;
    this.onmessage = null;
    this.onerror = null;
    this.onclose = null;
    setTimeout(() => {
      this.onerror && this.onerror({});
      this.onclose && this.onclose({ code: FailingWebSocket.code, reason: FailingWebSocket.reason });
    }, 0);
  }
  addEventListener() {}
  send() {}
  close() {}
}

function failingSession(jwt = "med.jwt.token", { connectTimeoutMs } = {}) {
  const m = keypairDid();
  return new MediatorSession({
    mediator: { did: m.did, kid: m.kid, x25519Pub: m.publicKey, wsEndpoint: "wss://mediator.test/ws" },
    mediatorJwt: jwt,
    client: generateEphemeralClient(),
    WebSocketImpl: FailingWebSocket,
    connectTimeoutMs,
  });
}

test("connect failure: 1008 surfaces the close code + mediator-ACL hint", async () => {
  FailingWebSocket.code = 1008;
  FailingWebSocket.reason = "unauthorized";
  const session = failingSession();
  await assert.rejects(
    () => session.connect(),
    (err) => {
      assert.match(err.message, /close code 1008/);
      assert.match(err.message, /unauthorized/);
      assert.match(err.message, /MEDIATOR's ACL/);
      assert.equal(err.code, 1008);
      assert.equal(err.endpoint, "wss://mediator.test/ws");
      return true;
    },
  );
});

test("connect failure: 1006 explains a refused/blackholed upgrade", async () => {
  FailingWebSocket.code = 1006;
  FailingWebSocket.reason = "";
  const session = failingSession();
  await assert.rejects(
    () => session.connect(),
    (err) => {
      assert.match(err.message, /close code 1006/);
      assert.match(err.message, /upgrade was most likely refused|proxy/);
      return true;
    },
  );
});

test("connect failure: a born-expired bearer token is flagged", async () => {
  FailingWebSocket.code = 1008;
  FailingWebSocket.reason = "";
  // JWT with exp 1h in the past (signature irrelevant — we never verify).
  const past = Math.floor(new Date().getTime() / 1000) - 3600;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const jwt = `${b64({ alg: "none" })}.${b64({ exp: past })}.sig`;
  const session = failingSession(jwt);
  await assert.rejects(
    () => session.connect(),
    (err) => {
      assert.match(err.message, /already EXPIRED/);
      return true;
    },
  );
});

test("connect failure: times out when no event ever fires", async () => {
  // A socket that never opens, errors, or closes.
  class SilentWebSocket {
    constructor() {}
    addEventListener() {}
    send() {}
    close() {}
  }
  const m = keypairDid();
  const session = new MediatorSession({
    mediator: { did: m.did, kid: m.kid, x25519Pub: m.publicKey, wsEndpoint: "wss://mediator.test/ws" },
    mediatorJwt: "med.jwt.token",
    client: generateEphemeralClient(),
    WebSocketImpl: SilentWebSocket,
    connectTimeoutMs: 20,
  });
  await assert.rejects(() => session.connect(), /silently dropped|within 20ms/);
});

// ── Inbound resilience: a bad frame must not stick the loop ─────────
test("inbound: a poison frame is logged via onError and the next good frame still resolves", async () => {
  const client = generateEphemeralClient();
  const vta = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const mediator = {
    did: mediatorKp.did,
    kid: mediatorKp.kid,
    x25519Pub: mediatorKp.publicKey,
    wsEndpoint: "wss://mediator.test/ws",
  };

  const errors = [];
  const session = new MediatorSession({
    mediator,
    mediatorJwt: "med.jwt.token",
    client,
    senderKeys: new Map([[vta.did, { kid: vta.kid, publicJwk: jwk.publicJwk("X25519", vta.publicKey) }]]),
    WebSocketImpl: FakeWebSocket,
    onError: (err) => errors.push(err),
  });
  await session.connect();
  const ws = FakeWebSocket.last;

  const reqId = "urn:uuid:after-poison";
  const waiting = session.waitFor(reqId, 1000);

  // 1) A poison frame: not even valid JSON. Must be logged, not thrown.
  ws.inject("}{ this is not a JWE");
  // 2) A second poison frame: valid JSON but undecryptable by us.
  ws.inject(JSON.stringify({ protected: "x", ciphertext: "y", tag: "z" }));
  // 3) A good frame from the VTA with the awaited thid — must still resolve.
  const good = await pack({
    message: { id: "urn:uuid:resp", type: "t", from: vta.did, to: [client.did], thid: reqId, body: { ok: true } },
    sender: { kid: vta.kid, privateJwk: jwk.privateJwk("X25519", vta.privateKey, vta.publicKey) },
    recipient: { kid: client.kid, publicJwk: jwk.publicJwk("X25519", client.publicKey) },
  });
  ws.inject(good);

  const { message: msg } = await waiting;
  assert.equal(msg.body.ok, true, "the good frame after two poison frames still resolves");
  assert.ok(errors.length >= 2, `both poison frames were logged (got ${errors.length})`);
  assert.match(errors[0].message, /failed to (unpack|dispatch) inbound/);
});

// ── TSP demux (single-socket multiplexing) ─────────────────────────────────

function tspSession(onTspFrame, onError) {
  return new MediatorSession({
    mediator: { wsEndpoint: "wss://m.example/ws", did: "did:key:zM", kid: "did:key:zM#zM", x25519Pub: new Uint8Array(32) },
    mediatorJwt: "jwt",
    client: { did: "did:key:zC", kid: "did:key:zC#zC", privateKey: new Uint8Array(32), publicKey: new Uint8Array(32) },
    WebSocketImpl: FakeWebSocket,
    onTspFrame,
    onError,
  });
}

test("_onFrame routes a '-E' TSP frame (base64url qb2) to onTspFrame as raw bytes", async () => {
  const frames = [];
  const session = tspSession((bytes) => frames.push(bytes));
  // qb2 whose first byte is the 0xF8 TSP magic; base64url of it starts with "-E".
  const qb2 = new Uint8Array([0xf8, 0x41, 0x42, 0x43, 0x44, 0x45]);
  const text = base64url.encode(qb2);
  assert.ok(text.startsWith("-E"), `expected "-E" prefix, got "${text.slice(0, 4)}"`);
  await session._onFrame(text);
  assert.equal(frames.length, 1);
  assert.deepEqual(frames[0], qb2);
});

test("_onFrame routes a long-framed '--E' TSP frame to onTspFrame as raw bytes", async () => {
  // Rev 3 widened the `-E` count to cover the ciphertext, so a message past
  // ~12 KB is framed with the six-byte long count code and its qb64 text starts
  // `--E`, not `-E`. The demux used to test `text.startsWith("-E")`, so every
  // large Rev 3 message fell through to the DIDComm unpacker, threw, and was
  // never acked — redelivered forever while the TSP consumer never saw it.
  //
  // Head bytes from a real 20 KB message packed by @openvtc/vti-tsp-js 0.3.0.
  const frames = [];
  const session = tspSession((bytes) => frames.push(bytes));
  const qb2 = Uint8Array.from(Buffer.from("fbe100001a3f61348ff80002e010076469643a7765623a61", "hex"));
  const text = base64url.encode(qb2);
  assert.ok(text.startsWith("--E"), `expected "--E" prefix, got "${text.slice(0, 4)}"`);
  assert.equal(text.startsWith("-E"), false, "the prefix the old check looked for");
  await session._onFrame(text);
  assert.equal(frames.length, 1, "a long-framed TSP message must reach the TSP consumer");
  assert.deepEqual(frames[0], qb2);
});

test("a long-framed TSP frame is acked like any other", async () => {
  // Routing it is half the fix. The ack is what makes the mediator drop its
  // copy, so a frame that routes but never acks is still redelivered forever.
  const session = ackSpySession(() => {});
  const text = base64url.encode(
    Uint8Array.from(Buffer.from("fbe100001a3f61348ff80002e010076469643a7765623a61", "hex")),
  );
  await session._onFrame(text);
  assert.equal(session.acked.length, 1, "long-framed TSP frames are acked after handoff");
});

test("_onFrame does NOT route a DIDComm (JSON) frame to onTspFrame", async () => {
  const frames = [];
  const errors = [];
  const session = tspSession((bytes) => frames.push(bytes), (e) => errors.push(e));
  // A JSON DIDComm frame — must go to the DIDComm unpack path (which fails here
  // with no skid), never to the TSP consumer.
  await session._onFrame(JSON.stringify({ protected: "x", ciphertext: "y" }));
  assert.equal(frames.length, 0, "TSP consumer must not see a DIDComm frame");
});

/** A tsp session whose acks are captured instead of packed onto a socket. */
function ackSpySession(onTspFrame, onError) {
  const session = tspSession(onTspFrame, onError);
  session.acked = [];
  session._ackReceived = async (ids) => {
    session.acked.push(...(Array.isArray(ids) ? ids : [ids]));
  };
  return session;
}

/** A "-E" frame whose bytes are distinct per `seed`. */
function tspFrame(seed) {
  const qb2 = new Uint8Array([0xf8, 0x41, seed, seed + 1, seed + 2]);
  const text = base64url.encode(qb2);
  assert.ok(text.startsWith("-E"), `expected "-E" prefix, got "${text.slice(0, 4)}"`);
  return { qb2, text };
}

// R1.6 for TSP. The mediator stores a TSP message on the same store/pickup
// path as DIDComm (`handle_inbound_tsp`) and live delivery fetches with
// `DoNotDelete`, so the same delete-to-ack contract applies: acking first
// would let an MV3 teardown between ack and persistence lose the message
// permanently, because the ack is what deletes the mediator's copy.
test("a TSP frame is acked only after its consumer has finished", async () => {
  const order = [];
  const { qb2, text } = tspFrame(10);
  const session = ackSpySession(async (bytes) => {
    assert.deepEqual(bytes, qb2);
    await new Promise((r) => setTimeout(r, 20));
    order.push("consumer done");
  });
  session._ackReceived = async (ids) => {
    order.push("acked");
    session.acked.push(...(Array.isArray(ids) ? ids : [ids]));
  };
  session.acked = [];

  await session._onFrame(text);
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(order, ["consumer done", "acked"]);
  // The ack id is sha256 over the frame exactly as received: the mediator
  // stores the qb64 text form, which is the form it delivers.
  assert.deepEqual(session.acked, [await sha256HexUtf8(text)]);
});

test("a TSP frame whose consumer throws is NOT acked, so the mediator redelivers it", async () => {
  const errors = [];
  const { text } = tspFrame(20);
  const session = ackSpySession(async () => {
    throw new Error("indexeddb write failed");
  }, (e) => errors.push(e));

  await session._onFrame(text);
  await new Promise((r) => setTimeout(r, 10));

  assert.deepEqual(session.acked, [], "a consumer that did not persist must not have its message deleted");
  assert.equal(errors.length, 1, "the failure is reported rather than swallowed");
});

test("a redelivered TSP frame is re-acked but not handed to the consumer twice", async () => {
  const seen = [];
  const { text } = tspFrame(30);
  const session = ackSpySession(async (bytes) => {
    seen.push(bytes);
  });

  await session._onFrame(text);
  await new Promise((r) => setTimeout(r, 10));
  // The same delivery again — what happens after a lost or racing ack.
  await session._onFrame(text);
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(seen.length, 1, "one dispatch");
  const id = await sha256HexUtf8(text);
  assert.deepEqual(session.acked, [id, id], "re-acked so the mediator finally drops it");
});

test("a TSP frame with no consumer is not acked either — nothing has handled it", async () => {
  const { text } = tspFrame(40);
  const session = ackSpySession(undefined);
  await session._onFrame(text);
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(session.acked, []);
});

test("a TSP frame with no onTspFrame handler is dropped (not run through DIDComm unpack)", async () => {
  const errors = [];
  const session = tspSession(undefined, (e) => errors.push(e));
  // A realistic TSP frame: 0xF8 0x4X → base64url "-E…" (the CESR `-E` count code).
  const qb2 = new Uint8Array([0xf8, 0x41, 1, 2, 3]);
  const text = base64url.encode(qb2);
  assert.ok(text.startsWith("-E"));
  await session._onFrame(text);
  // No handler → silently dropped; must NOT be reported as a DIDComm unpack error.
  assert.equal(errors.length, 0);
});

// ── Egress policy on the WebSocket endpoint ────────────────────────────────
//
// The upgrade request carries the mediator JWT, so a session must never open
// a socket to a host the policy refuses — whether `mediator` came from a DID
// document or was built by hand.

function spyWebSocket() {
  const constructed = [];
  class SpyWebSocket extends FakeWebSocket {
    constructor(url, protocols) {
      constructed.push(url);
      super(url, protocols);
    }
  }
  return { SpyWebSocket, constructed };
}

function guardedSession(wsEndpoint, extra) {
  const m = keypairDid();
  return new MediatorSession({
    mediator: { did: m.did, kid: m.kid, x25519Pub: m.publicKey, wsEndpoint },
    mediatorJwt: "med.jwt",
    client: generateEphemeralClient(),
    ...extra,
  });
}

const blockedEndpoint = (reason) => (err) =>
  err.code === "E_BLOCKED_ENDPOINT" && (reason === undefined || err.reason === reason);

test("MediatorSession: a non-public wsEndpoint is refused and no WebSocket is constructed", () => {
  const { SpyWebSocket, constructed } = spyWebSocket();
  for (const [url, reason] of [
    ["wss://10.0.0.5/ws", "private_address"],
    ["wss://127.0.0.1:7037/ws", "private_address"],
    ["wss://[::ffff:a9fe:a9fe]/ws", "private_address"],
    ["wss://169.254.169.254/ws", "private_address"],
    ["wss://mediator.local/ws", "private_name"],
    ["wss://user:pass@mediator.test/ws", "userinfo"],
  ]) {
    assert.throws(() => guardedSession(url, { WebSocketImpl: SpyWebSocket }), blockedEndpoint(reason), url);
  }
  assert.equal(constructed.length, 0);
});

test("MediatorSession: wss only unless allowInsecure, and allowInsecure alone does not admit private hosts", async () => {
  const { SpyWebSocket, constructed } = spyWebSocket();
  assert.throws(() => guardedSession("ws://mediator.test/ws", { WebSocketImpl: SpyWebSocket }), blockedEndpoint("scheme"));
  assert.throws(
    () => guardedSession("ws://127.0.0.1:7037/ws", { WebSocketImpl: SpyWebSocket, netPolicy: { allowInsecure: true } }),
    blockedEndpoint("private_address"),
  );
  assert.equal(constructed.length, 0);

  guardedSession("ws://mediator.test/ws", { WebSocketImpl: SpyWebSocket, netPolicy: { allowInsecure: true } });
  const dev = guardedSession("ws://127.0.0.1:7037/ws", {
    WebSocketImpl: SpyWebSocket,
    netPolicy: { allowInsecure: true, allowPrivate: true },
  });
  await dev.connect();
  assert.deepEqual(constructed, ["ws://127.0.0.1:7037/ws"]);
  dev.close();
});

test("MediatorSession: allowHosts applies to the WebSocket endpoint", () => {
  const { SpyWebSocket, constructed } = spyWebSocket();
  const netPolicy = { allowHosts: ["mediator.test"] };
  assert.throws(
    () => guardedSession("wss://relay.example.net/ws", { WebSocketImpl: SpyWebSocket, netPolicy }),
    blockedEndpoint("not_allowlisted"),
  );
  guardedSession("wss://mediator.test/ws", { WebSocketImpl: SpyWebSocket, netPolicy });
  assert.equal(constructed.length, 0, "constructing a session does not open a socket");
  assert.throws(() => guardedSession("wss://mediator.test/ws", { WebSocketImpl: SpyWebSocket, netPolicy: true }), TypeError);
});

test("MediatorSession: the endpoint is re-checked before each dial", async () => {
  const { SpyWebSocket, constructed } = spyWebSocket();
  const session = guardedSession("wss://mediator.test/ws", { WebSocketImpl: SpyWebSocket });
  session.mediator.wsEndpoint = "wss://10.0.0.5/ws";
  await assert.rejects(() => session.connect(), blockedEndpoint("private_address"));
  assert.equal(constructed.length, 0);
});

// ── The mediator as a Trust-Task counterparty ───────────────────────────────
//
// The mediator serves its `messaging/*` operations as Trust Tasks addressed to
// itself. Three kinds of frame come back from it on the same socket, and each
// must be handled differently: a *reply* (stored and pushed — must be acked),
// a *refusal* (a problem report threaded by `pthid` — must reach the waiter),
// and a *monitor batch* (live-only, unthreaded — never acked, never buffered).

async function mediatorFixture({ onMessage, onMediatorMessage } = {}) {
  const client = generateEphemeralClient();
  const mediatorKp = keypairDid();
  const mediator = {
    did: mediatorKp.did,
    kid: mediatorKp.kid,
    x25519Pub: mediatorKp.publicKey,
    wsEndpoint: "wss://mediator.test/ws",
  };
  const session = new MediatorSession({
    mediator,
    mediatorJwt: "med.jwt.token",
    client,
    WebSocketImpl: FakeWebSocket,
    onMessage,
    onMediatorMessage,
  });
  await session.connect();
  const ws = FakeWebSocket.last;
  const fromMediator = (message) =>
    pack({
      message: { from: mediatorKp.did, to: [client.did], ...message },
      sender: {
        kid: mediatorKp.kid,
        privateJwk: jwk.privateJwk("X25519", mediatorKp.privateKey, mediatorKp.publicKey),
      },
      recipient: { kid: client.kid, publicJwk: jwk.publicJwk("X25519", client.publicKey) },
    });
  const openAck = async (frame) => {
    const { unpack } = await import("../src/unpack.js");
    return unpack(
      frame,
      { kid: mediatorKp.kid, privateJwk: jwk.privateJwk("X25519", mediatorKp.privateKey, mediatorKp.publicKey) },
      { publicJwk: jwk.publicJwk("X25519", client.publicKey) },
    );
  };
  return { session, ws, fromMediator, openAck };
}

const settle = () => new Promise((r) => setTimeout(r, 100));

test("a mediator's Trust-Task reply is acked, because the mediator stores it", async () => {
  // Without the ack every reply stays in the caller's receive queue — the
  // same queue that carries its mail — and replays on every reconnect.
  const { session, ws, fromMediator, openAck } = await mediatorFixture();
  const reply = await fromMediator({
    id: "urn:uuid:reply-1",
    type: TRUST_TASK_ENVELOPE_TYPE,
    thid: "urn:uuid:req-1",
    body: { type: "https://trusttasks.org/spec/messaging/stats/show/0.1#response", payload: {} },
  });
  const waiting = session.waitFor("urn:uuid:req-1", 1000);
  ws.inject(reply);
  const { message: got } = await waiting;
  assert.equal(got.id, "urn:uuid:reply-1");
  await settle();
  assert.equal(ws.sent.length, 2, "live-delivery-change, then the ack");
  const ack = await openAck(ws.sent[1]);
  assert.deepEqual(ack.message.body.message_id_list, [await sha256HexUtf8(reply)]);
  session.close();
});

test("a monitor batch from the mediator is not acked and not buffered", async () => {
  // Batches are live-only (never stored), so there is nothing to ack, and
  // they answer no request, so no waiter can want one.
  const seen = [];
  const { session, ws, fromMediator } = await mediatorFixture({ onMediatorMessage: (m) => seen.push(m) });
  for (let i = 0; i < 3; i++) {
    ws.inject(
      await fromMediator({
        id: `urn:uuid:batch-${i}`,
        type: TRUST_TASK_ENVELOPE_TYPE,
        body: { type: "https://trusttasks.org/spec/messaging/monitor/event/0.1", payload: { seq: i + 1 } },
      }),
    );
  }
  await settle();
  assert.equal(seen.length, 3);
  assert.equal(ws.sent.length, 1, "no ack for a live-only batch");
  assert.equal(session._inbox.length, 0, "unthreaded mediator frames are not buffered");
  session.close();
});

test("a problem report threaded by pthid resolves the waiter for the request it refuses", async () => {
  const { session, ws, fromMediator } = await mediatorFixture();
  const waiting = session.waitFor("urn:uuid:req-2", 1000);
  ws.inject(
    await fromMediator({
      id: "urn:uuid:pr-1",
      type: "https://didcomm.org/report-problem/2.0/problem-report",
      pthid: "urn:uuid:req-2",
      body: { code: "e.p.permissionDenied", comment: "only an administrator may…" },
    }),
  );
  const { message: got } = await waiting;
  assert.equal(got.id, "urn:uuid:pr-1");
  await settle();
  assert.equal(ws.sent.length, 1, "a problem report is sent on the socket, never stored: no ack");
  session.close();
});

test("a pthid on anything but a problem report does not claim a waiter", () => {
  assert.equal(threadOf({ id: "a", type: "x", pthid: "p" }), "a");
  assert.equal(threadOf({ id: "a", type: "x", thid: "t", pthid: "p" }), "t");
  assert.equal(
    threadOf({ id: "a", type: "https://didcomm.org/report-problem/2.0/problem-report", pthid: "p" }),
    "p",
  );
});

test("without onMediatorMessage, a mediator's unsolicited frame still reaches onMessage", async () => {
  const seen = [];
  const { session, ws, fromMediator } = await mediatorFixture({ onMessage: (m) => seen.push(m.id) });
  ws.inject(await fromMediator({ id: "urn:uuid:batch-x", type: TRUST_TASK_ENVELOPE_TYPE, body: {} }));
  await settle();
  assert.deepEqual(seen, ["urn:uuid:batch-x"]);
  session.close();
});

test("with onMediatorMessage, a mediator frame does not reach onMessage, and a peer's does", async () => {
  const peer = [];
  const med = [];
  const { session, ws, fromMediator } = await mediatorFixture({
    onMessage: (m) => peer.push(m.id),
    onMediatorMessage: (m) => med.push(m.id),
  });
  ws.inject(await fromMediator({ id: "urn:uuid:stale-reply", type: TRUST_TASK_ENVELOPE_TYPE, thid: "urn:uuid:gone", body: {} }));
  await settle();
  assert.deepEqual(med, ["urn:uuid:stale-reply"]);
  assert.deepEqual(peer, []);
  session.close();
});
