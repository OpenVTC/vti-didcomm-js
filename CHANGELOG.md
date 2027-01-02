# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **The limits for the number of keys hold for the whole DID document**, as in
  `affinidi-did-common` 0.6.12. Until now only the relationship that was
  searched was checked. Now each of the five relationships may list 64 keys, 8
  of them longer than 200 characters, and `verificationMethod` may have 320
  methods, 40 of them with such a key. A document over any of these is refused:
  - by the resolver, which rejects with an error that names the list;
  - by `selectKey`, `x25519KeyAgreement`, `listedKeys` and `selectPqKey`, also
    when the key is named by `kid`, which had no limit before.
- **A key in `publicKeyBase58` counts as long too.** It is still not read.
- **The id of a method is read in one way everywhere**, as in
  `affinidi-did-common`: `k`, `#k` and the DID with `#k` are the same id, in
  `verificationMethod` and in a relationship. An id without `#` was not found
  before. Where two methods have one id, the first is used. If the two are
  written differently, that can be another key than before. A reference still
  doesn't find a method that is only embedded in a relationship.
- **A method that is listed several times is read once**, and base58 is decoded
  about four times as fast.

### Added

- `checkKeyLimits(didDocument, did)` in `./verification-method`, for a document
  that does not come from this library's resolver, and its limits
  `MAX_VERIFICATION_METHODS` and `MAX_LONG_VERIFICATION_METHODS`.

## [0.19.1] - 2027-01-01

### Changed

- **Values in base58 and lists of keys have a maximum length.** `base58btcDecode`
  reads up to 8,192 characters, and `did:peer` resolves up to 8,192. At most 64
  keys of a relationship are read, and at most 8 of them may be longer than 200
  characters, as post-quantum keys are. A multikey may have at most 4,096
  characters. Longer input is refused with an error that names the limit.

## [0.19.0] - 2026-12-25

### Added

- **`./verification-method` reads ML-DSA-44 / -65 / -87 verifying keys**
  (FIPS 204), so a verifier can check the `mldsa{44,65,87}-jcs-2024` proof a
  hybrid VTA adds to its replies (VTI PR #3508, VTI-KEY-103 / VTI-KEY-222).
  Both encodings: a `Multikey` whose `publicKeyMultibase` carries the
  `mldsa-44-pub` (0x1210), `mldsa-65-pub` (0x1211) or `mldsa-87-pub` (0x1212)
  multicodec — the values VTI's `vta-sdk` `KeyType::multicodec_public` writes —
  and an RFC 9964 `AKP` JWK (`alg` `ML-DSA-44` / `-65` / `-87`, key in `pub`).
  The key comes back with `crv` its parameter set's JOSE name, `publicKey` the
  raw verifying key (1312 / 1952 / 2592 bytes, each checked), and from
  `selectKey` an `AKP` `publicJwk`. Refused: a key of another set's length, an
  `AKP` key of another `alg` or carrying `priv`, and an ML-DSA key under a type
  that pins another curve. New exports `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`,
  `isMlDsa`, and `MULTICODEC.MLDSA{44,65,87}_PUB` in `./multibase`.
- Vectors made by VTI's `vta-signing` (`test/fixtures/ml-dsa-keys/`), checked
  against keys regenerated from their seeds.

### Changed

- **`@noble/post-quantum` 0.7.1 → 0.8.0** (pinned exactly), the version the
  rest of the VTI workspace pins; it takes `@noble/curves` / `@noble/hashes`
  2.5.0 and no longer `@noble/ciphers`. A consumer that also pins 0.8.0 (the
  browser wallet, to verify ML-DSA proofs) then installs one copy. The ML-KEM
  and ML-DSA-65 interop tests against the Rust vectors pass unchanged.
- `publicKeyOf` / `selectKey` can now return an ML-DSA `crv`. A `selectKey`
  without `curves` used to pass over an ML-DSA method as unreadable and may
  now return it; callers that want a particular curve should say so in
  `curves`, as every caller in this library already does.

## [0.18.0] - 2026-12-07

### Added

- **Opt-in hybrid post-quantum DIDComm**, a port of `affinidi-messaging-didcomm`
  0.17.1 (affinidi-tdk-rs#1217). An Affinidi extension on top of DIDComm v2.1:
  the classical envelopes from `pack` / `packAnoncrypt` are unchanged, and the
  hybrid one is only for parties whose DID documents opt in.
  - `packPq` (`./pq-hybrid`) packs hybrid authcrypt
    (`ECDH-1PU+MLKEM768+A256KW`, given a sender) or anoncrypt
    (`ECDH-ES+MLKEM768+A256KW`) for one recipient. The recipient entry also
    carries `pq_kid` and `ek` (the 1088-byte ML-KEM-768 ciphertext). The KEK is
    derived from the curve secret(s) *and* the ML-KEM secret (Concat KDF over
    `Ze ‖ Zs ‖ K`, NIST SP 800-56C r2), with SHA-256 of the ciphertext bound in,
    so breaking either half alone does not open the message. Sender
    authentication stays the classical ECDH-1PU term.
  - `unpack` opens hybrid envelopes when given the recipient's ML-KEM-768
    secret key as `recipient.pqSecretKey` (optionally pinned with
    `recipient.pqKid`), with the same sender binding as authcrypt, and refuses
    them without it. Every result now carries `postQuantum`.
    `recipientPqKid(jwe, kid)` names the ML-KEM key an envelope was made for.
  - Opt-in detection: `recipientPqKey(doc, did)` returns the ML-KEM-768 key
    only when the document lists one under `keyAgreement` **and** a
    `DIDCommMessaging` service accepts `didcomm/v2;env=pq-hybrid` (in the
    endpoint object, an endpoint array or the legacy service-level `accept`).
    Authcrypt is hybrid only when both documents opt in (`senderOptsIn`);
    anoncrypt needs only the recipient. Otherwise use the classical envelope.
- **`./ml-kem`**: ML-KEM-768 (FIPS 203) keys: generation from a 64-byte seed,
  the 2400-byte expanded secret key (with its embedded `H(ek)` checked),
  encapsulate / decapsulate with every length checked first, and multikeys
  `mlkem-768-pub` (0x120c) / `mlkem-768-priv` (0x1314, draft).
- **`./jws-ml-dsa`**: ML-DSA-65 (FIPS 204) signed messages: `signMlDsa65` and
  `verifyMlDsa65Bound`, which, like the Rust verifier, uses only the
  signature whose `kid` is the one given and requires `alg: "ML-DSA-65"`.
- Interop vectors (`test/fixtures/pq-didcomm/rust-vectors.json`) made by the
  Rust crate, and `tools/pq-vectors`, which regenerates them and opens
  JS-made messages with the Rust crate.

### Changed

- **New dependency: `@noble/post-quantum` 0.7.1** (pinned exactly), which
  brings in `@noble/ciphers` 2.4.0.

## [0.17.0] - 2026-12-05

### Fixed

- **net-guard classifies addresses exactly as `affinidi-net-guard` 0.1.4.**
  `isBlockedIp` (and so `assertSafeEndpoint` and `guardedLookup`) now
  refuses the deprecated 6to4 relay anycast `192.88.99.0/24` and every IPv6
  form embedding it (mapped, compatible, NAT64, 6to4, Teredo), the RFC 9780
  dummy prefix `100:0:0:1::/64`, and IPv6 outside `2000::/3` (such as the
  SIIT `::ffff:0:0:0/96`, which was judged by its embedded IPv4 address). It
  now admits what the shared vectors call global and it refused: the
  globally reachable assignments in `2001::/23` (`2001:1::1`-`3`, AMT
  `2001:3::/32`, AS112-v6 `2001:4:112::/48`, ORCHIDv2, DRIP), and Teredo
  and local-use NAT64 (`64:ff9b:1::/48`, `/96` form only) addresses whose
  embedded IPv4 destination is public. Teredo is judged by its client
  address, so Teredo to a private or loopback address stays blocked.

### Added

- `classifyIp` in `./net-guard`, returning the crate's class name (such as
  `"reserved"` or `"loopback via 6to4"`), or `null` for a non-literal.
- The shared conformance vectors (`test/fixtures/net-guard/egress-vectors.v1.json`,
  a copy of the crate's) now run in `npm test`, together with a port of the
  crate's table of every IANA special-purpose range.

### Changed

- **Node 22.12 or later.** `engines.node` is now `>=22.12.0` (was `>=20.0.0`),
  matching `didwebvh-ts` 3.1, which already required it; CI runs on Node 22,
  so `npm ci` no longer warns `EBADENGINE`.
- **`didwebvh-ts` 3.2** (from 3.1).

## [0.16.1] - 2026-11-17

### Fixed

- **did:webs: a service's `type` is compared as a set.** DID Core lets a
  service `type` be one string or a set of strings, but the check of a
  published `did.json` against the services the stream authorises compared
  the JSON as written, so `"TSPTransport"` and `["TSPTransport"]` were
  different services. A host serving the document it derives (the Rust
  `Document` writes every `type` as an array) was refused with
  `DocumentMismatch` ("did.json's services differ from those the stream
  authorises") for any identifier with a designated service, such as a VTA's
  own did:webs. `DelegatorOOBI` is recognised in either form. A different set
  of types is still refused. Ports `affinidi-did-webs` 0.13.9.

## [0.16.0] - 2026-11-12

### Changed

- **`didwebvh-ts` 3.0** (from 2.8). did:webvh and did:scid resolution is
  ported to its W3C DID Resolution result shape; resolved documents and
  metadata are unchanged for callers. The library is now handed a `fetch`
  that refuses every call, so all did:webvh I/O stays behind the egress
  guard (a refusal is a `BlockedEndpointError` with reason
  `"library_fetch"`).

### Removed

- **A did:webvh whose host is `localhost` no longer resolves**, whatever
  `netPolicy` says: `didwebvh-ts` 3 requires a fully qualified domain, so a
  log for `did:webvh:<scid>:localhost%3A8000` fails verification. Local
  development needs an FQDN host (an `/etc/hosts` name, say). A did:scid
  whose log names an FQDN can still be fetched from `src=localhost:<port>`
  under a private-host policy.

## [0.15.0] - 2026-11-12

### Added

- **`did:webs` resolution** (VTI-KEY-003), registered with the default
  resolver and as the `./did-webs` subpath. Pure JavaScript: a port of
  `affinidi-did-webs` 0.13.3 and the `affinidi-keri-core` 0.8.1 it verifies
  with. Fetches `keri.cesr` and `did.json` through the egress guard (no
  redirects, 4 MiB each, read with a cap; a timeout), verifies the whole key
  event stream — KERI 1.0 and 2.0, JSON and native CESR bodies, both counter
  tables; SAIDs and field lists; simple and weighted thresholds; pre-rotation;
  witness receipts; delegation; superseding recovery — reads the designations
  anchored in it (aliases, key agreement, services, key roles) from 1.x TELs
  and 2.x blindable registries, derives the document, and refuses a `did.json`
  that disagrees. `versionId` DID URLs resolve as of a key event. Conformance
  is checked against vectors recorded from the Rust crate.
- `resolve` refuses a deactivated did:webs identifier (`kind: "Deactivated"`);
  `resolveFromArtifacts` returns it with `deactivated: true` and, at the
  deactivating version, a document without keys.
- `DidWebsError` (`code: "E_DID_WEBS"`, `kind` the Rust error variant) and
  `DID_WEBS_ERROR`, exported.
- `@noble/hashes` is a direct dependency (it was already installed through
  `@noble/curves`).
- **Authenticating and encrypting to a did:webs party.** A did:webs document
  carries `JsonWebKey` verification methods (`publicKeyJwk`, ids
  `<did>#<CESR key>`), which every auth path read as "no
  publicKeyMultibase". `./verification-method` (also `verificationMethod` on
  the root export) is now the one place a verification method becomes key
  bytes: `publicKeyOf(vm)` reads `publicKeyJwk` (`JsonWebKey`,
  `JsonWebKey2020`: OKP Ed25519 / X25519, EC P-256) and `publicKeyMultibase`
  (`Multikey`, `Ed25519VerificationKey2020`, `X25519KeyAgreementKey2020` /
  `2019`; a compressed P-256 multikey is decompressed); `selectKey(doc, did,
  relationship, { kid, curves })` chooses a key by its verification
  relationship, through references (absolute or relative) or embedded
  methods; `x25519KeyAgreement(doc, did, { kid })` is the X25519
  `keyAgreement` key. Mediator auth (`parseMediatorEndpoints`), VTA REST auth
  and the VTA DIDComm client (`resolveX25519KeyAgreement`,
  `resolveX25519KeyAgreementKey`, and so its inbound-sender lookup) use it,
  and the `kid` / `skid` they write is the document's own id.
- `p256.uncompressedPoint`: a 33- or 65-byte SEC1 point as the 65-byte form.

### Changed

- The X25519 `keyAgreement` key a client packs to is the first **X25519**
  entry of `keyAgreement`, not the first entry: a did:webs VTA with key roles
  may list a P-256 key ahead of it, which used to fail. An entry of another
  curve or of a type this library cannot read is passed over, never used; a
  key named by `kid` (an inbound `skid`) is used or refused, never substituted.
- Verification methods fail closed: an unknown or missing `type`, a type
  without its encoding, both encodings at once, a curve without a primitive
  here (secp256k1, P-384), a curve the type contradicts, a JWK carrying `d`,
  or a method marked `revoked` is refused. Before, a method was read by its
  `publicKeyMultibase` whatever its `type`.
- VTA REST auth resolves a relative `keyAgreement` reference against the VTA's
  DID (it compared ids exactly, so `#key-1` was not found).

## [0.14.0] - 2026-11-05

### Added

- **did:webvh resolution as of a time.** `resolve(did, { versionTime })` —
  through the resolver, `didWebvh.resolve` and `didWebvh.resolveLog`, and for
  `did:scid:vh:1` — returns the document of the last log entry whose
  `versionTime` is at or before the instant (did:webvh v1.0). The whole log is
  verified first exactly as for a current resolution (hash chain, proofs,
  pre-rotation, witness thresholds). An instant before the DID's first entry
  throws `DidVersionNotFoundError` (`code: "E_DID_VERSION_NOT_FOUND"`, both
  exported). `didwebvh-ts`'s own `versionTime` selector is not used: it
  selects nothing at an instant equal to an entry's `versionTime`, and once it
  has selected an entry it swallows any later failure, skipping the witness
  checks.
- A resolution with `versionTime` bypasses the resolver cache in both
  directions, and neither advances nor is checked against a did:scid source
  book.

## [0.13.0] - 2026-10-26

### Added

- **`did:scid:vh:1` resolution, used natively.** A did:scid DID URL
  (`did:scid:vh:1:<scid>?src=<host>[/<path>]`) resolves through its did:webvh
  log, under the same `netPolicy` (the guard applies to the `src` host), to
  the did:scid's own document: `id` is the bare `did:scid:vh:1:<scid>`, every
  reference the log makes to itself is under it, and `alsoKnownAs` names the
  did:webvh DID and the `src` URL. Mirrors the TDK and `didwebvh-rs`
  `to_scid_did_document`.
- Each resolver keeps a bounded did:scid **source book**: a bare DID
  resolves through the source last verified for its SCID (seed one with
  `resolver.addScidSource(didUrl)`, or `addScidSource` for the default
  resolver), and a log older than one already verified for that SCID is
  refused. All DID URLs of one did:scid share a cache entry.
- `stripScidSrc`, `scidSrc`, `withScidSrc`, `sameReference`, `scidIdentity`
  and `identityOfKid`, and the `./did-scid` subpath.

### Changed

- `pack` adds the `src` of a did:scid `from` to a bare did:scid `skid` of the
  same DID, so a first-contact recipient can resolve the sender.
- `unpack` binds an authcrypt `from` to its `skid` by identity, ignoring a
  did:scid `src`, and `senderDid` is that identity (the bare did:scid for a
  did:scid sender). Other DIDs bind exactly as before.
- Sender-key lookups (`unpackInbound`, `resolveX25519KeyAgreementKey`,
  keyAgreement references in mediator auth and VTA DIDComm) match a key id
  by DID and fragment, ignoring a did:scid `src`. `waitFor({ from })`
  matches senders by identity.

### Fixed

- `VtaDidcommClient.sendAndAwaitReply` no longer leaves an unobserved reply
  waiter when the send throws (e.g. `mediator-transport: not connected`). The
  waiter still rejected later on timeout or socket close, which surfaced as an
  `Uncaught (in promise)` beside the real error.

### Tests

- The Rust round-trip helper (`tools/roundtrip-helper`) is on
  `affinidi-messaging-didcomm` 0.15.9 and unpacks through `unpack_bound`,
  binding the sender key to a key id (an optional `sender_kid` in the request,
  defaulting to the JWE's `skid`). Its response no longer carries
  `legacy_kek_used`.

## [0.12.0] - 2026-09-25

### Changed (breaking)

- **An authcrypt message's `from` must be the DID of its `skid`.** `unpack`
  already required `apu == skid`, which pins the sender *key*; nothing tied
  that key to the `from` the plaintext carries, and consumers read `from`.
  `unpack` now throws `SenderMismatchError` (`code: "E_SENDER_MISMATCH"`) for
  an authcrypt message whose `from` is missing, is a DID URL, or names any DID
  other than the `skid`'s. DIDComm v2 requires both properties of a
  well-formed authcrypt message, so a conforming sender is unaffected. Through
  `MediatorSession` such a frame is reported to `onError` and not acked, like
  any other frame that fails to unpack.
- **`unpack` returns `senderDid`** (the DID of `skid`) beside `senderKid`, and
  for **anoncrypt both are `null`** (previously `senderKid` was `undefined`).
  `senderDid` is the identity to authorise on; `message.from` is documented as
  sender-asserted plaintext.
- **`MediatorSession` passes the verified sender to consumers.**
  `onMessage` and `onMediatorMessage` receive a third argument, a frozen
  `VerifiedSender` `{ did, kid }`. **`waitFor` now resolves
  `{ message, sender }`** instead of the bare message, and takes an optional
  third argument `{ from }` — a DID or list of DIDs — restricting which
  authenticated sender may answer the thread; a message on the thread from
  anyone else is left for other waiters and the listener. `unpackInbound`
  returns `senderDid` too.
- `VtaMediatorClient.sendAndWait` only accepts a reply authenticated as the
  VTA it addressed. Its return value (the message) is unchanged.
- **The sender key is selected by the exact `skid`.** `unpackInbound` used to
  pick a key by the `skid`'s DID alone, so the `senderKid` it reported was the
  header's claim beside a key chosen another way. `senderKeys` entries (a
  `{ kid, publicJwk }` or a list of them) now match only on `kid === skid`
  (a relative `#fragment` resolves against the DID; an entry with no `kid`
  matches nothing), and `resolveSender` is called as `(did, skid)` and held
  to the same rule. `connectVtaViaMediator` resolves the named key with the new
  `resolveX25519KeyAgreementKey(did, kid)`, which requires it to be listed
  under `keyAgreement`. `MediatorSession` seeds the mediator's key with its
  `kid`.
- **A frame that decrypts and is then refused for good is acked and dropped.**
  An authcrypt frame failing the `from` binding (`E_SENDER_MISMATCH`), or an
  anoncrypt frame that carries a `skid` (`E_UNAUTHENTICATED_FRAME`, new), is
  reported to `onError` ("refused and dropped") and acked, so the mediator
  stops redelivering it and it does not occupy the queue. Frames that fail
  to unpack for any other reason — which may be transient — are still left
  queued.

### Added

- `SenderMismatchError`, `E_SENDER_MISMATCH`, `E_UNAUTHENTICATED_FRAME`,
  `didOfKid` and `resolveX25519KeyAgreementKey` exports; the `VerifiedSender`
  and `InboundMessage` types.

### Migration

- `const m = await session.waitFor(thid, ms)` →
  `const { message: m, sender } = await session.waitFor(thid, ms, { from: expectedDid })`.
- Authorise on the listener's `sender.did` (or `unpack`'s `senderDid`), not
  on `message.from`.
- Authcrypt fixtures must carry `from` equal to the sender key's DID.
- Give every `senderKeys` entry its full key id:
  `senderKeys.set(did, { kid, publicJwk })`, and have a `resolveSender` take
  `(did, skid)` and return the key whose id is `skid`.

## [0.11.0] - 2026-09-23

### Added

- **The mediator as a Trust-Task counterparty.** An Affinidi mediator serves
  its `messaging/*` operations surface (statistics, queues, accounts, the
  traffic monitor) as Trust Tasks addressed to *itself*, and a wallet can send
  them over the mediator session it already holds. Three kinds of frame come
  back from the mediator on that socket, and 0.10 handled none of them right:

  - **A reply is now acked.** The mediator stores its reply to a Trust Task in
    the caller's queue *and* pushes it live; the Rust SDK deletes it on
    receipt. This transport never acked a frame whose sender is the mediator
    (to avoid the status ping-pong), so every reply stayed in the caller's
    receive queue — the queue carrying its mail — and replayed on every
    reconnect. A mediator frame of the Trust Tasks envelope type that is
    threaded to a request (`isStoredMediatorReply`) is now acked with the same
    `sha256(frame)` queue-id as any other. Status and problem-report frames
    are still never acked.
  - **A refusal reaches its waiter.** A problem report names the request it
    refuses in `pthid`, not `thid`, so `waitFor` never matched it and a
    `permissionDenied` surfaced as a timeout. `threadOf` keys a problem report
    by its `pthid`. (The mediator threads every refusal since
    affinidi-messaging-mediator 0.28.26.)
  - **`onMediatorMessage`**, a new `MediatorSession` option: an unclaimed
    frame the mediator itself sent — a `messaging/monitor/event` batch, a
    reply that outlived its waiter — goes here instead of to `onMessage`, so a
    consumer that persists every `onMessage` delivery before the ack (R1.6)
    does not write traffic telemetry to storage once a second. Unthreaded
    mediator frames are also no longer buffered for a late waiter, since none
    can want one. Without the option, behaviour is unchanged.
- `threadOf`, `isStoredMediatorReply` and `TRUST_TASK_ENVELOPE_TYPE` are
  exported.

## [0.10.1] - 2026-09-22

### Security

- **Single-label hosts are refused by the endpoint / `did:webvh` net-guard.**
  `isBlockedName` blocked `localhost` and the `*.localhost` / `*.local` /
  `*.internal` / `*.home.arpa` suffixes, but not a bare single-label host
  (`intranet`, `metadata`, `router`) — which is never a public FQDN (the
  platform's search list resolves it) or is a decimal/hex IP spelling the
  dotted-quad check misses. A `did:webvh` (or an advertised endpoint) with such
  a host on a DIDComm resolve path was therefore dialed — a blind-SSRF gap the
  browser wallet's own `did:webvh` guard already closed but this library did
  not. Now refused with `reason: "private_name"`. (SEC #15.)

- **CI actions are pinned to commit SHAs** (`# vX.Y.Z` comments record the
  version each SHA was), the workflow token is `permissions: contents: read`,
  and `actions/checkout` runs with `persist-credentials: false` so the token
  is not left in `.git/config` for later steps to read. A tag is mutable, so
  `@v6` meant "whatever that tag points at when the job runs".
- **`.github/dependabot.yml`** watches `github-actions` and `npm` weekly, with
  a 7-day `cooldown` so a freshly published version is not picked up the day
  it lands.

The net-guard fix above is a shipped-package change, so this release bumps to
**0.10.1** (the CI/Dependabot entries ride along). Consumers
(pnm-browser-plugin) pick it up once published and their range resolves it.

## [0.10.0] - 2026-09-15

### Fixed

- **A long-framed TSP message was routed to the DIDComm unpacker and lost.**
  The inbound demux classified TSP by `text.startsWith("-E")`, which is the
  qb64 spelling of the *short* `-E` count code. Spec Rev 3 widened that count
  to cover all signable content — the ciphertext included — so any message past
  4095 quadlets (~12 KB) is framed with the six-byte long count code instead
  and its text starts `--E`. `"--E…".startsWith("-E")` is false.

  The failure was silent in the worst direction. A TSP frame handed to the
  DIDComm unpacker throws, is logged as a poison frame, and — because the throw
  returns before `_dispatchTspFrame` — is **never acked**, so the mediator
  redelivers it on every reconnect forever while the TSP consumer that wanted
  it never hears. Nothing could have caught this before Rev 3 existed: Rev 2's
  `-E` count covered only the envelope header, a couple of dozen quadlets
  whatever the message size, so it could not produce the frame.

  The mediator's own ingress classifier (`affinidi_tsp::is_tsp`) and the
  wallet's TSP codec (`@openvtc/vti-tsp-js`'s `isTsp`) were fixed for the same
  reason on their own branches. All three have to accept both framings, or a
  large message is dropped at whichever one lags.

### Added

- **`src/tsp-frame.js`** — `isTspFrameText` (qb64, what the demux now calls),
  `isTspFrameBytes` (qb2, the binary-domain twin), and the two magic bytes
  `0xF8` / `0xFB`. Exported from the barrel and as the `./tsp-frame` subpath.

  The predicate was one inline `startsWith` before. It is a module now because
  the rule it encodes is not obvious from the expression, is shared with two
  implementations in other repositories, and has one deliberate exclusion worth
  writing down: Rev 2's long form (`-0E…`, from a superseded draft of the CESR
  v2 tables) is **not** matched, because nothing can emit it — reaching a long
  count under Rev 2's header-only semantics would take ~12 KB of VIDs in one
  envelope — and matching it would route to a TSP consumer a frame no TSP
  implementation produces.

  Reading Rev 2 is unaffected: Rev 2 messages are short-framed and start `-E`
  exactly as they always did. The framing question and the revision question
  are independent, and this library answers only the first — it is key-blind
  for TSP and hands the bytes to a consumer that decides the rest.

## [0.9.1] - 2026-09-12

### Security

- **The DID-resolution cache is bounded.** `resolver.js` expired entries on a
  TTL but had no size limit, and a client resolves DIDs it did not choose — an
  inbound frame's `skid` names its own sender — so whoever can route frames to
  a client decided how much it cached. Two changes bound it:
  - `createResolver(overrides, { maxEntries })`, default **500**, evicting the
    least recently used entry first (a cache hit re-inserts, so Map insertion
    order is the LRU order). Expired entries are dropped first.
  - **`did:key` and `did:peer` are no longer cached at all.** They resolve from
    the identifier itself with no network I/O, so caching them saved nothing,
    and they are free and unlimited to mint — the flooding vector.

### Added

- `resolver.size()` and `didCacheSize()` report the number of cached
  resolutions, and `DEFAULT_DID_CACHE_MAX_ENTRIES` is exported.

### Changed

- A repeat `did:key` / `did:peer` resolution now re-runs its (offline) handler
  instead of being served from cache. Nothing observable changes except that a
  rotated document is never stale for these methods.

## [0.9.0] - 2026-09-12

**Behaviour change:** `did:webvh` resolution now refuses a non-public host,
and `resolveLog` no longer fetches a witness file. See *Migration*.

### Security

- **did:webvh resolution checks the host before fetching the log.** A webvh
  identifier names the host its `did.jsonl` is fetched from, and identifiers
  are not all caller-chosen: `unpackInbound` resolves an inbound frame's
  `skid` before the frame is authenticated, so any party that can route a
  frame through the mediator could make a client GET a host of its choosing.
  `didwebvh-ts` fetched through the global `fetch` with no host check and no
  way to inject one, so the SDK now does the network I/O itself:
  - the log URL is computed here, checked with `net-guard` (`https:` on a
    public host by default) and fetched through `guardedFetch`, so a redirect
    is refused as well;
  - `did-witness.json` is fetched the same way when the log declares
    witnesses, and `witnessProofs` is always passed to `didwebvh-ts` so its
    own unchecked witness fetch never runs;
  - every nested `did:webvh` named in a log entry's or witness file's
    `proof[].verificationMethod` has its host checked **before** the log is
    handed over, because `didwebvh-ts` resolves those itself and that fetch
    cannot be intercepted;
  - each request has a timeout (`timeoutMs`, default 10 s).
- **The plaintext downgrade is exact-match now.** `didwebvh-ts` picks
  `http://` whenever an identifier merely *contains* `localhost`, so
  `did:webvh:<scid>:localhost.attacker.example` was fetched in the clear.
  Only an exact `localhost` host downgrades, and only when the policy admits
  private hosts. A did:webvh host containing `localhost` anywhere is refused
  by default, since upstream would still fetch such a host over plaintext.
- **`netPolicy` reaches DID resolution.** `resolve(did, { netPolicy })` passes
  it through `resolver.js` to the method handler, and
  `connectVtaViaMediator`'s inbound `resolveSender` — the remotely reachable
  path — resolves under the policy the caller gave it.

### Added

- `didWebvh.webvhLogUrl(did, policy)`: the `did.jsonl` URL an identifier
  points at, with its host vetted. Exported so the derivation is testable
  without a network.
- `didWebvh.resolve` options: `netPolicy`, `fetch`, `timeoutMs`.
  `didWebvh.resolveLog` options: `netPolicy`, `witnessProofs`, `scid`.
- `resolveX25519KeyAgreement(did, { netPolicy })`.

### Changed

- `didWebvh.resolveLog` no longer resolves a log that declares witnesses
  unless `witnessProofs` is supplied: it does no I/O, and upstream would
  otherwise fetch `did-witness.json` itself, unchecked.
- `didWebvh.resolve` binds the log to the identifier's SCID (as the upstream
  `resolveDID` did). A log whose SCID does not match is rejected.
- A did:webvh identifier with an IPv6-literal-looking host (more than one
  colon) is refused rather than guessed at.

### Migration

- **Production** webvh DIDs on public `https:` hosts: no change.
- **A local webvh server** (`did:webvh:<scid>:localhost%3A8000`): pass
  `{ netPolicy: { allowInsecure: true, allowPrivate: true } }` to
  `resolve(did, options)`, `didWebvh.resolve` or `createResolver`-backed
  resolution. `allowPrivate` alone keeps the `https:` requirement.
- **Handling refusals:** as elsewhere, test `err.code ===
  "E_BLOCKED_ENDPOINT"`. `err.reason` is `private_name` for a `localhost`
  host and `private_address` for an IP literal.
- **`resolveLog` callers** whose logs declare witnesses must now pass
  `witnessProofs` (or call `resolve(did)`).
- **An injected `fetch`** for webvh resolution must honour
  `redirect: "manual"`.
- Upstream issues, both referenced from `did-webvh.js`: an injectable `fetch`
  covering all three of `didwebvh-ts`'s egress points
  (<https://github.com/decentralized-identity/didwebvh-ts/issues/158>) and the
  substring-`localhost` plaintext downgrade
  (<https://github.com/decentralized-identity/didwebvh-ts/issues/185>). Once
  those ship, the nested-verification-method pre-scan and the local URL
  derivation can go.

## [0.8.0] - 2026-09-11

**Behaviour change for local development:** `allowInsecure: true` no longer
admits loopback or private hosts. See *Migration* below.

### Security

- **Endpoints from a mediator DID document are checked before they are
  dialed.** `parseMediatorEndpoints` (and therefore `resolveMediator`,
  `authenticateToMediator` and `connectVtaViaMediator`) checked only the scheme
  of the REST, auth and WebSocket endpoints a mediator's DID document
  advertises; the host was used as given. Each endpoint now passes the new
  egress guard: no userinfo; no `localhost`, `*.localhost`, `*.local`,
  `*.internal` or `*.home.arpa`; no loopback, private, link-local, CGNAT,
  documentation, multicast or reserved IP literal, including the
  IPv4-mapped, IPv4-compatible, NAT64 and 6to4 forms of those; and, when the
  caller supplies one, a host allow-list. The document is rejected if any
  endpoint fails.
- **No auth request follows a redirect.** Mediator auth and VTA REST auth send
  `redirect: "manual"` and reject a 3xx (Node) or `opaqueredirect` (browser)
  response, so an allowed endpoint cannot pass the request on to another host.
  A caller-supplied `fetch` is wrapped the same way.
- **`MediatorSession` checks `mediator.wsEndpoint`** (`wss:` by default) when
  constructed and again before each socket open, so a hand-built `mediator`
  object is held to the same policy.
- **VTA REST `baseUrl` is checked** by `authenticate` / `refresh` before any
  request: `https:` on a public host by default.
- **Response bodies are no longer copied into error messages.** Mediator auth
  and VTA REST auth errors for a non-2xx, non-JSON or incomplete response put
  the body on `err.body` and the HTTP status on `err.status` instead.

### Added

- **`@openvtc/vti-didcomm-js/net-guard`**: a dependency-free egress guard for
  browsers, MV3 extensions and Node. Exports `assertSafeEndpoint(url, policy)`,
  `guardedFetch(fetchImpl, policy)`, `isBlockedIp(ip)` and
  `BlockedEndpointError` (stable `code: "E_BLOCKED_ENDPOINT"`, plus `reason`,
  `url`, `host` and `label`). Also available from the package root as the
  `netGuard` namespace, with `BlockedEndpointError` and `BLOCKED_ENDPOINT` as
  named exports.
- **`@openvtc/vti-didcomm-js/net-guard/node`**: `guardedLookup(policy)`, a
  `dns.lookup` replacement for `http(s).request`, `https.Agent` or undici's
  `Agent({ connect: { lookup } })`. It refuses a hostname if any resolved
  address is non-public and connects only to the addresses it checked. It is a
  separate subpath, not re-exported from the root, so browser bundles never
  import `node:dns`.
- **`netPolicy: { allowInsecure, allowPrivate, allowHosts }`** on
  `authenticateToMediator`, `resolveMediator`, `parseMediatorEndpoints`,
  `MediatorSession`, `connectVtaViaMediator`, and VTA REST `authenticate` /
  `refresh`.

### Changed

- `allowInsecure` now controls the scheme only. The top-level `allowInsecure`
  option of `authenticateToMediator`, `resolveMediator` and
  `parseMediatorEndpoints` is kept as a **deprecated** alias for
  `netPolicy.allowInsecure`; when both are given, `netPolicy` wins.
- `MediatorSession` refuses a `ws:` endpoint unless `netPolicy.allowInsecure`
  is set. It previously accepted any endpoint.
- VTA REST `authenticate` / `refresh` refuse an `http:` `baseUrl` unless
  `netPolicy.allowInsecure` is set. They previously accepted one.
- HTTP error messages from mediator and VTA REST auth now read
  `<module>: <status> from <url>`, without the status text or body.

### Migration

- **Production** (https/wss on public hosts): no change is required. Passing
  `netPolicy.allowHosts` with the mediator and VTA hosts you expect is
  recommended. In a browser or extension it is the only control that also
  covers a public name resolving to a private address.
- **Local development** against `http://localhost`, `127.0.0.1`, a LAN address
  or a `*.local` name: replace `allowInsecure: true` with
  `netPolicy: { allowInsecure: true, allowPrivate: true }`. Pass the same
  `netPolicy` to `MediatorSession` if you construct it yourself;
  `connectVtaViaMediator` forwards it for you.
- **Handling refusals:** test `err.code === "E_BLOCKED_ENDPOINT"` (or
  `err instanceof BlockedEndpointError`). `err.reason` is one of
  `invalid_url`, `scheme`, `userinfo`, `private_address`, `private_name`,
  `not_allowlisted` or `redirect`.
- **Response details:** read `err.status` and `err.body` rather than parsing
  the error message.
- A custom `fetch` must honour `redirect: "manual"`.

### Fixed

- **Round-trip Rust helper realigned to `affinidi-messaging-didcomm` 0.15
  (test tooling; unblocks CI).** The `roundtrip-rust` interop vectors — the
  JS-pack → Rust-unpack wire-compatibility check — had been failing in CI since
  the 0.5.0 ECDH-1PU cc_tag length-prefix fix (#322): JS pack became
  spec-correct while `tools/roundtrip-helper` still pinned the pre-fix
  `affinidi-messaging-didcomm 0.13`, whose legacy (unprefixed) Concat-KDF KEK
  could no longer unwrap JS's authcrypt (`key unwrap integrity check failed`).
  The helper's 0.13-vs-JS-0.5.0 mismatch — not any wallet code — was the red.
  Bumped the helper to 0.15 (matching the VTA + mediator) and moved the
  key-agreement imports to their new home
  (`affinidi_crypto::jose::key_agreement`); the vectors pass again, so JS↔Rust
  authcrypt is a true compatibility check once more. No shipped-package change
  (helper is `publish = false`, test-only), hence no version bump.

## [0.7.0] - 2026-08-29

### Fixed

- **Inbound TSP frames are now acked, and the consumer is awaited first
  (R1.6).** The single-socket TSP demux added in 0.6.0 routed a `-E` frame to
  `onTspFrame` and returned — before `_dispatchFrame`, which is what acks. But
  the mediator does not treat TSP specially: `handle_inbound_tsp` stores a
  Direct message "reusing the protocol-neutral store path that DIDComm direct
  delivery uses", and live delivery fetches with `DoNotDelete` because
  "redelivery is a notification re-cover, not an ack". TSP obeys the same
  delete-to-ack contract as DIDComm, and nothing was ever deleting.

  Every TSP message a client received therefore stayed queued at the mediator
  and was redelivered on every reconnect, indefinitely. Request/reply masked it
  completely: the consumer's waiter took the first delivery and discarded each
  redelivery as a straggler with no outstanding request. The symptoms are a
  monotonically growing mediator inbox and reconnect traffic that scales with
  everything the client has ever received — neither of which surfaces as an
  error anywhere.

  `_dispatchTspFrame` now applies the ordering `_dispatchFrame` applies to
  DIDComm — hand off, **await**, then ack — with the same `sha256(text)`
  queue-id, which is correct unchanged because the mediator stores the qb64
  text form that it delivers. The bounded `_seen` set now covers TSP too, so a
  redelivery is re-acked without being dispatched twice.

  Two deliberate differences from the DIDComm path, both documented at the
  method: there is no `isQueued` sender check (the mediator speaks DIDComm JSON
  to us and never emits a `-E` frame of its own, and this transport is key-blind
  for TSP regardless), and a **throwing consumer withholds the ack**, so the
  message is redelivered rather than deleted after a failed persist.

### Changed

- **`onTspFrame` may return a promise, and is awaited before the ack.** A
  synchronous handler is unaffected. A handler that persists asynchronously —
  what R1.6 requires of an MV3 host — now completes before the mediator is told
  to delete its copy. A client constructed without `onTspFrame` no longer acks
  TSP frames at all: nothing has handled them, so they stay queued.

## [0.6.2] - 2026-07-16

### Fixed

- **`mediator-transport.js` acks inbound messages only AFTER handing them off
  (D8-F3).** `_dispatchFrame` sent the message-pickup 3.0 `messages-received`
  ack — which makes the mediator delete its queued copy — *before* delivering
  the message to a `waitFor` waiter or the `onMessage` listener. In an MV3 host,
  a worker/offscreen-doc teardown between the ack and the consumer persisting the
  message dropped it permanently (the mediator had already deleted it); a
  consent/confirm request lost there is gone forever. Now the transport:
  - **hands off first, then acks.** `onMessage` may return a promise, which the
    transport awaits before acking — so a listener that persists durably can do
    so before the mediator is told to drop its copy;
  - **dedups at-least-once redelivery.** An un-acked message is redelivered on
    reconnect; a bounded in-memory set of handled mediator queue-ids
    (`sha256(packed frame)`) re-acks a duplicate without re-dispatching it, so a
    lost/racing ack can't double-fire the handler within a session. Durable
    cross-restart dedup remains the consumer's responsibility, and `onMessage`
    is now documented as at-least-once.

  Mediator-originated frames (status, problem-report) are still neither acked
  nor deduped, preserving the anti-ack-loop filter.

## [0.6.1] - 2026-07-16

### Fixed

- **REST auth (`vta-rest-auth.js`) realigned to the current VTA wire
  contract (D8-F2).** The library sent the removed legacy DIDComm message
  types `https://affinidi.com/atm/1.0/authenticate[/refresh]` (the VTA now
  rejects them with "unexpected message type") and parsed response envelopes
  the VTA stopped emitting months ago (`{ sessionId, data: { challenge } }`
  and `{ data: { accessToken, … } }`) — so REST authentication via this
  library could not succeed against a current VTA at all. Now:
  - sends the canonical `https://trusttasks.org/spec/auth/authenticate/0.1`
    and `https://trusttasks.org/spec/auth/refresh/0.1` types;
  - parses the flat `ChallengeResponse` (`{ challenge, sessionId, expiresAt }`,
    no `data` envelope);
  - parses the canonical `AuthenticateResponse` (`{ session, tokens }`), where
    `tokens` carries OAuth-style **relative** lifetimes (`expiresIn`,
    `refreshExpiresIn`); the library converts these to absolute Unix-second
    `accessExpiresAt` / `refreshExpiresAt` against `session.issuedAt`, so the
    public `authenticate()` / `refresh()` return contract is unchanged.

  The challenge request still sends `{ did }` (accepted by the current VTA as a
  one-release deserialize alias of the canonical `subject`). No public API
  change; the `package-lock.json` `version` field (long stale at 0.2.0) is also
  corrected.

## [0.6.2] - 2026-07-16

### Fixed

- **Hand inbound messages to the consumer BEFORE acking the mediator (R1.6).**
  `_dispatchFrame` sent the message-pickup 3.0 `messages-received` ack — which
  makes the mediator delete its queued copy — *before* delivering the message
  to a `waitFor` waiter or the `onMessage` listener. In an MV3 host, a
  worker/offscreen teardown between the ack and the consumer persisting the
  message drops it forever: the mediator has already deleted it and will not
  replay. A consent/confirm request lost there is unrecoverable.

  Delivery is now at-least-once: hand off first (awaiting `onMessage` if it
  returns a promise, so a listener that persists asynchronously finishes
  before the mediator is told to drop its copy), then ack. A bounded
  in-memory set of handled mediator queue-ids re-acks a redelivered duplicate
  without re-dispatching it, so a lost or racing ack cannot double-fire the
  handler within a session.

  **Consumer note:** `onMessage` may now return a promise the transport
  awaits, and must tolerate seeing the same message twice across a reconnect —
  durable cross-restart de-duplication remains the consumer's responsibility.

## [0.6.1] - 2026-07-16

### Fixed

- **REST auth realigned to the current VTA wire contract (R3.6).**
  `vta-rest-auth.js` sent the removed legacy DIDComm message types
  (`https://affinidi.com/atm/1.0/authenticate[/refresh]`) and parsed response
  envelopes the VTA stopped emitting months ago (`{sessionId, data:{challenge}}`
  and `{data:{accessToken,...}}`), so REST auth through this library could not
  succeed against a current VTA at all. Now uses
  `https://trusttasks.org/spec/auth/authenticate/0.1` and the current flat
  response shapes. (Mediator auth is a separate service and legitimately keeps
  its own message type.)

## [0.6.0] - 2026-07-15

### Added

- **TSP frame multiplexing over the mediator socket.** The mediator can
  interleave TSP frames (raw CESR qb2, first byte `0xF8`, delivered as
  base64url text) onto the same WebSocket as DIDComm traffic. A new
  `onTspFrame` handler receives those bytes; without one they are dropped
  rather than being fed to the DIDComm unpacker, which cannot read them.

## [0.5.0] - 2026-06-01

### Fixed

- **ECDH-1PU Concat KDF: length-prefix the content-encryption tag**
  (interop; tracked as #322 in affinidi-messaging-didcomm). `cc_tag` was
  fed into the Concat KDF as SuppPrivInfo **raw**, without the 32-bit
  big-endian length prefix every other OtherInfo field carries. This
  matched the then-buggy `affinidi-messaging-didcomm` (the
  `roundtrip-rust` vectors were generated against it), so JS↔Rust
  authcrypt worked *because both were wrong* — but neither interoperated
  with credo-ts / didcomm-python. The tag is now length-prefixed per the
  ECDH-1PU draft (Appendix B), making `ECDH-1PU+A256KW` authcrypt
  spec-correct. Affects X25519 and P-256; anoncrypt (ECDH-ES) was never
  affected.

### Added

- **Dual-KEK decrypt fallback.** `unpack` derives the spec-correct KEK
  first and, if AES-KW unwrap fails, retries with the legacy (pre-0.5,
  unprefixed-tag) KEK — so an upgraded recipient still reads authcrypt
  from a not-yet-upgraded peer during migration. The result now carries
  `legacyKekUsed` (true when the legacy KEK was used) as a migration
  signal.

### Migration

This is a **breaking authcrypt wire change**: a 0.5 sender's authcrypt
cannot be decrypted by an un-upgraded ≤ 0.4.x recipient. **Upgrade
recipients before senders** — the dual-KEK fallback makes upgraded
recipients accept both old and new senders. Pair with
`affinidi-messaging-didcomm` ≥ 0.14 (the matching Rust fix). The
`roundtrip-rust` interop vectors should be regenerated against a Rust
helper built from didcomm ≥ 0.14.

## [0.4.2] - 2026-05-30

### Added

- **Actionable diagnostics for failed mediator WebSocket upgrades.** A
  failed upgrade previously collapsed into one opaque "WebSocket failed
  to open". The browser `error` event carries no detail, so the handler
  now settles on the `close` event and maps the RFC 6455 close code to a
  cause — `1008` → mediator auth/ACL reject (distinct from the target
  VTA's ACL), `1006` → refused upgrade / TLS / a proxy not passing the
  `Upgrade` header (a CORS-blocked cross-origin upgrade also surfaces
  here), `1015` → TLS failure. The bearer token's `exp` is decoded to
  flag a born-expired / clock-skewed token, and the error carries
  structured `code` / `reason` / `endpoint` fields. Adds a
  `connectTimeoutMs` (default 15s) so a silently-dropped upgrade fails
  fast instead of hanging.
- **Per-frame inbound resilience.** A single bad inbound message
  (undecryptable, malformed, unknown sender, or a throw in dispatch) is
  now logged via a new `onError` hook (default `console.warn`) and
  skipped, so the session never gets stuck on one poison message and
  keeps delivering the rest of the queue. Previously such frames were
  silently dropped.

## [0.4.1] - 2026-05-25

### Fixed

- **Mediator delete loop on `messages-received` ack.** The 0.4.0
  ack-on-delivery feature acked queued messages with the inner DIDComm
  message `id` (set by the original sender), but the Affinidi mediator's
  queue-id is `sha256(packed-JWE bytes)` (see
  `affinidi-messaging-mediator` `memory_store.rs::store_message`). Every
  ack 404'd at the mediator (`w.m.database.message.delete.not_found`),
  the message was never deleted, and it was replayed on every reconnect.
  Worse, the `messages-received` handler always returns a `status` reply
  — itself from the mediator — and the old code acked that too, which
  provoked another status, creating an infinite ~300 ms ack/status
  ping-pong over the live socket. Fix: ack with `sha256(raw frame
  bytes)`, and skip frames whose sender is the mediator (status,
  problem-report, etc. — not queued messages).

## [0.2.0] - 2026-05-21

Additive release — all existing X25519 behaviour is unchanged and remains
the default.

### Added

- **did:peer resolution** (numalgo 2, in-tree): purpose-coded key elements
  (`V`/`E`/`A`/`I`/`D`) mapped to verification relationships, and service
  elements (`S`) with the `t`/`s`/`r`/`a`/`dm` abbreviations expanded.
  Registered as the `peer` method on the default resolver.
- **P-256 (NIST secp256r1) key agreement** for authcrypt (ECDH-1PU) and
  anoncrypt (ECDH-ES). The curve is taken from the recipient's key; the JWE
  `epk` is emitted as `EC`/`P-256`. Proven byte-compatible with
  `affinidi-messaging-didcomm` via the Rust round-trip helper.
- **secp256k1 resolution** in `did:key` (signing key only).
- **EC P-256 JWK support** (`kty: "EC"`, `x`/`y`/`d`) in `jwk.js`, alongside
  the existing OKP (X25519/Ed25519) keys.
- New modules: `p256.js` (P-256 primitive) and `key-agreement.js` (curve
  dispatcher). New subpath exports: `./p256`, `./key-agreement`, `./did-peer`.

### Changed

- `ecdh-1pu`, `ecdh-es`, `pack`, `anoncrypt` and `unpack` are now
  curve-aware. They default to X25519, so existing callers are unaffected.
- The test-only Rust round-trip helper is parametrized for X25519, P-256 and
  K-256 (was X25519-only).

## [0.1.0] - 2026-05-21

### Added

- Initial release. DIDComm v2 authcrypt/anoncrypt
  (ECDH-1PU / ECDH-ES + A256KW + A256CBC-HS512) over X25519.
- `did:key` (Ed25519/X25519/P-256) and `did:webvh` resolution, with a
  pluggable method dispatcher.
- `routing/2.0/forward` envelope wrapping.
- VTA REST `/auth/` challenge-response with JWT refresh.
- ATM mediator transport: challenge-response auth, browser WebSocket with
  message-pickup 3.0 live delivery, and `sendAndWait` correlation.
- Byte-compatibility with `affinidi-messaging-didcomm` 0.13, verified by
  round-tripping through the Rust crate's `unpack` in CI.

[0.2.0]: https://github.com/OpenVTC/vti-didcomm-js/releases/tag/v0.2.0
[0.1.0]: https://github.com/OpenVTC/vti-didcomm-js/releases/tag/v0.1.0
