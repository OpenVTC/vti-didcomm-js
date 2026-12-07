# pq-didcomm-vectors

Test-only helper for `test/pq-interop-rust.test.js`, the interop check of the
opt-in hybrid post-quantum DIDComm extension against `affinidi-messaging-didcomm`.

- `pq-didcomm-vectors gen > ../../test/fixtures/pq-didcomm/rust-vectors.json`
  regenerates the Rust → JS vectors: fixed public test keys, and an authcrypt
  envelope, an anoncrypt envelope and an ML-DSA-65 JWS the Rust crate made.
- `pq-didcomm-vectors open` reads `{ "kind", "message" }` on stdin and opens a
  JS-made message with the Rust crate. The interop test drives it, and skips
  the JS → Rust half when the binary is not built.

```sh
cargo build --manifest-path tools/pq-vectors/Cargo.toml
```

Until `affinidi-messaging-didcomm` 0.17.1, `affinidi-crypto` 0.5.1 and
`affinidi-encoding` 0.2.1 are on crates.io, point the build at a local
`affinidi-tdk-rs` checkout of `feat/pq-didcomm` by adding to `Cargo.toml`:

```toml
[patch.crates-io]
affinidi-messaging-didcomm = { path = "<tdk>/crates/messaging/affinidi-messaging-didcomm" }
affinidi-crypto = { path = "<tdk>/crates/core/affinidi-crypto" }
affinidi-encoding = { path = "<tdk>/crates/core/affinidi-encoding" }
```

A vector that disagrees with the JS port is a bug in one of the two, never
something to delete.
