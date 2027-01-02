# Limits for the number of keys: what the Rust library says

`cases.js` builds DID documents at and over the limits. `rust-verdicts.json`
holds the answer of `affinidi-did-common` 0.6.12 (affinidi-tdk-rs commit
7023a81ca9a5) to each: `"accepted"`, or the list that is over its limit, the
limit, and whether it is the one for long keys. `sha256` is that of the
document's `JSON.stringify` text, so a test fails when a document was changed
after Rust read it.

To make them again, run a small program (not committed) in that crate that
reads each document with `Document::from_json_with_base(document, did)` and
writes the result of `check_key_limits()`.
