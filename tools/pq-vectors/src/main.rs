//! Interop vectors for the opt-in hybrid post-quantum DIDComm extension.
//!
//! `gen`  : prints fixtures (fixed keys + envelopes Rust made) as JSON.
//! `open` : reads `{ kind, message }` on stdin, where `message` was made by
//!          vti-didcomm-js with the fixture keys, and opens it with the Rust
//!          crate. Prints `{ ok, plaintext | error }`.
//!
//! Test-only: every key here is a fixed, public test key.

use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_crypto::ml_kem::MlKem768PrivateKey;
use affinidi_messaging_didcomm::jwe::decrypt::{SenderKey, decrypt_bound_pq};
use affinidi_messaging_didcomm::jwe::encrypt::{self, PqRecipient};
use affinidi_messaging_didcomm::jws::{sign, verify};
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use serde_json::{Value, json};
use std::io::Read;

const ALICE_DID: &str = "did:example:alice";
const ALICE_KID: &str = "did:example:alice#key-x25519";
const ALICE_SIG_KID: &str = "did:example:alice#key-mldsa65";
const BOB_KID: &str = "did:example:bob#key-x25519";
const BOB_PQ_KID: &str = "did:example:bob#key-mlkem768";

struct Keys {
    alice: PrivateKeyAgreement,
    bob: PrivateKeyAgreement,
    bob_pq: MlKem768PrivateKey,
    mldsa_seed: [u8; 32],
}

fn keys() -> Keys {
    Keys {
        alice: PrivateKeyAgreement::from_raw_bytes(Curve::X25519, &[0x11; 32]).unwrap(),
        bob: PrivateKeyAgreement::from_raw_bytes(Curve::X25519, &[0x22; 32]).unwrap(),
        bob_pq: MlKem768PrivateKey::from_seed(&[0x33; 64]).unwrap(),
        mldsa_seed: [0x44; 32],
    }
}

fn plaintext() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "pq-vector-1",
        "type": "https://didcomm.org/basicmessage/2.0/message",
        "from": ALICE_DID,
        "to": ["did:example:bob"],
        "body": { "content": "quantum-safe hello" }
    }))
    .unwrap()
}

fn generate() {
    let k = keys();
    let (bob_pub, bob_pq_pub) = (k.bob.public_key(), k.bob_pq.public_key());
    let r = [PqRecipient { kid: BOB_KID, public: &bob_pub, pq_kid: BOB_PQ_KID, pq_public: &bob_pq_pub }];
    let pt = plaintext();
    let mldsa = affinidi_crypto::ml_dsa::generate_ml_dsa_65(Some(&k.mldsa_seed));
    let out = json!({
        "description": "Opt-in hybrid post-quantum DIDComm interop vectors, made by affinidi-messaging-didcomm 0.17.1 (affinidi-tdk-rs#1217). Fixed public test keys.",
        "plaintext": String::from_utf8(pt.clone()).unwrap(),
        "keys": {
            "alice": { "did": ALICE_DID, "kid": ALICE_KID,
                       "x25519_private": B64::encode_string(&[0x11; 32]),
                       "x25519_public": B64::encode_string(&k.alice.public_key().to_public_bytes()),
                       "sig_kid": ALICE_SIG_KID,
                       "mldsa65_seed": B64::encode_string(&k.mldsa_seed),
                       "mldsa65_public": B64::encode_string(&mldsa.public_bytes) },
            "bob": { "kid": BOB_KID, "pq_kid": BOB_PQ_KID,
                     "x25519_private": B64::encode_string(&[0x22; 32]),
                     "x25519_public": B64::encode_string(&bob_pub.to_public_bytes()),
                     "mlkem768_seed": B64::encode_string(&[0x33; 64]),
                     "mlkem768_public_multibase": affinidi_encoding::encode_multikey(affinidi_encoding::ML_KEM_768_PUB, &bob_pq_pub.to_bytes()),
                     "mlkem768_private_multibase": affinidi_encoding::encode_multikey(affinidi_encoding::ML_KEM_768_PRIV, &k.bob_pq.to_expanded_bytes()) }
        },
        "authcrypt_pq": encrypt::authcrypt_pq(&pt, ALICE_KID, &k.alice, &r).unwrap(),
        "anoncrypt_pq": encrypt::anoncrypt_pq(&pt, &r).unwrap(),
        "ml_dsa_65_jws": sign::sign_ml_dsa_65(&pt, ALICE_SIG_KID, &k.mldsa_seed).unwrap(),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

fn open() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    let req: Value = serde_json::from_str(&input).unwrap();
    let message = req["message"].as_str().unwrap();
    let k = keys();
    let alice_pub = k.alice.public_key();
    let result: Result<Vec<u8>, String> = match req["kind"].as_str().unwrap() {
        "authcrypt_pq" => decrypt_bound_pq(message, BOB_KID, &k.bob, &k.bob_pq, Some(SenderKey::new(ALICE_KID, &alice_pub)))
            .map_err(|e| e.to_string())
            .and_then(|d| if d.is_post_quantum() && d.authenticated { Ok(d.plaintext) } else { Err("not authenticated PQ".into()) }),
        "anoncrypt_pq" => decrypt_bound_pq(message, BOB_KID, &k.bob, &k.bob_pq, None)
            .map_err(|e| e.to_string())
            .and_then(|d| if d.is_post_quantum() { Ok(d.plaintext) } else { Err("not PQ".into()) }),
        "ml_dsa_65_jws" => {
            let pk = affinidi_crypto::ml_dsa::generate_ml_dsa_65(Some(&k.mldsa_seed)).public_bytes.clone();
            verify::verify_ml_dsa_65_bound(message, ALICE_SIG_KID, &pk).map(|v| v.payload).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown kind {other}")),
    };
    let out = match result {
        Ok(pt) => json!({ "ok": true, "plaintext": String::from_utf8_lossy(&pt) }),
        Err(e) => json!({ "ok": false, "error": e }),
    };
    println!("{out}");
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("gen") => generate(),
        Some("open") => open(),
        _ => {
            eprintln!("usage: pq-didcomm-vectors gen|open");
            std::process::exit(2)
        }
    }
}
