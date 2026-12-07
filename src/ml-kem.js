// ML-KEM-768 (FIPS 203) keys for the opt-in hybrid post-quantum DIDComm
// envelope. Port of `affinidi_crypto::ml_kem`.
//
// Key forms, as the Rust crate stores them:
//   - public key: the 1184-byte encapsulation key, multicodec
//     `mlkem-768-pub` (0x120c).
//   - secret key: the 2400-byte FIPS 203 decapsulation key ("expanded"),
//     multicodec `mlkem-768-priv` (0x1314, draft). A 64-byte seed `d ‖ z`
//     is accepted wherever a secret key is and expanded on the spot.
//
// Every length is checked before any primitive runs. @noble/post-quantum
// additionally refuses an encapsulation key whose coefficients are not
// reduced mod q (FIPS 203 §7.2 modulus check) and a decapsulation key whose
// embedded H(ek) does not match its ek (§7.3 hash check).

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import * as multibase from "./multibase.js";

export const PUBLIC_KEY_LEN = 1184;
export const SECRET_KEY_LEN = 2400;
export const SEED_LEN = 64;
export const CIPHERTEXT_LEN = 1088;
export const SHARED_SECRET_LEN = 32;

/** Unsigned-varint multicodec prefixes: `mlkem-768-pub` 0x120c, `mlkem-768-priv` 0x1314. */
export const MULTICODEC = Object.freeze({
  PUB: new Uint8Array([0x8c, 0x24]),
  PRIV: new Uint8Array([0x94, 0x26]),
});

/**
 * Generate an ML-KEM-768 key pair.
 *
 * @param {Uint8Array} [seed] - 64-byte seed `d ‖ z` for deterministic
 *   generation; random when omitted.
 * @returns {{ publicKey: Uint8Array, secretKey: Uint8Array }} 1184-byte
 *   public key and 2400-byte expanded secret key.
 */
export function generateKeyPair(seed) {
  let s = seed;
  if (s === undefined) {
    s = new Uint8Array(SEED_LEN);
    crypto.getRandomValues(s);
  } else {
    requireBytes(s, SEED_LEN, "seed");
  }
  const { publicKey, secretKey } = ml_kem768.keygen(s);
  if (seed === undefined) s.fill(0);
  return { publicKey, secretKey };
}

/**
 * The 2400-byte expanded secret key for a 64-byte seed or a 2400-byte
 * expanded key. An expanded key's embedded `H(ek)` is checked against its
 * embedded `ek`.
 *
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
export function secretKeyFrom(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("ml-kem: secret key must be a Uint8Array");
  }
  if (bytes.length === SEED_LEN) return ml_kem768.keygen(bytes).secretKey;
  if (bytes.length !== SECRET_KEY_LEN) {
    throw new Error(
      `ml-kem: secret key must be a ${SEED_LEN}-byte seed or ${SECRET_KEY_LEN}-byte expanded key, got ${bytes.length}`,
    );
  }
  // FIPS 203 §7.3 hash check: the embedded H(ek) must be SHA3-256 of the
  // embedded ek. Compared in constant time.
  const h = sha3_256(publicKeyOf(bytes));
  if (!constantTimeEqual(h, bytes.subarray(1152 + PUBLIC_KEY_LEN, 1152 + PUBLIC_KEY_LEN + 32))) {
    throw new Error("ml-kem: invalid expanded secret key: hash check failed");
  }
  return bytes.slice();
}

/**
 * The encapsulation key embedded in a 2400-byte expanded secret key
 * (FIPS 203: `dk = dk_pke ‖ ek ‖ H(ek) ‖ z`).
 *
 * @param {Uint8Array} secretKey
 * @returns {Uint8Array} 1184 bytes
 */
export function publicKeyOf(secretKey) {
  requireBytes(secretKey, SECRET_KEY_LEN, "secret key");
  return secretKey.slice(1152, 1152 + PUBLIC_KEY_LEN);
}

/**
 * Encapsulate a fresh shared secret to `publicKey`.
 *
 * @param {Uint8Array} publicKey - 1184 bytes
 * @returns {{ cipherText: Uint8Array, sharedSecret: Uint8Array }} 1088-byte
 *   ciphertext and 32-byte shared secret. Zero the secret after use.
 */
export function encapsulate(publicKey) {
  requireBytes(publicKey, PUBLIC_KEY_LEN, "public key");
  return ml_kem768.encapsulate(publicKey);
}

/**
 * Decapsulate `cipherText` with `secretKey`. A ciphertext made for another
 * key yields an unrelated secret (implicit rejection), so the caller's key
 * unwrap is what fails.
 *
 * @param {Uint8Array} cipherText - 1088 bytes
 * @param {Uint8Array} secretKey - 2400-byte expanded key or 64-byte seed
 * @returns {Uint8Array} 32-byte shared secret. Zero it after use.
 */
export function decapsulate(cipherText, secretKey) {
  requireBytes(cipherText, CIPHERTEXT_LEN, "ciphertext");
  const expanded = secretKeyFrom(secretKey);
  try {
    // noble wipes the key it is given, so hand it a copy.
    return ml_kem768.decapsulate(cipherText, expanded);
  } finally {
    expanded.fill(0);
  }
}

/**
 * `z…` multikey for an ML-KEM-768 public key.
 *
 * @param {Uint8Array} publicKey
 * @returns {string}
 */
export function publicKeyMultibase(publicKey) {
  requireBytes(publicKey, PUBLIC_KEY_LEN, "public key");
  return multibase.encodeMultikey(MULTICODEC.PUB, publicKey);
}

/**
 * `z…` multikey for an ML-KEM-768 secret key, in its expanded form.
 *
 * @param {Uint8Array} secretKey - expanded key or seed
 * @returns {string}
 */
export function secretKeyMultibase(secretKey) {
  return multibase.encodeMultikey(MULTICODEC.PRIV, secretKeyFrom(secretKey));
}

/**
 * Decode an ML-KEM-768 public or secret multikey.
 *
 * @param {string} value
 * @returns {{ kind: "public"|"secret", key: Uint8Array }}
 */
export function fromMultibase(value) {
  const { codec, key } = multibase.decodeMultikey(value);
  if (sameBytes(codec, MULTICODEC.PUB)) {
    requireBytes(key, PUBLIC_KEY_LEN, "public key");
    return { kind: "public", key };
  }
  if (sameBytes(codec, MULTICODEC.PRIV)) {
    return { kind: "secret", key: secretKeyFrom(key) };
  }
  throw new Error("ml-kem: not an ML-KEM-768 multikey");
}

/**
 * Whether a multicodec prefix is `mlkem-768-pub`.
 *
 * @param {Uint8Array} codec
 * @returns {boolean}
 */
export function isPublicCodec(codec) {
  return sameBytes(codec, MULTICODEC.PUB);
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function sameBytes(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function requireBytes(value, len, what) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`ml-kem: ${what} must be a Uint8Array`);
  }
  if (value.length !== len) {
    throw new Error(`ml-kem: ${what} must be ${len} bytes, got ${value.length}`);
  }
}
