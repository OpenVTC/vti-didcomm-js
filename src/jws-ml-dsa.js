// ML-DSA-65 (FIPS 204) signed DIDComm messages — a JWS in General JSON
// Serialization, as `affinidi-messaging-didcomm` 0.17.1 writes it with
// `sign_ml_dsa_65` and checks it with `verify_ml_dsa_65_bound`.
//
// Part of the opt-in post-quantum extension: only a verifier that has the
// signer's ML-DSA-65 key (1952 bytes) can check one. Pure ML-DSA with an
// empty context, as the Rust crate signs; signatures are 3309 bytes.
//
//   { "payload": "<b64u(message)>",
//     "signatures": [
//       { "protected": "<b64u({ typ, alg: \"ML-DSA-65\", kid })>",
//         "header": { "kid": "<kid>" },
//         "signature": "<b64u(3309 bytes)>" } ] }

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as b64u from "./base64url.js";

export const ALG_ML_DSA_65 = "ML-DSA-65";
export const PUBLIC_KEY_LEN = 1952;
export const SEED_LEN = 32;
export const SIGNATURE_LEN = 3309;
/** Signatures one JWS may carry, as the Rust parser's default limit. */
export const MAX_SIGNATURES = 16;

const TYP = "application/didcomm-signed+json";
// Largest base64url signature decoded at all (Rust: 8192 bytes).
const MAX_SIGNATURE_LEN = 8192;

/**
 * Generate an ML-DSA-65 key pair.
 *
 * @param {Uint8Array} [seed] - 32-byte FIPS 204 seed `xi`; random when omitted.
 * @returns {{ seed: Uint8Array, publicKey: Uint8Array }} the seed is the
 *   secret to store (as the Rust crate does); the public key is 1952 bytes.
 */
export function generateKeyPair(seed) {
  let s = seed;
  if (s === undefined) {
    s = new Uint8Array(SEED_LEN);
    crypto.getRandomValues(s);
  } else {
    requireBytes(s, SEED_LEN, "seed");
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(s);
  secretKey.fill(0);
  return { seed: s.slice(), publicKey };
}

/**
 * Sign `payload` with ML-DSA-65, producing a JWS General JSON string.
 *
 * @param {Uint8Array} payload - typically a serialized DIDComm message.
 * @param {string} kid - the signer's key id (DID URL).
 * @param {Uint8Array} seed - 32-byte FIPS 204 seed `xi`.
 * @returns {string}
 */
export function signMlDsa65(payload, kid, seed) {
  if (!(payload instanceof Uint8Array)) throw new TypeError("signMlDsa65: payload must be a Uint8Array");
  if (typeof kid !== "string" || kid.length === 0) throw new TypeError("signMlDsa65: kid required");
  requireBytes(seed, SEED_LEN, "seed");
  const headerB64 = b64u.encode(
    new TextEncoder().encode(JSON.stringify({ typ: TYP, alg: ALG_ML_DSA_65, kid })),
  );
  const payloadB64 = b64u.encode(payload);
  const { secretKey } = ml_dsa65.keygen(seed);
  let signature;
  try {
    signature = ml_dsa65.sign(new TextEncoder().encode(`${headerB64}.${payloadB64}`), secretKey);
  } finally {
    secretKey.fill(0);
  }
  return JSON.stringify({
    payload: payloadB64,
    signatures: [{ protected: headerB64, header: { kid }, signature: b64u.encode(signature) }],
  });
}

/**
 * Verify the ML-DSA-65 signature `kid` made on a JWS.
 *
 * The signature is the one whose `kid` (protected header, else the
 * per-signature header) is exactly `kid`; its `alg` must be `ML-DSA-65`.
 *
 * @param {string} jwsJson
 * @param {string} kid
 * @param {Uint8Array} publicKey - 1952-byte ML-DSA-65 key resolved for `kid`.
 * @returns {{ payload: Uint8Array, signerKid: string }}
 * @throws {Error} with `code` `E_SIGNER_BINDING` when no signature is by
 *   `kid`, `E_UNSUPPORTED_ALG` for another `alg`, `E_INVALID` for a
 *   malformed JWS and `E_VERIFICATION` when the signature does not verify.
 */
export function verifyMlDsa65Bound(jwsJson, kid, publicKey) {
  if (typeof jwsJson !== "string") throw new TypeError("verifyMlDsa65Bound: jwsJson must be a string");
  requireBytes(publicKey, PUBLIC_KEY_LEN, "public key");
  let jws;
  try {
    jws = JSON.parse(jwsJson);
  } catch (e) {
    throw coded("E_INVALID", `invalid JWS JSON: ${e.message}`);
  }
  if (!jws || typeof jws !== "object" || typeof jws.payload !== "string" || !Array.isArray(jws.signatures)) {
    throw coded("E_INVALID", "not a JWS in General JSON Serialization");
  }
  if (jws.signatures.length === 0) throw coded("E_INVALID", "no signatures in JWS");
  if (jws.signatures.length > MAX_SIGNATURES) {
    throw coded("E_INVALID", `JWS carries ${jws.signatures.length} signatures, more than the ${MAX_SIGNATURES} accepted`);
  }
  const payload = b64u.decode(jws.payload);

  let match = null;
  for (const entry of jws.signatures) {
    if (!entry || typeof entry.protected !== "string" || typeof entry.signature !== "string") {
      throw coded("E_INVALID", "malformed signature entry");
    }
    let header;
    try {
      header = JSON.parse(new TextDecoder().decode(b64u.decode(entry.protected)));
    } catch (e) {
      throw coded("E_INVALID", `invalid protected header: ${e.message}`);
    }
    const entryKid = typeof header?.kid === "string" ? header.kid : entry.header?.kid;
    if (match === null && entryKid === kid) match = { entry, header };
  }
  if (match === null) throw coded("E_SIGNER_BINDING", `no signature in the JWS is by ${kid}`);
  if (match.header.alg !== ALG_ML_DSA_65) {
    throw coded("E_UNSUPPORTED_ALG", `signature alg ${JSON.stringify(match.header.alg)} is not ML-DSA-65`);
  }
  if (match.entry.signature.length > Math.ceil((MAX_SIGNATURE_LEN * 4) / 3)) {
    throw coded("E_INVALID", "signature too long");
  }
  const signature = b64u.decode(match.entry.signature);
  if (signature.length !== SIGNATURE_LEN) {
    throw coded("E_VERIFICATION", `ML-DSA-65 signature must be ${SIGNATURE_LEN} bytes, got ${signature.length}`);
  }
  const signingInput = new TextEncoder().encode(`${match.entry.protected}.${jws.payload}`);
  let ok = false;
  try {
    ok = ml_dsa65.verify(signature, signingInput, publicKey);
  } catch {
    ok = false;
  }
  if (!ok) throw coded("E_VERIFICATION", "ML-DSA-65 signature does not verify");
  return { payload, signerKid: kid };
}

function coded(code, message) {
  const e = new Error(`jws-ml-dsa: ${message}`);
  e.code = code;
  return e;
}

function requireBytes(value, len, what) {
  if (!(value instanceof Uint8Array)) throw new TypeError(`jws-ml-dsa: ${what} must be a Uint8Array`);
  if (value.length !== len) throw new Error(`jws-ml-dsa: ${what} must be ${len} bytes, got ${value.length}`);
}
