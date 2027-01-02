// DID document verification methods → key bytes, chosen by relationship.
//
// The one place this library turns a verification method into a public key.
// Every auth and encryption path (mediator auth, VTA REST auth, the VTA
// DIDComm client and its inbound-sender lookup) goes through here, so a DID
// method that publishes its keys differently is supported everywhere at once
// or nowhere.
//
// Two encodings are read:
//
//   - `publicKeyMultibase` (multicodec multikey) — did:key, did:peer,
//     did:webvh, did:scid. Types `Multikey`, `Ed25519VerificationKey2020`,
//     `X25519KeyAgreementKey2020`, `X25519KeyAgreementKey2019`. A `Multikey`
//     may also hold an ML-DSA-44 / -65 / -87 verifying key (FIPS 204;
//     `mldsa-44-pub` 0x1210, `mldsa-65-pub` 0x1211, `mldsa-87-pub` 0x1212).
//   - `publicKeyJwk` — did:webs (`JsonWebKey`, ids `<did>#<CESR key>`), and
//     `JsonWebKey2020`. Read through `jwk.js`: OKP Ed25519 / X25519 and EC
//     P-256; and here, an RFC 9964 `AKP` key whose `alg` is `ML-DSA-44`,
//     `ML-DSA-65` or `ML-DSA-87`, carried in `pub`.
//
// An ML-DSA key is returned with `crv` set to its parameter set's JOSE name
// (`ML-DSA-65`), `publicKey` the raw FIPS 204 verifying key (1312 / 1952 /
// 2592 bytes) and, from `selectKey`, `publicJwk` its `AKP` JWK. It is a
// signature key only: nothing here derives a key-agreement key from it.
//
// Anything else fails closed: an unknown `type`, a type whose encoding the
// method does not carry (a `JsonWebKey` with only `publicKeyMultibase`), both
// encodings at once, a curve this library has no primitive for (secp256k1,
// P-384), a curve that contradicts the type, a JWK carrying private material
// (`d`, or an `AKP` key's `priv`), an `AKP` key of another algorithm or whose
// `pub` is not its parameter set's length, or a method marked `revoked`.
//
// A key is chosen by its verification relationship (`keyAgreement`,
// `authentication`, `assertionMethod`, …), never as "the first key of the
// right curve" in `verificationMethod[]`. A did:webs identifier with key roles
// (VTI-KEY-150 / VTI-KEY-173) binds different keys to each relationship, and a
// key listed under one relationship is not authorised for another. Entries are
// references (absolute or relative to the DID) into `verificationMethod[]` or
// embedded methods, as DID Core allows.
//
// The `kid` returned is the method's own id, made absolute against the DID
// when the document writes it relative — so the `kid` / `skid` this library
// puts in a JWE header is exactly the id in the party's document.

import * as multibase from "./multibase.js";
import * as jwk from "./jwk.js";
import * as p256 from "./p256.js";
import * as b64u from "./base64url.js";
import { sameReference, stripScidSrc } from "./did-scid.js";

/** Curves this library has a primitive for. */
export const ED25519 = "Ed25519";
export const X25519 = "X25519";
export const P256 = "P-256";
/** ML-DSA parameter sets (FIPS 204), by their JOSE names (RFC 9964). */
export const ML_DSA_44 = "ML-DSA-44";
export const ML_DSA_65 = "ML-DSA-65";
export const ML_DSA_87 = "ML-DSA-87";

/** Verifying-key length of each ML-DSA parameter set (FIPS 204 Table 2). */
const ML_DSA_PUBLIC_KEY_LEN = new Map([
  [ML_DSA_44, 1312],
  [ML_DSA_65, 1952],
  [ML_DSA_87, 2592],
]);

/** Verification method types that carry `publicKeyMultibase`, and the curve each pins (null: any). */
const MULTIKEY_TYPES = new Map([
  ["Multikey", null],
  ["Ed25519VerificationKey2020", ED25519],
  ["X25519KeyAgreementKey2020", X25519],
  ["X25519KeyAgreementKey2019", X25519],
]);

/** Verification method types that carry `publicKeyJwk`. */
const JWK_TYPES = new Set(["JsonWebKey", "JsonWebKey2020"]);

const CODECS = [
  [multibase.MULTICODEC.ED25519_PUB, ED25519],
  [multibase.MULTICODEC.X25519_PUB, X25519],
  [multibase.MULTICODEC.P256_PUB, P256],
  [multibase.MULTICODEC.MLDSA44_PUB, ML_DSA_44],
  [multibase.MULTICODEC.MLDSA65_PUB, ML_DSA_65],
  [multibase.MULTICODEC.MLDSA87_PUB, ML_DSA_87],
];

/**
 * Whether `crv` names an ML-DSA parameter set.
 *
 * @param {unknown} crv
 * @returns {crv is "ML-DSA-44"|"ML-DSA-65"|"ML-DSA-87"}
 */
export function isMlDsa(crv) {
  return typeof crv === "string" && ML_DSA_PUBLIC_KEY_LEN.has(crv);
}

/**
 * The public key a verification method carries.
 *
 * @param {Object} vm - a verification method object.
 * @returns {{ crv: "Ed25519"|"X25519"|"P-256"|"ML-DSA-44"|"ML-DSA-65"|"ML-DSA-87", publicKey: Uint8Array }}
 *   `publicKey` is 32 raw bytes for Ed25519 / X25519, the 65-byte
 *   uncompressed SEC1 point for P-256 — the form `key-agreement.js` and
 *   `jwk.publicJwk` take — and the raw FIPS 204 verifying key for ML-DSA.
 * @throws {Error} on anything it cannot read unambiguously (see the module
 *   documentation).
 */
export function publicKeyOf(vm) {
  if (!vm || typeof vm !== "object" || Array.isArray(vm)) {
    throw new TypeError("verification-method: a verification method must be an object");
  }
  const label = typeof vm.id === "string" ? vm.id : "(no id)";
  if (vm.revoked !== undefined && vm.revoked !== null) {
    throw new Error(`verification-method: ${label} is revoked`);
  }
  const hasMultibase = vm.publicKeyMultibase !== undefined;
  const hasJwk = vm.publicKeyJwk !== undefined;
  if (hasMultibase && hasJwk) {
    throw new Error(`verification-method: ${label} carries both publicKeyMultibase and publicKeyJwk`);
  }
  if (MULTIKEY_TYPES.has(vm.type)) {
    if (!hasMultibase) {
      throw new Error(`verification-method: ${label} is a ${vm.type} without publicKeyMultibase`);
    }
    const key = fromMultikey(vm.publicKeyMultibase, label);
    const pinned = MULTIKEY_TYPES.get(vm.type);
    if (pinned && key.crv !== pinned) {
      throw new Error(`verification-method: ${label} is a ${vm.type} holding a ${key.crv} key`);
    }
    return key;
  }
  if (JWK_TYPES.has(vm.type)) {
    if (!hasJwk) {
      throw new Error(`verification-method: ${label} is a ${vm.type} without publicKeyJwk`);
    }
    return fromJwk(vm.publicKeyJwk, label);
  }
  throw new Error(`verification-method: ${label} has unsupported type ${JSON.stringify(vm.type)}`);
}

/**
 * Choose a key from `relationship` of a DID document.
 *
 * With `kid`, the entry whose id is exactly `kid` (a did:scid `src` aside),
 * which must be readable and of one of `curves`; it is refused if it is
 * listed only under another relationship. Without `kid`, the first entry
 * that is readable and of one of `curves`, in document order — an entry of
 * another curve or of a type this library cannot read is passed over, never
 * used.
 *
 * @param {Object} didDocument
 * @param {string} did - the DID the document was resolved for; the base of
 *   relative ids.
 * @param {"keyAgreement"|"authentication"|"assertionMethod"|"capabilityInvocation"|"capabilityDelegation"} relationship
 * @param {Object} [options]
 * @param {string} [options.kid] - absolute key id to select.
 * @param {string[]} [options.curves] - acceptable curves (default: any this
 *   library supports).
 * @param {string} [options.label] - prefix for error messages, in place of
 *   `verification-method`.
 * @returns {{ kid: string, crv: "Ed25519"|"X25519"|"P-256"|"ML-DSA-44"|"ML-DSA-65"|"ML-DSA-87", publicKey: Uint8Array, publicJwk: Object }}
 *   `publicJwk` is an `AKP` JWK (`kty`, `alg`, `pub`) for an ML-DSA key.
 * @throws {Error} when no entry qualifies, or for a document over a limit of
 *   `checkKeyLimits`, with `kid` too.
 */
export function selectKey(didDocument, did, relationship, { kid, curves, label } = {}) {
  try {
    return select(didDocument, did, relationship, { kid, curves });
  } catch (e) {
    if (label && typeof e?.message === "string" && e.message.startsWith(PREFIX)) {
      e.message = `${label}: ${e.message.slice(PREFIX.length)}`;
    }
    throw e;
  }
}

const PREFIX = "verification-method: ";

/** Most entries of one verification relationship. One listed twice counts twice. */
export const MAX_LISTED_KEYS = 64;
/** Most of them that may name a long key, as post-quantum keys are. */
export const MAX_LONG_KEYS = 8;
/** Most methods in `verificationMethod`: as many as the five relationships can list together. */
export const MAX_VERIFICATION_METHODS = 5 * MAX_LISTED_KEYS;
/** Most of them that may hold a long key. */
export const MAX_LONG_VERIFICATION_METHODS = 5 * MAX_LONG_KEYS;
/** A key of more characters is long. An Ed25519, X25519 or P-256 key has about 50. */
export const LONG_KEY_CHARS = 200;

const RELATIONSHIPS = ["authentication", "assertionMethod", "keyAgreement", "capabilityInvocation", "capabilityDelegation"];

/**
 * Refuse a DID document that lists more keys than a reader has to accept, as
 * `Document::check_key_limits` of `affinidi-did-common` does: in any of the
 * five relationships MAX_LISTED_KEYS entries, of which MAX_LONG_KEYS long ones,
 * and MAX_VERIFICATION_METHODS methods, of which MAX_LONG_VERIFICATION_METHODS
 * long ones. A document over a limit is refused as a whole: a reader of the
 * rest would miss a key without knowing it. No key is decoded.
 *
 * The resolver checks every document it returns, and `selectKey` and
 * `listedKeys` the one they are given.
 *
 * @param {Object} didDocument
 * @param {string} did - the base of relative ids.
 * @throws {Error} naming the list and its limit.
 */
export function checkKeyLimits(didDocument, did) {
  const list = (name) => (Array.isArray(didDocument?.[name]) ? didDocument[name] : []);
  const refuse = (name, max, long = "") => {
    throw new Error(`verification-method: ${did} lists more than ${max} ${name} keys${long}`);
  };
  const over = ` of over ${LONG_KEY_CHARS} characters`;
  // The counts first: looking up what an entry names takes longer.
  const methods = list("verificationMethod");
  if (methods.length > MAX_VERIFICATION_METHODS) refuse("verificationMethod", MAX_VERIFICATION_METHODS);
  for (const name of RELATIONSHIPS) {
    if (list(name).length > MAX_LISTED_KEYS) refuse(name, MAX_LISTED_KEYS);
  }
  const longMethods = methods.filter(isLong).length;
  if (longMethods > MAX_LONG_VERIFICATION_METHODS) refuse("verificationMethod", MAX_LONG_VERIFICATION_METHODS, over);
  // By id, without a did:scid `src`; the first method with an id is the one a reference names.
  const byId = new Map();
  const idOf = (id) => stripScidSrc(absolute(id, did));
  for (const vm of longMethods > 0 ? methods : []) {
    if (typeof vm?.id === "string" && !byId.has(idOf(vm.id))) byId.set(idOf(vm.id), vm);
  }
  for (const name of RELATIONSHIPS) {
    const long = list(name).filter((entry) => isLong(typeof entry === "string" ? byId.get(idOf(entry)) : entry));
    if (long.length > MAX_LONG_KEYS) refuse(name, MAX_LONG_KEYS, over);
  }
}

/** Whether `vm` holds a key of more than LONG_KEY_CHARS characters. Counted in UTF-8, as the Rust library does. */
function isLong(vm) {
  return [vm?.publicKeyMultibase, vm?.publicKeyBase58].some(
    (text) =>
      typeof text === "string" &&
      (text.length > LONG_KEY_CHARS || new TextEncoder().encode(text).length > LONG_KEY_CHARS),
  );
}

/** `reference` against `did`, as `absolutize_reference` of `affinidi-did-common`: without a scheme it is a fragment. */
function absolute(reference, did) {
  if (reference === "" || reference.includes(":")) return reference;
  return /^[#?/]/.test(reference) ? `${did}${reference}` : `${did}#${reference}`;
}

/**
 * The entries of `relationship` with their verification methods.
 * Decodes none of them.
 *
 * @param {Object} didDocument
 * @param {string} did - the base of relative ids.
 * @param {string} relationship
 * @returns {{ id: unknown, vm: unknown }[]} `vm` is `undefined` for a
 *   reference to no method.
 * @throws {Error} for a document over a limit of `checkKeyLimits`.
 */
export function listedKeys(didDocument, did, relationship) {
  checkKeyLimits(didDocument, did);
  const list = (name) => (Array.isArray(didDocument?.[name]) ? didDocument[name] : []);
  const abs = (id) => (typeof id === "string" && id.startsWith("#") ? `${did}${id}` : id);
  const methods = list("verificationMethod");
  return list(relationship).map((entry) => {
    const id = abs(typeof entry === "string" ? entry : entry?.id);
    const vm = typeof entry === "string" ? methods.find((v) => sameReference(abs(v?.id), id)) : entry;
    return { id, vm };
  });
}

function select(didDocument, did, relationship, { kid, curves }) {
  if (!didDocument || typeof didDocument !== "object") {
    throw new TypeError(`verification-method: no DID document for ${did}`);
  }
  const entries = didDocument[relationship];
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error(`verification-method: ${did} has no ${relationship} entries`);
  }
  checkKeyLimits(didDocument, did);
  const allowed = curves ? new Set(curves) : null;
  const methods = Array.isArray(didDocument.verificationMethod) ? didDocument.verificationMethod : [];
  const abs = (id) => (typeof id === "string" && id.startsWith("#") ? `${did}${id}` : id);
  const reasons = [];
  for (const { id, vm } of kid ? named(entries, methods, abs, kid) : listedKeys(didDocument, did, relationship)) {
    if (typeof id !== "string") {
      reasons.push("an entry without an id");
      continue;
    }
    let key;
    try {
      if (!vm) throw new Error(`verification-method: ${relationship} reference ${id} is not in verificationMethod[]`);
      key = publicKeyOf(vm);
      if (allowed && !allowed.has(key.crv)) {
        throw new Error(`verification-method: ${id} is ${key.crv}, not ${[...allowed].join(" or ")}`);
      }
    } catch (e) {
      // An explicitly named key is used or refused, never substituted.
      if (kid) throw e;
      reasons.push(e.message);
      continue;
    }
    return {
      kid: kid ?? id,
      crv: key.crv,
      publicKey: key.publicKey,
      publicJwk: publicJwkOf(key.crv, key.publicKey),
    };
  }
  if (kid) throw new Error(`verification-method: ${did} lists no ${relationship} key ${kid}`);
  const wanted = allowed ? ` ${[...allowed].join("/")}` : "";
  throw new Error(
    `verification-method: ${did} has no usable${wanted} ${relationship} key` +
      (reasons.length ? ` (${reasons.join("; ")})` : ""),
  );
}

/** The first of `entries` whose id is `kid`, with its method. No other is read. */
function named(entries, methods, abs, kid) {
  const entry = entries.find((e) => {
    const id = abs(typeof e === "string" ? e : e?.id);
    return typeof id === "string" && sameReference(id, kid);
  });
  if (entry === undefined) return [];
  if (typeof entry !== "string") return [{ id: abs(entry.id), vm: entry }];
  const id = abs(entry);
  return [{ id, vm: methods.find((v) => sameReference(abs(v?.id), id)) }];
}

/**
 * The X25519 `keyAgreement` key of a DID document — or the one whose id is
 * `kid` — as the DIDComm clients here need it.
 *
 * @param {Object} didDocument
 * @param {string} did
 * @param {Object} [options]
 * @param {string} [options.kid]
 * @param {string} [options.label] - prefix for error messages.
 * @returns {{ kid: string, x25519Pub: Uint8Array }}
 */
export function x25519KeyAgreement(didDocument, did, { kid, label } = {}) {
  const key = selectKey(didDocument, did, "keyAgreement", { kid, curves: [X25519], label });
  return { kid: key.kid, x25519Pub: key.publicKey };
}

// ─── Internals ──────────────────────────────────────────────────────────

function fromMultikey(value, label) {
  if (typeof value !== "string") {
    throw new Error(`verification-method: ${label} publicKeyMultibase must be a string`);
  }
  const { codec, key } = multibase.decodeMultikey(value);
  const match = CODECS.find(([c]) => c.length === codec.length && c.every((b, i) => b === codec[i]));
  if (!match) {
    const hex = Array.from(codec, (b) => b.toString(16).padStart(2, "0")).join("");
    throw new Error(`verification-method: ${label} uses unsupported multicodec 0x${hex}`);
  }
  const crv = match[1];
  if (isMlDsa(crv)) return { crv, publicKey: mlDsaKey(crv, key, label) };
  if (crv === P256) {
    if (key.length !== 33 && key.length !== 65) {
      throw new Error(`verification-method: ${label} P-256 key must be a 33- or 65-byte SEC1 point`);
    }
    return { crv, publicKey: p256.uncompressedPoint(key) };
  }
  if (key.length !== 32) {
    throw new Error(`verification-method: ${label} ${crv} key must be 32 bytes, got ${key.length}`);
  }
  return { crv, publicKey: key };
}

function fromJwk(value, label) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`verification-method: ${label} publicKeyJwk must be an object`);
  }
  if (value.d !== undefined || value.priv !== undefined) {
    throw new Error(`verification-method: ${label} publicKeyJwk carries private key material`);
  }
  if (value.kty === "AKP") {
    // RFC 9964 §5: an AKP key names its one algorithm in `alg`.
    const alg = value.alg;
    if (!isMlDsa(alg)) {
      throw new Error(
        `verification-method: ${label} publicKeyJwk is an AKP key with alg ${JSON.stringify(alg)} ` +
          `(ML-DSA-44, ML-DSA-65 and ML-DSA-87 are read)`,
      );
    }
    if (typeof value.pub !== "string") {
      throw new Error(`verification-method: ${label} publicKeyJwk AKP 'pub' must be a string`);
    }
    let pub;
    try {
      pub = b64u.decode(value.pub);
    } catch (e) {
      throw new Error(`verification-method: ${label} publicKeyJwk AKP 'pub' is not base64url: ${e.message}`);
    }
    return { crv: alg, publicKey: mlDsaKey(alg, pub, label) };
  }
  let crv;
  let publicKey;
  try {
    crv = jwk.curveOf(value);
    publicKey = jwk.rawPublic(value);
  } catch (e) {
    throw new Error(`verification-method: ${label} publicKeyJwk: ${e.message}`);
  }
  return { crv, publicKey };
}

function mlDsaKey(crv, key, label) {
  const want = ML_DSA_PUBLIC_KEY_LEN.get(crv);
  if (key.length !== want) {
    throw new Error(`verification-method: ${label} ${crv} key must be ${want} bytes, got ${key.length}`);
  }
  return key;
}

function publicJwkOf(crv, publicKey) {
  return isMlDsa(crv) ? { kty: "AKP", alg: crv, pub: b64u.encode(publicKey) } : jwk.publicJwk(crv, publicKey);
}
