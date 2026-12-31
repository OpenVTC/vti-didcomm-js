// Opt-in hybrid post-quantum DIDComm envelope (X25519/P-256 + ML-KEM-768).
//
// An Affinidi extension on top of DIDComm v2.1, ported from
// `affinidi-messaging-didcomm` 0.17.1 (`authcrypt_pq` / `anoncrypt_pq`) and
// `affinidi-crypto`'s `jose::hybrid`. Send it only to a recipient whose DID
// document opts in (`recipientPqKey`); everyone else gets the standard
// envelope from `pack` / `packAnoncrypt`, unchanged.
//
// Wire shape — a standard DIDComm JWE whose recipient entry carries two
// more unprotected header members:
//
//   { "protected": "<b64u({ typ, alg, enc, [apu, skid,] apv, epk })>",
//     "recipients": [
//       { "header": { "kid": "<classical kid>",
//                     "pq_kid": "<ML-KEM-768 kid>",
//                     "ek": "<b64u(1088-byte ML-KEM ciphertext)>" },
//         "encrypted_key": "<b64u(AES-KW(KEK, CEK))>" } ],
//     "iv", "ciphertext", "tag" }
//
//   alg  "ECDH-1PU+MLKEM768+A256KW" (authcrypt) or
//        "ECDH-ES+MLKEM768+A256KW"  (anoncrypt); enc stays A256CBC-HS512.
//   apv  SHA-256 of the recipient's classical and ML-KEM key ids, sorted
//        (by UTF-8 bytes, as Rust sorts `&str`) and joined with ".".
//   KEK  Concat KDF over Z = Ze ‖ [Zs ‖] K_mlkem (NIST SP 800-56C r2
//        hybrid), with SuppPrivInfo = SHA-256(ek) ‖ cc_tag, length-prefixed
//        (cc_tag is the content tag for authcrypt, empty for anoncrypt).
//
// The KEK is unrecoverable unless both the curve secret and the ML-KEM
// secret are known; sender authentication stays the classical ECDH-1PU term.

import * as a256cbcHs512 from "./a256cbc-hs512.js";
import * as aes from "./aes.js";
import * as b64u from "./base64url.js";
import * as concatKdf from "./concat-kdf.js";
import * as jwk from "./jwk.js";
import * as keyAgreement from "./key-agreement.js";
import * as mlKem from "./ml-kem.js";
import * as multibase from "./multibase.js";
import { sameReference, scidIdentity, scidSrc, withScidSrc } from "./did-scid.js";
import { MAX_ENTRIES_READ } from "./verification-method.js";

export const ALG_AUTHCRYPT_PQ = "ECDH-1PU+MLKEM768+A256KW";
export const ALG_ANONCRYPT_PQ = "ECDH-ES+MLKEM768+A256KW";
/** The `accept` entry a DIDCommMessaging service lists to opt in. */
export const PQ_HYBRID_PROFILE = "didcomm/v2;env=pq-hybrid";

const ENC = "A256CBC-HS512";
const TYP = "application/didcomm-encrypted+json";

/**
 * Whether `alg` is one of the hybrid post-quantum key-management algorithms.
 *
 * @param {unknown} alg
 * @returns {boolean}
 */
export function isPostQuantumAlg(alg) {
  return alg === ALG_AUTHCRYPT_PQ || alg === ALG_ANONCRYPT_PQ;
}

/**
 * Pack a DIDComm message in the hybrid post-quantum envelope: authcrypt when
 * `sender` is given, anoncrypt otherwise.
 *
 * Only call this for a recipient that opts in (`recipientPqKey`), and for
 * authcrypt a sender that opts in too (`senderOptsIn`).
 *
 * @param {Object} args
 * @param {Object} args.message - plaintext DIDComm message.
 * @param {Object} [args.sender] - `{ kid, privateJwk }` for authcrypt. A bare
 *   did:scid kid gains the `src` of `message.from`, as in `pack`.
 * @param {Object} args.recipient - `{ kid, publicJwk, pqKid, pqPublicKey }`:
 *   the classical key-agreement key and the 1184-byte ML-KEM-768 key.
 * @returns {Promise<string>} the JWE as a JSON string
 */
export async function packPq({ message, sender, recipient }) {
  if (!recipient?.kid || !recipient?.publicJwk || !recipient?.pqKid || !recipient?.pqPublicKey) {
    throw new TypeError("packPq: recipient.{kid, publicJwk, pqKid, pqPublicKey} required");
  }
  if (sender !== undefined && (!sender?.kid || !sender?.privateJwk)) {
    throw new TypeError("packPq: sender.{kid, privateJwk} required for authcrypt");
  }
  const authcrypt = sender !== undefined;
  const alg = authcrypt ? ALG_AUTHCRYPT_PQ : ALG_ANONCRYPT_PQ;
  const crv = jwk.curveOf(recipient.publicJwk);
  if (!keyAgreement.isSupported(crv)) {
    throw new Error(`packPq: recipient key curve ${JSON.stringify(crv)} is not a supported key-agreement curve`);
  }
  if (authcrypt && jwk.curveOf(sender.privateJwk) !== crv) {
    throw new Error(
      `packPq: sender key curve (${jwk.curveOf(sender.privateJwk)}) must match recipient curve (${crv})`,
    );
  }
  const recipientPub = jwk.rawPublic(recipient.publicJwk);
  const skid = authcrypt ? senderKid(sender.kid, message?.from) : null;

  const ephem = keyAgreement.generateKeyPair(crv);
  const { cek, iv } = a256cbcHs512.generateCekAndIv();

  const apuBytes = authcrypt ? new TextEncoder().encode(skid) : new Uint8Array();
  const apvBytes = await apv([recipient.kid, recipient.pqKid]);

  // Member order follows the Rust `ProtectedHeader`; the base64url string
  // itself is the AAD, so order only matters for byte-identical output.
  const protectedHeader = { typ: TYP, alg, enc: ENC };
  if (authcrypt) {
    protectedHeader.skid = skid;
    protectedHeader.apu = b64u.encode(apuBytes);
  }
  protectedHeader.apv = b64u.encode(apvBytes);
  protectedHeader.epk = jwk.publicJwk(crv, ephem.publicKey);
  const protectedB64 = b64u.encode(new TextEncoder().encode(JSON.stringify(protectedHeader)));

  const plaintext = new TextEncoder().encode(JSON.stringify(message));
  const { ciphertext, tag } = await a256cbcHs512.encrypt({
    cek,
    iv,
    aad: new TextEncoder().encode(protectedB64),
    plaintext,
  });

  const { cipherText: mlkemCt, sharedSecret } = mlKem.encapsulate(recipient.pqPublicKey);
  const ze = keyAgreement.sharedSecret(crv, ephem.privateKey, recipientPub);
  const zs = authcrypt
    ? keyAgreement.sharedSecret(crv, jwk.rawPrivate(sender.privateJwk), recipientPub)
    : new Uint8Array();
  const kek = await hybridKek({
    z: [ze, zs, sharedSecret],
    alg,
    apu: apuBytes,
    apv: apvBytes,
    mlkemCt,
    ccTag: authcrypt ? tag : new Uint8Array(),
  });
  ze.fill(0);
  zs.fill(0);
  sharedSecret.fill(0);
  ephem.privateKey.fill(0);

  const encryptedKey = await aes.wrapKey(kek, cek);
  cek.fill(0);
  kek.fill(0);

  return JSON.stringify({
    protected: protectedB64,
    recipients: [
      {
        header: { kid: recipient.kid, pq_kid: recipient.pqKid, ek: b64u.encode(mlkemCt) },
        encrypted_key: b64u.encode(encryptedKey),
      },
    ],
    iv: b64u.encode(iv),
    ciphertext: b64u.encode(ciphertext),
    tag: b64u.encode(tag),
  });
}

/**
 * Recipient side of the hybrid KEK: decapsulates `ek` and derives the KEK.
 * Used by `unpack`.
 *
 * @param {Object} args
 * @param {string} args.alg
 * @param {"X25519"|"P-256"} args.crv
 * @param {Uint8Array} args.recipientPrivate
 * @param {Uint8Array} args.ephemeralPublic
 * @param {Uint8Array} [args.senderPublic] - authcrypt only
 * @param {Uint8Array} args.pqSecretKey - 2400-byte expanded key or 64-byte seed
 * @param {Uint8Array} args.mlkemCt - 1088 bytes
 * @param {Uint8Array} args.apu
 * @param {Uint8Array} args.apv
 * @param {Uint8Array} args.tag
 * @returns {Promise<Uint8Array>} 32-byte KEK
 */
export async function recipientKek({
  alg,
  crv,
  recipientPrivate,
  ephemeralPublic,
  senderPublic,
  pqSecretKey,
  mlkemCt,
  apu,
  apv: apvBytes,
  tag,
}) {
  const authcrypt = alg === ALG_AUTHCRYPT_PQ;
  const k = mlKem.decapsulate(mlkemCt, pqSecretKey);
  const ze = keyAgreement.sharedSecret(crv, recipientPrivate, ephemeralPublic);
  const zs = authcrypt ? keyAgreement.sharedSecret(crv, recipientPrivate, senderPublic) : new Uint8Array();
  try {
    return await hybridKek({
      z: [ze, zs, k],
      alg,
      apu,
      apv: apvBytes,
      mlkemCt,
      ccTag: authcrypt ? tag : new Uint8Array(),
    });
  } finally {
    k.fill(0);
    ze.fill(0);
    zs.fill(0);
  }
}

async function hybridKek({ z, alg, apu, apv: apvBytes, mlkemCt, ccTag }) {
  const zAll = concatKdf.concatenate(...z);
  const binding = concatKdf.concatenate(await sha256(mlkemCt), ccTag);
  try {
    return await concatKdf.deriveKey(zAll, { alg, apu, apv: apvBytes, suppPrivInfo: binding }, 256);
  } finally {
    zAll.fill(0);
  }
}

/**
 * `apv` for the hybrid envelope: SHA-256 of the key ids sorted by their
 * UTF-8 bytes and joined with ".".
 *
 * @param {string[]} kids
 * @returns {Promise<Uint8Array>}
 */
export async function apv(kids) {
  const enc = new TextEncoder();
  const sorted = kids
    .map((k) => ({ k, b: enc.encode(k) }))
    .sort((x, y) => compareBytes(x.b, y.b))
    .map((x) => x.k);
  return sha256(enc.encode(sorted.join(".")));
}

// ─── DID document opt-in ────────────────────────────────────────────────

/**
 * Whether a DIDCommMessaging service in `didDocument` lists
 * `PQ_HYBRID_PROFILE` in its `accept` — read from the endpoint object, from
 * each object of an endpoint array, or from the service itself (the older
 * DIDComm v2.0 / did:peer placement).
 *
 * @param {Object} didDocument
 * @returns {boolean}
 */
export function advertisesPqHybrid(didDocument) {
  const services = Array.isArray(didDocument?.service) ? didDocument.service : [];
  const lists = (accept) => Array.isArray(accept) && accept.some((e) => e === PQ_HYBRID_PROFILE);
  return services.some((s) => {
    const types = Array.isArray(s?.type) ? s.type : [s?.type];
    if (!types.includes("DIDCommMessaging")) return false;
    if (lists(s.accept)) return true;
    const ep = s.serviceEndpoint;
    if (Array.isArray(ep)) return ep.some((item) => isObject(item) && lists(item.accept));
    return isObject(ep) && lists(ep.accept);
  });
}

/**
 * The first `keyAgreement` key of `didDocument`, in document order, that is
 * a valid ML-KEM-768 public key. Undecodable entries are skipped.
 *
 * @param {Object} didDocument
 * @param {string} did - the DID the document was resolved for; the base of
 *   relative ids.
 * @returns {{ pqKid: string, pqPublicKey: Uint8Array } | null}
 */
export function selectPqKey(didDocument, did) {
  const entries = Array.isArray(didDocument?.keyAgreement) ? didDocument.keyAgreement : [];
  const methods = Array.isArray(didDocument?.verificationMethod) ? didDocument.verificationMethod : [];
  const abs = (id) => (typeof id === "string" && id.startsWith("#") ? `${did}${id}` : id);
  // An entry listed twice is read once.
  const distinct = new Set(entries);
  if (distinct.size > MAX_ENTRIES_READ) {
    throw new Error(`pq-hybrid: ${did} lists more than ${MAX_ENTRIES_READ} keyAgreement keys`);
  }
  for (const entry of distinct) {
    const id = abs(typeof entry === "string" ? entry : entry?.id);
    if (typeof id !== "string") continue;
    const vm = typeof entry === "string" ? methods.find((v) => sameReference(abs(v?.id), id)) : entry;
    if (!isObject(vm) || typeof vm.publicKeyMultibase !== "string") continue;
    if (vm.revoked !== undefined && vm.revoked !== null) continue;
    try {
      const { codec, key } = multibase.decodeMultikey(vm.publicKeyMultibase);
      if (!mlKem.isPublicCodec(codec) || key.length !== mlKem.PUBLIC_KEY_LEN) continue;
      // The modulus check: an encapsulation to an invalid key throws.
      mlKem.encapsulate(key).sharedSecret.fill(0);
      return { pqKid: id, pqPublicKey: key };
    } catch {
      continue;
    }
  }
  return null;
}

/**
 * The recipient's ML-KEM-768 key if, and only if, its DID document opts in
 * to the hybrid envelope: an ML-KEM-768 key under `keyAgreement` **and** the
 * `didcomm/v2;env=pq-hybrid` accept profile. `null` means "use standard
 * DIDComm v2.1".
 *
 * @param {Object} didDocument
 * @param {string} did
 * @returns {{ pqKid: string, pqPublicKey: Uint8Array } | null}
 */
export function recipientPqKey(didDocument, did) {
  if (!advertisesPqHybrid(didDocument)) return null;
  return selectPqKey(didDocument, did);
}

/**
 * Whether a sender's DID document opts in too — authcrypt is hybrid only
 * when both sides do; anoncrypt needs only the recipient.
 *
 * @param {Object} didDocument
 * @param {string} did
 * @returns {boolean}
 */
export function senderOptsIn(didDocument, did) {
  return recipientPqKey(didDocument, did) !== null;
}

// ─── Internals ──────────────────────────────────────────────────────────

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function senderKid(kid, from) {
  const src = typeof from === "string" ? scidSrc(from) : null;
  if (!src || scidIdentity(kid) !== scidIdentity(from)) return kid;
  return withScidSrc(kid, src);
}
