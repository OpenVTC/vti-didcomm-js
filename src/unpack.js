// JWE unpack — reverse of `pack.js` (authcrypt) and `anoncrypt.js`.
//
// Dispatches on the protected header's `alg`:
//   - "ECDH-1PU+A256KW" (authcrypt): sender-bound. Requires the
//     sender's X25519 public key (resolved out-of-band from `skid`).
//     The content-encryption tag is folded into the Concat KDF as
//     SuppPrivInfo, so a tampered ciphertext fails the AES-KW
//     integrity check before decryption.
//   - "ECDH-ES+A256KW" (anoncrypt): no sender. No `skid`/`apu`, no
//     SuppPrivInfo. `sender` is ignored and `senderKid`/`senderDid`
//     are null.
//   - "ECDH-1PU+MLKEM768+A256KW" / "ECDH-ES+MLKEM768+A256KW": the opt-in
//     hybrid post-quantum envelope (see `pq-hybrid.js`). Needs the
//     recipient's ML-KEM-768 secret key (`recipient.pqSecretKey`) as well;
//     without it the message is refused. Sender binding is as above.
//
// ## Who sent it
//
// Authorise on the returned `senderDid`, never on `message.from`.
// `from` is a claim the sender writes into the plaintext; `senderDid` is
// the DID part of `skid`, the key the envelope was actually authenticated
// with — provided the caller resolved `sender.publicJwk` from that DID.
// For authcrypt the two must agree: a message whose `from` is missing or
// names any other DID is refused (`E_SENDER_MISMATCH`), so a sender can
// only speak as the DID whose key it holds. For anoncrypt nothing is
// authenticated and `senderDid` is null whatever `from` says.
//
// The recipient supplies their `kid` + key-agreement private key
// (X25519 or P-256 — must match the envelope's `epk` curve). For
// authcrypt the caller resolves the sender's public key (see the
// resolver) and passes it in.

import * as a256cbcHs512 from "./a256cbc-hs512.js";
import * as aes from "./aes.js";
import * as b64u from "./base64url.js";
import * as ecdh1pu from "./ecdh-1pu.js";
import * as ecdhEs from "./ecdh-es.js";
import * as jwk from "./jwk.js";
import * as pqHybrid from "./pq-hybrid.js";
import { scidIdentity } from "./did-scid.js";

const ALG_AUTHCRYPT = "ECDH-1PU+A256KW";
const ALG_ANONCRYPT = "ECDH-ES+A256KW";
const ENC = "A256CBC-HS512";

/** Stable code for an authcrypt message whose `from` is not its `skid`'s DID. */
export const E_SENDER_MISMATCH = "E_SENDER_MISMATCH";

/**
 * The DID a key id belongs to — the DID URL with its fragment removed.
 *
 * @param {string} kid
 * @returns {string}
 */
export function didOfKid(kid) {
  return String(kid).split("#")[0];
}

/**
 * The identity a key id belongs to: its DID, with no fragment and no
 * did:scid `src` locator. A did:scid sender may present
 * `did:scid:vh:1:<scid>?src=…` in `from` and `skid` so a recipient can
 * resolve it; its identity is `did:scid:vh:1:<scid>` either way.
 *
 * @param {string} kid
 * @returns {string}
 */
export function identityOfKid(kid) {
  return scidIdentity(kid);
}

/**
 * An authcrypt message claims a sender (`from`) that is not the DID of the
 * key it was authenticated with (`skid`).
 */
export class SenderMismatchError extends Error {
  /**
   * @param {string} message
   * @param {{ senderDid: string, claimedFrom: unknown }} detail
   */
  constructor(message, { senderDid, claimedFrom }) {
    super(message);
    this.name = "SenderMismatchError";
    /** @type {string} */
    this.code = E_SENDER_MISMATCH;
    /** @type {string} */
    this.senderDid = senderDid;
    /** @type {unknown} */
    this.claimedFrom = claimedFrom;
  }
}

/**
 * Unpack an authcrypt or anoncrypt JWE.
 *
 * @param {string} jweJson - JWE as a JSON string
 * @param {Object} recipient - `{ kid, privateJwk, pqSecretKey? }`.
 *   `pqSecretKey` (the 2400-byte ML-KEM-768 secret key, or its 64-byte
 *   seed) is needed only for a hybrid post-quantum envelope; the key to use
 *   is the one named by the entry's `pq_kid` (see `recipientPqKid`).
 * @param {Object} [sender] - `{ publicJwk }` — the sender's X25519
 *   public key, required for authcrypt (ECDH-1PU), ignored for
 *   anoncrypt (ECDH-ES).
 * @returns {Promise<{ message: Object, senderKid: string|null, senderDid: string|null, authenticated: boolean, legacyKekUsed: boolean, postQuantum: boolean }>}
 *   `senderKid` is the authenticated sender key id (`skid`) and
 *   `senderDid` its identity (`identityOfKid`: a did:scid without its
 *   `src`); both are null for anoncrypt. `message.from` is
 *   sender-asserted plaintext and is **not** an identity to authorise on:
 *   for authcrypt it has been checked equal to `senderDid`, for anoncrypt
 *   it is unauthenticated. `legacyKekUsed` is true when an authcrypt
 *   message only decrypted under the pre-0.5 (unprefixed cc_tag) KEK — a
 *   migration signal that the sender hasn't upgraded yet. `postQuantum` is
 *   true for a hybrid post-quantum envelope.
 * @throws {SenderMismatchError} for authcrypt whose `from` is not the DID
 *   of `skid` (`code: "E_SENDER_MISMATCH"`).
 */
export async function unpack(jweJson, recipient, sender) {
  if (typeof jweJson !== "string") {
    throw new TypeError("unpack: jweJson must be a string");
  }
  if (!recipient?.kid || !recipient?.privateJwk) {
    throw new TypeError("unpack: recipient.{kid, privateJwk} required");
  }

  let jwe;
  try {
    jwe = JSON.parse(jweJson);
  } catch (e) {
    throw new Error(`unpack: not a JSON document: ${e.message}`);
  }
  assertJweShape(jwe);

  // 1. Decode + validate the protected header.
  const protectedB64 = jwe.protected;
  const protectedBytes = b64u.decode(protectedB64);
  let header;
  try {
    header = JSON.parse(new TextDecoder().decode(protectedBytes));
  } catch (e) {
    throw new Error(`unpack: protected header not JSON: ${e.message}`);
  }

  const postQuantum = pqHybrid.isPostQuantumAlg(header.alg);
  const isAuthcrypt = header.alg === ALG_AUTHCRYPT || header.alg === pqHybrid.ALG_AUTHCRYPT_PQ;
  const isAnoncrypt = header.alg === ALG_ANONCRYPT || header.alg === pqHybrid.ALG_ANONCRYPT_PQ;
  if (!isAuthcrypt && !isAnoncrypt) {
    throw new Error(
      `unpack: unsupported alg ${JSON.stringify(header.alg)}; expected ${ALG_AUTHCRYPT} or ${ALG_ANONCRYPT}`,
    );
  }
  if (header.enc !== ENC) {
    throw new Error(`unpack: unsupported enc ${JSON.stringify(header.enc)}; expected ${ENC}`);
  }
  const crv = epkCurve(header.epk);
  if (isAuthcrypt && !header.skid) {
    throw new Error("unpack: authcrypt protected header missing skid");
  }
  if (isAuthcrypt && !sender?.publicJwk) {
    throw new TypeError("unpack: sender.publicJwk required for authcrypt");
  }

  // 2. Find our recipients[] entry.
  const recipientEntry = jwe.recipients.find(
    (r) => r?.header?.kid === recipient.kid,
  );
  if (!recipientEntry) {
    throw new Error(
      `unpack: no recipients[] entry for kid ${JSON.stringify(recipient.kid)}`,
    );
  }
  if (!recipientEntry.encrypted_key) {
    throw new Error("unpack: matched recipients[] entry has no encrypted_key");
  }

  // 3. Read IV, ciphertext, tag. For authcrypt the tag is also the
  //    Concat KDF SuppPrivInfo, so it's needed before deriving the KEK.
  const iv = b64u.decode(jwe.iv);
  const ciphertext = b64u.decode(jwe.ciphertext);
  const tag = b64u.decode(jwe.tag);
  const aad = new TextEncoder().encode(protectedB64);

  // 4. Derive the KEK (algorithm-dependent). The recipient's private
  //    key must be on the same curve as the ephemeral key (`epk`).
  if (jwk.curveOf(recipient.privateJwk) !== crv) {
    throw new Error(
      `unpack: recipient key curve (${jwk.curveOf(recipient.privateJwk)}) does not match epk curve (${crv})`,
    );
  }
  const recipientPriv = jwk.rawPrivate(recipient.privateJwk);
  const ephemeralPublic = jwk.rawPublic(header.epk);
  const apuBytes = header.apu ? b64u.decode(header.apu) : new Uint8Array();
  const apvBytes = header.apv ? b64u.decode(header.apv) : new Uint8Array();

  // 5. Derive the KEK and unwrap the CEK.
  const encryptedKey = b64u.decode(recipientEntry.encrypted_key);
  let cek;
  // True when decryption only succeeded under the legacy (pre-0.5,
  // unprefixed cc_tag — issue #322) KEK, i.e. the sender is a
  // not-yet-upgraded peer. A migration signal for callers.
  let legacyKekUsed = false;

  if (isAuthcrypt) {
    // Bind the authenticated sender identity: `apu` (which is fed into
    // the KDF) must equal utf8(skid) (which selects the sender key we
    // return as `senderKid`). Both my pack and affinidi-messaging-didcomm
    // set apu = sender_kid, so a mismatch is a malformed/forged
    // envelope. The KEK already binds both independently (a swap breaks
    // decryption), but rejecting here keeps the returned `senderKid`
    // unambiguous for callers that authorize on it.
    const apuStr = new TextDecoder().decode(apuBytes);
    if (apuStr !== header.skid) {
      throw new Error(
        `unpack: authcrypt apu (${JSON.stringify(apuStr)}) does not match skid (${JSON.stringify(header.skid)})`,
      );
    }
    if (jwk.curveOf(sender.publicJwk) !== crv) {
      throw new Error(
        `unpack: sender key curve (${jwk.curveOf(sender.publicJwk)}) does not match epk curve (${crv})`,
      );
    }
  }

  if (postQuantum) {
    cek = await unwrapPq({
      header,
      entry: recipientEntry,
      recipient,
      crv,
      recipientPriv,
      ephemeralPublic,
      senderPublic: isAuthcrypt ? jwk.rawPublic(sender.publicJwk) : undefined,
      apuBytes,
      apvBytes,
      tag,
      encryptedKey,
    });
  } else if (isAuthcrypt) {
    const kekArgs = {
      recipientPrivate: recipientPriv,
      ephemeralPublic,
      senderPublic: jwk.rawPublic(sender.publicJwk),
      alg: ALG_AUTHCRYPT,
      apu: apuBytes,
      apv: apvBytes,
      ccTag: tag,
      crv,
    };
    // Try the spec-correct KEK (length-prefixed cc_tag) first. If the
    // AES-KW integrity check fails, the sender may be a pre-0.5 peer
    // that derived the KEK with cc_tag un-prefixed (issue #322) — retry
    // with the legacy derivation so we stay interoperable during
    // migration. A genuinely bad envelope fails both; the second throw
    // propagates.
    const kek = await ecdh1pu.recipientKekAuthcrypt(kekArgs);
    try {
      cek = await aes.unwrapKey(kek, encryptedKey);
    } catch {
      const legacyKek = await ecdh1pu.recipientKekAuthcrypt({ ...kekArgs, legacy: true });
      try {
        cek = await aes.unwrapKey(legacyKek, encryptedKey);
        legacyKekUsed = true;
      } finally {
        legacyKek.fill(0);
      }
    } finally {
      kek.fill(0);
    }
  } else {
    const kek = await ecdhEs.recipientKekAnoncrypt({
      recipientPrivate: recipientPriv,
      ephemeralPublic,
      alg: ALG_ANONCRYPT,
      apu: apuBytes,
      apv: apvBytes,
      crv,
    });
    try {
      cek = await aes.unwrapKey(kek, encryptedKey);
    } finally {
      kek.fill(0);
    }
  }

  // 6. A256CBC-HS512 decrypt.
  let plaintext;
  try {
    plaintext = await a256cbcHs512.decrypt({ cek, iv, aad, ciphertext, tag });
  } catch (e) {
    throw new Error(`unpack: A256CBC-HS512 decrypt failed: ${e.message}`);
  } finally {
    cek.fill(0);
  }

  // 7. Parse the plaintext.
  let message;
  try {
    message = JSON.parse(new TextDecoder().decode(plaintext));
  } catch (e) {
    throw new Error(`unpack: plaintext not JSON: ${e.message}`);
  }

  if (message === null || typeof message !== "object" || Array.isArray(message)) {
    throw new Error("unpack: plaintext is not a JSON object");
  }

  // 8. Bind the claimed sender to the authenticated one. The KEK proves
  //    the envelope was made with the key `skid` names; nothing so far ties
  //    that to the `from` the plaintext asserts, and consumers read `from`.
  //    DIDComm v2 requires `from` on an authcrypt message and requires
  //    `skid` to be a key of it, so anything else is refused here rather
  //    than handed on for each consumer to get right.
  let senderDid = null;
  if (isAuthcrypt) {
    senderDid = identityOfKid(header.skid);
    if (
      !senderDid.startsWith("did:") ||
      typeof message.from !== "string" ||
      message.from.includes("#") ||
      identityOfKid(message.from) !== senderDid
    ) {
      throw new SenderMismatchError(
        `unpack: authcrypt from (${JSON.stringify(message.from)}) is not the DID of skid (${JSON.stringify(header.skid)})`,
        { senderDid, claimedFrom: message.from },
      );
    }
  }

  return {
    message,
    senderKid: isAuthcrypt ? header.skid : null,
    senderDid,
    authenticated: isAuthcrypt,
    legacyKekUsed,
    postQuantum,
  };
}

/**
 * The ML-KEM-768 key id a hybrid post-quantum JWE names for `recipientKid`
 * (its recipient entry's `pq_kid`), or null for a classical JWE or an entry
 * without one. Look up exactly this key and pass it to `unpack` as
 * `recipient.pqSecretKey`.
 *
 * @param {string} jweJson
 * @param {string} recipientKid
 * @returns {string|null}
 */
export function recipientPqKid(jweJson, recipientKid) {
  const jwe = JSON.parse(jweJson);
  assertJweShape(jwe);
  const header = JSON.parse(new TextDecoder().decode(b64u.decode(jwe.protected)));
  if (!pqHybrid.isPostQuantumAlg(header.alg)) return null;
  const entry = jwe.recipients.find((r) => r?.header?.kid === recipientKid);
  const pqKid = entry?.header?.pq_kid;
  return typeof pqKid === "string" && pqKid.length > 0 ? pqKid : null;
}

/** Unwrap the CEK of a hybrid post-quantum recipient entry. */
async function unwrapPq({
  header,
  entry,
  recipient,
  crv,
  recipientPriv,
  ephemeralPublic,
  senderPublic,
  apuBytes,
  apvBytes,
  tag,
  encryptedKey,
}) {
  if (!recipient.pqSecretKey) {
    throw new Error("unpack: post-quantum envelope: the recipient's ML-KEM-768 key (recipient.pqSecretKey) is required");
  }
  const ek = entry.header.ek;
  if (typeof ek !== "string" || ek.length === 0) {
    throw new Error("unpack: post-quantum recipient entry has no `ek`");
  }
  const pqKid = entry.header.pq_kid;
  if (typeof pqKid !== "string" || pqKid.length === 0) {
    throw new Error("unpack: post-quantum recipient entry has no `pq_kid`");
  }
  if (recipient.pqKid !== undefined && recipient.pqKid !== pqKid) {
    throw new Error(
      `unpack: post-quantum entry names ML-KEM key ${JSON.stringify(pqKid)}, not ${JSON.stringify(recipient.pqKid)}`,
    );
  }
  const kek = await pqHybrid.recipientKek({
    alg: header.alg,
    crv,
    recipientPrivate: recipientPriv,
    ephemeralPublic,
    senderPublic,
    pqSecretKey: recipient.pqSecretKey,
    mlkemCt: b64u.decode(ek),
    apu: apuBytes,
    apv: apvBytes,
    tag,
  });
  try {
    return await aes.unwrapKey(kek, encryptedKey);
  } finally {
    kek.fill(0);
  }
}

/**
 * Validate the JWE `epk` (ephemeral public key) and return its
 * key-agreement curve. We accept the two curves DIDComm key agreement
 * uses: OKP/X25519 and EC/P-256.
 *
 * @param {Object} epk
 * @returns {"X25519"|"P-256"}
 */
function epkCurve(epk) {
  if (!epk || typeof epk !== "object") {
    throw new Error("unpack: protected header missing epk");
  }
  if (epk.kty === "OKP" && epk.crv === "X25519") return "X25519";
  if (epk.kty === "EC" && epk.crv === "P-256") return "P-256";
  throw new Error(
    `unpack: unsupported epk ${JSON.stringify({ kty: epk.kty, crv: epk.crv })}; expected OKP/X25519 or EC/P-256`,
  );
}

function assertJweShape(jwe) {
  if (!jwe || typeof jwe !== "object") {
    throw new Error("unpack: JWE must be a JSON object");
  }
  for (const field of ["protected", "recipients", "iv", "ciphertext", "tag"]) {
    if (typeof jwe[field] === "undefined") {
      throw new Error(`unpack: JWE missing field ${JSON.stringify(field)}`);
    }
  }
  if (!Array.isArray(jwe.recipients) || jwe.recipients.length === 0) {
    throw new Error("unpack: recipients must be a non-empty array");
  }
}
