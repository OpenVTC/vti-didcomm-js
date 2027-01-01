// A fresh X25519 `did:key` identity, for a client that needs no lasting DID.

import * as multibase from "./multibase.js";
import * as x25519 from "./x25519.js";

/**
 * Generate an ephemeral X25519 client identity, usable as the `client*`
 * parameters of `authenticateToMediator` and `connectVtaViaMediator`. The DID
 * is an X25519-only did:key: fine for authcrypt sender binding but NOT a
 * signing key.
 *
 * @returns {{
 *   did: string,
 *   kid: string,
 *   privateKey: Uint8Array,
 *   publicKey: Uint8Array,
 * }}
 */
export function generateEphemeralClient() {
  const kp = x25519.generateKeyPair();
  const mb = multibase.encodeMultikey(multibase.MULTICODEC.X25519_PUB, kp.publicKey);
  const did = `did:key:${mb}`;
  return {
    did,
    kid: `${did}#${mb}`,
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
  };
}
