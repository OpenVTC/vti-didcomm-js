// Base58btc encoding + unsigned-varint multicodec prefix for the
// subset of multibase shapes we need:
//
//   - Encode/decode `did:key:z…` (raw public-key bytes prefixed with
//     a multicodec identifier, base58btc-encoded, `z` multibase prefix).
//   - Encode/decode `publicKeyMultibase` values on a DID document.
//
// Multicodec table reference (the ones we touch):
//
//   Ed25519 public key   0xed → varint 0xed 0x01
//   X25519 public key    0xec → varint 0xec 0x01
//   P-256 public key     0x1200 → varint 0x80 0x24
//   secp256k1 public key 0xe7 → varint 0xe7 0x01
//
// Reference: https://github.com/multiformats/multibase
//            https://github.com/multiformats/multicodec/blob/master/table.csv

const B58 =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Multicodec varints we expect to encounter, in the bytewise shape
// they appear at the start of a `did:key` raw byte sequence.
export const MULTICODEC = Object.freeze({
  ED25519_PUB: new Uint8Array([0xed, 0x01]),
  X25519_PUB: new Uint8Array([0xec, 0x01]),
  P256_PUB: new Uint8Array([0x80, 0x24]),
  SECP256K1_PUB: new Uint8Array([0xe7, 0x01]),
  // FIPS 204 verifying keys: `mldsa-44-pub` 0x1210, `mldsa-65-pub` 0x1211,
  // `mldsa-87-pub` 0x1212 — as VTI's `vta-sdk` `KeyType::multicodec_public`
  // writes them.
  MLDSA44_PUB: new Uint8Array([0x90, 0x24]),
  MLDSA65_PUB: new Uint8Array([0x91, 0x24]),
  MLDSA87_PUB: new Uint8Array([0x92, 0x24]),
});

/**
 * Base58btc encode raw bytes. Bitcoin's flavor of base58 (no `0OIl`).
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function base58btcEncode(bytes) {
  if (bytes.length === 0) return "";
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let s = "";
  for (let i = 0; i < zeros; i++) s += "1";
  for (let i = digits.length - 1; i >= 0; i--) s += B58[digits[i]];
  return s;
}

/**
 * Longest base58btc text decoded, as `affinidi-encoding` (`MAX_MULTIKEY_LEN`).
 * Decoding takes quadratic time. The longest value in use is an ML-DSA-87
 * signature, 6,319 characters.
 */
export const MAX_BASE58_LEN = 8192;

/** Longest multikey read. An ML-DSA-87 key, the longest in use, has 3,544 characters. */
export const MAX_MULTIKEY_LEN = 4096;

/**
 * Base58btc decode a string back to bytes.
 *
 * @param {string} s - at most {@link MAX_BASE58_LEN} characters.
 * @returns {Uint8Array}
 * @throws {Error} on invalid characters, and on a longer string.
 */
export function base58btcDecode(s) {
  if (typeof s !== "string") {
    throw new TypeError(`base58btcDecode expects a string`);
  }
  if (s.length > MAX_BASE58_LEN) {
    throw new Error(`base58btcDecode: ${s.length} characters, more than the ${MAX_BASE58_LEN} accepted`);
  }
  let zeros = 0;
  while (zeros < s.length && s[zeros] === "1") zeros++;
  // The number in limbs of 16 bits, the lowest first. Five digits at a time:
  // 58 ** 5 times a limb stays a safe integer.
  const limbs = [];
  for (let i = zeros; i < s.length; i += 5) {
    const end = Math.min(i + 5, s.length);
    let carry = 0;
    for (let j = i; j < end; j++) {
      const digit = B58_LOOKUP[s.charCodeAt(j)];
      if (digit === undefined) {
        throw new Error(`base58btcDecode: invalid char ${JSON.stringify(s[j])} at ${j}`);
      }
      carry = carry * 58 + digit;
    }
    const factor = 58 ** (end - i);
    for (let k = 0; k < limbs.length; k++) {
      const v = limbs[k] * factor + carry;
      carry = Math.floor(v / 65536);
      limbs[k] = v - carry * 65536;
    }
    for (; carry > 0; carry = Math.floor(carry / 65536)) limbs.push(carry % 65536);
  }
  const top = limbs.length > 0 && limbs[limbs.length - 1] < 256 ? 1 : 0;
  const out = new Uint8Array(zeros + 2 * limbs.length - top);
  for (let k = 0, at = out.length; k < limbs.length; k++) {
    out[--at] = limbs[k] & 0xff;
    if (at > zeros) out[--at] = limbs[k] >> 8;
  }
  return out;
}

const B58_LOOKUP = (() => {
  const t = new Array(128);
  for (let i = 0; i < B58.length; i++) {
    t[B58.charCodeAt(i)] = i;
  }
  return t;
})();

/**
 * Build a multibase-encoded multikey from raw key bytes and a
 * multicodec varint prefix.
 *
 * Example: an Ed25519 public key `pk` becomes
 *   `"z" + base58btcEncode([0xed, 0x01, ...pk])`.
 *
 * @param {Uint8Array} multicodecVarint - one of the constants in `MULTICODEC`
 * @param {Uint8Array} keyBytes
 * @returns {string} the `z…` multibase string
 */
export function encodeMultikey(multicodecVarint, keyBytes) {
  const buf = new Uint8Array(multicodecVarint.length + keyBytes.length);
  buf.set(multicodecVarint, 0);
  buf.set(keyBytes, multicodecVarint.length);
  return "z" + base58btcEncode(buf);
}

/**
 * Decode a multibase multikey string into `{ codec, key }`.
 *
 * @param {string} s - a `z…` multibase string
 * @returns {{ codec: Uint8Array, key: Uint8Array }}
 * @throws {Error} on malformed input.
 */
export function decodeMultikey(s) {
  if (typeof s !== "string" || !s.startsWith("z")) {
    throw new Error("multikey: must be base58btc multibase (starts with 'z')");
  }
  if (s.length > MAX_MULTIKEY_LEN) {
    throw new Error(`multikey: ${s.length} characters, more than the ${MAX_MULTIKEY_LEN} accepted`);
  }
  const raw = base58btcDecode(s.slice(1));
  // Read the unsigned varint at the start. We only care about the
  // 2-byte forms we use (0xed01, 0xec01, 0x8024, 0x9024–0x9224); a general reader
  // would loop while the high bit is set.
  let codecLen = 0;
  for (let i = 0; i < raw.length; i++) {
    codecLen++;
    if ((raw[i] & 0x80) === 0) break;
  }
  return {
    codec: raw.slice(0, codecLen),
    key: raw.slice(codecLen),
  };
}
