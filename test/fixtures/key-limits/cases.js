// DID documents at and over the limits for the number of keys. What
// `Document::check_key_limits` of `affinidi-did-common` says to each is in
// `rust-verdicts.json`; see the README beside it.

const DID = "did:web:keys.example";
const LISTS = ["authentication", "assertionMethod", "keyAgreement", "capabilityInvocation", "capabilityDelegation"];

const key = (chars) => "z".padEnd(chars, "2");
const method = (i, member = { publicKeyMultibase: key(48) }, id = `${DID}#k${i}`) => ({ id, type: "Multikey", controller: DID, ...member });
const LONG = { publicKeyMultibase: key(201) };
const times = (n, make) => Array.from({ length: n }, (_, i) => make(i));
/** `n` methods, the first `long` of them with the long key `member`. */
const methods = (n, long = 0, member = LONG) => times(n, (i) => (i < long ? method(i, member) : method(i)));
const refs = (n, from = 0) => times(n, (i) => `${DID}#k${from + i}`);
const doc = (verificationMethod, lists = {}) => ({ id: DID, verificationMethod, ...lists });

/** @type {{ name: string, did: string, document: Object }[]} */
export const cases = [];
const add = (name, document, did = DID) => cases.push({ name, did, document });

for (const list of LISTS) {
  add(`${list}: 64 keys, 8 long`, doc(methods(64, 8), { [list]: refs(64) }));
  add(`${list}: 65 keys`, doc(methods(65), { [list]: refs(65) }));
  add(`${list}: 9 long keys`, doc(methods(9, 9), { [list]: refs(9) }));
}
add("320 methods, 40 long", doc(methods(320, 40)));
add("321 methods", doc(methods(321)));
add("41 long methods", doc(methods(41, 41)));
add("every list full", doc(methods(320, 40), Object.fromEntries(LISTS.map((l, i) => [l, [...refs(8, 8 * i), ...refs(56, 40 + 56 * i)]]))));
add("one key 64 times", doc(methods(1), { keyAgreement: times(64, () => `${DID}#k0`) }));
add("one key 65 times", doc(methods(1), { keyAgreement: times(65, () => `${DID}#k0`) }));
add("one long key 8 times", doc(methods(1, 1), { keyAgreement: times(8, () => `${DID}#k0`) }));
add("one long key 9 times", doc(methods(1, 1), { keyAgreement: times(9, () => `${DID}#k0`) }));

const nine = (member) => doc(methods(9, 9, member), { keyAgreement: refs(9) });
add("keys of 200 characters are not long", nine({ publicKeyMultibase: key(200) }));
add("publicKeyBase58 of 200 characters", nine({ publicKeyBase58: key(200) }));
add("publicKeyBase58 of 201 characters", nine({ publicKeyBase58: key(201) }));
add("41 long methods in publicKeyBase58", doc(methods(41, 41, { publicKeyBase58: key(201) })));
add("both members, the second long", nine({ publicKeyMultibase: key(48), publicKeyBase58: key(201) }));
add("a long publicKeyJwk does not count", nine({ publicKeyJwk: { kty: "AKP", alg: "ML-DSA-65", pub: "A".repeat(2603) } }));
add("a key that is not text does not count", nine({ publicKeyMultibase: [key(201)] }));
add("101 characters of two bytes each are long", nine({ publicKeyMultibase: "é".repeat(101) }));
add("100 characters of two bytes each are not", nine({ publicKeyMultibase: "é".repeat(100) }));

add("8 long embedded methods", doc([], { authentication: methods(8, 8) }));
add("9 long embedded methods", doc([], { authentication: methods(9, 9) }));
add("relative references, 8", doc(methods(1, 1), { authentication: times(8, () => "#k0") }));
add("relative references, 9", doc(methods(1, 1), { authentication: times(9, () => "#k0") }));
add("references without #, 9", doc(methods(1, 1), { authentication: times(9, () => "k0") }));
add("relative method ids, 9", doc([method(0, LONG, "#k0")], { authentication: times(9, () => `${DID}#k0`) }));
add("references to no method, 64", doc(methods(1, 1), { authentication: refs(64, 100) }));
add("of two methods with one id the first counts", doc([method(0), method(0, LONG)], { authentication: times(9, () => `${DID}#k0`) }));
add("of two methods with one id the first counts, long", doc([method(0, LONG), method(0)], { authentication: times(9, () => `${DID}#k0`) }));

const SCID = "did:scid:vh:1:QmKeys";
add("a did:scid reference with a source", { id: SCID, verificationMethod: [method(0, LONG, `${SCID}#k0`)], authentication: times(9, () => `${SCID}?src=a.example#k0`) }, SCID);

// Two methods whose ids are one id, written differently, and a reference to a
// method that only a relationship holds.
const twin = (...m) => doc(m, { authentication: times(63, () => "#k") });
add("two methods for one id, the short key first", twin(method(0, undefined, "k"), method(0, LONG, "#k")));
add("two methods for one id, the long key first", twin(method(0, LONG, "#k"), method(0, undefined, "k")));
add("40 pairs of methods for one id", doc(times(40, (i) => [method(i, undefined, `k${i}`), method(i, LONG, `#k${i}`)]).flat(), { authentication: times(40, (i) => `#k${i}`) }));
add("an embedded long method, then its id 62 times", doc([], { authentication: [method(0, LONG, "#k"), ...times(62, () => "#k")] }));
