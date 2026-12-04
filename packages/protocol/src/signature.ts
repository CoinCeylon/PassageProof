import { createPublicKey, sign, verify, type KeyObject } from "node:crypto";

export const SCHEME = "PassageProof-v1-SHA256-header";
const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
const FIELD = (1n << 255n) - 19n;

// Canonical small-order y encodings from libsodium 1.0.18 ge25519_has_small_order.
const LOW_ORDER_Y = new Set([
  "00".repeat(32), "01" + "00".repeat(31), "ec" + "ff".repeat(30) + "7f",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
]);
function littleEndian(bytes: Uint8Array): bigint {
  return BigInt("0x" + Buffer.from(bytes).reverse().toString("hex"));
}
function allowedPointEncoding(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  const y = Buffer.from(bytes);
  y[31] = y[31]! & 127;
  return littleEndian(y) < FIELD && !LOW_ORDER_Y.has(y.toString("hex"));
}
export function rawPublicKey(key: KeyObject): Buffer {
  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") throw new Error("Expected public Ed25519 key");
  const der = key.export({ type: "spki", format: "der" });
  if (der.length !== SPKI.length + 32 || !der.subarray(0, SPKI.length).equals(SPKI)) {
    throw new Error("Invalid public key container");
  }
  return der.subarray(SPKI.length);
}
export function importPublicKey(raw: Uint8Array): KeyObject {
  if (!allowedPointEncoding(raw)) throw new Error("Invalid Ed25519 key encoding");
  const key = createPublicKey({ key: Buffer.concat([SPKI, raw]), format: "der", type: "spki" });
  if (!rawPublicKey(key).equals(raw)) throw new Error("Ed25519 key import changed bytes");
  return key;
}
export function signDigest(digest: Uint8Array, key: KeyObject): Buffer {
  if (digest.length !== 32 || key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
    throw new Error("Expected a 32-byte digest and a private Ed25519 key");
  }
  return sign(null, digest, key);
}
export type Verification = "valid" | "invalid" | "unavailable";
export function verifyDigest(
  digest: Uint8Array, signature: Uint8Array, key: Uint8Array,
  algorithm: unknown = "Ed25519", scheme: unknown = SCHEME,
): Verification {
  return verificationOutcome(() => {
    if (algorithm !== "Ed25519" || scheme !== SCHEME || digest.length !== 32 ||
        signature.length !== 64 || !allowedPointEncoding(signature.subarray(0, 32)) ||
        littleEndian(signature.subarray(32)) >= ORDER) return false;
    const imported = importPublicKey(key);
    return verify(null, digest, imported, signature);
  });
}

export function verificationOutcome(check: (() => boolean) | null): Verification {
  if (!check) return "unavailable";
  try {
    return check() ? "valid" : "invalid";
  } catch (error) {
    return (error as { code?: unknown } | null)?.code === "ERR_OSSL_EVP_UNSUPPORTED" ? "unavailable" : "invalid";
  }
}
