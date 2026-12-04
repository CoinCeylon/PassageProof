import { createHash, randomBytes } from "node:crypto";

export const MAX_COUNTER = (1n << 63n) - 1n;
const U32 = (1n << 32n) - 1n;
const MAX_FILE = 10 * 1024 * 1024;
export const sha256 = (bytes: Uint8Array): Buffer => createHash("sha256").update(bytes).digest();
export const freshOpening = (): Buffer => randomBytes(32);
const utf8 = (value: string): Buffer => Buffer.from(value, "utf8");

export function decimal(value: unknown, max = MAX_COUNTER, min = 0n): bigint {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]{0,18})$/.test(value)) {
    throw new Error("Invalid decimal string");
  }
  const result = BigInt(value);
  if (result.toString() !== value || result < min || result > max) throw new Error("Decimal out of range");
  return result;
}
export function nextCounter(value: bigint): bigint {
  if (typeof value !== "bigint" || value < 0n || value >= MAX_COUNTER) throw new Error("Counter overflow");
  return value + 1n;
}
export function hex(value: unknown, bytes: number): Buffer {
  if (typeof value !== "string" || value.length !== bytes * 2 || /[^0-9a-f]/.test(value)) {
    throw new Error("Invalid hex field");
  }
  return Buffer.from(value, "hex");
}
function uint(value: bigint, size: number): Buffer {
  return hex(value.toString(16).padStart(size * 2, "0"), size);
}

type WireObject = Record<string, string | null>;
// All v1 wire objects handled here are flat and contain only strings or null.
export function parseWire(input: Uint8Array, limit = 4096): WireObject {
  if (!(input instanceof Uint8Array) || input.length > limit) throw new Error("Invalid JSON size");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(input);
  let pos = 0;
  const space = /[ \t\r\n]*/y;
  const quoted = /"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
  function consume(pattern: RegExp): string | undefined {
    pattern.lastIndex = pos;
    const match = pattern.exec(text);
    if (match) pos = pattern.lastIndex;
    return match?.[0];
  }
  function string(): string {
    const token = consume(quoted);
    if (!token) throw new Error("Expected JSON string");
    const value: string = JSON.parse(token);
    if (!value.isWellFormed()) throw new Error("Invalid Unicode string");
    return value;
  }
  const entries = new Map<string, string | null>();
  consume(space);
  if (!consume(/\{/y)) throw new Error("Expected JSON object");
  consume(space);
  if (!consume(/\}/y)) {
    while (true) {
      const key = string();
      if (entries.has(key)) throw new Error("Duplicate JSON key");
      consume(space);
      if (!consume(/:/y)) throw new Error("Expected colon");
      consume(space);
      entries.set(key, consume(/null/y) ? null : string());
      consume(space);
      if (consume(/\}/y)) break;
      if (!consume(/,/y)) throw new Error("Expected separator");
      consume(space);
    }
  }
  consume(space);
  if (pos !== text.length) throw new Error("Trailing JSON input");
  return Object.fromEntries(entries);
}
function requireFields(value: WireObject, fields: readonly string[]): void {
  if (Object.keys(value).length !== fields.length || !fields.every((key) => Object.hasOwn(value, key))) {
    throw new Error("Unexpected or missing fields");
  }
}

const metadataFields = ["byteLength", "claimedIssuedAt", "documentType", "mediaType", "schemaVersion"] as const;
export function canonicalMetadata(input: Uint8Array, fileLength: number, canonicalArtifact = false): Buffer {
  const metadata = parseWire(input);
  requireFields(metadata, metadataFields);
  if (metadata.schemaVersion !== "1" || metadata.mediaType !== "application/pdf" ||
      !["offer", "contract", "fee_receipt"].includes(metadata.documentType ?? "")) {
    throw new Error("Unsupported metadata");
  }
  if (!Number.isSafeInteger(fileLength) || decimal(metadata.byteLength, BigInt(MAX_FILE)) !== BigInt(fileLength)) {
    throw new Error("File length mismatch");
  }
  const time = metadata.claimedIssuedAt;
  if (time !== null && (typeof time !== "string" || time.length !== 24 ||
      !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/.test(time) ||
      time.startsWith("0000") || !Number.isFinite(Date.parse(time)) || new Date(time).toISOString() !== time)) {
    throw new Error("Invalid timestamp");
  }
  // The fixed ASCII keys are already in RFC 8785 UTF-16 order. Values are validated strings or null.
  const bytes = utf8(JSON.stringify(Object.fromEntries(metadataFields.map((key) => [key, metadata[key]]))));
  if (canonicalArtifact && !bytes.equals(input)) throw new Error("Noncanonical metadata artifact");
  return bytes;
}
export function commitment(file: Uint8Array, metadata: Uint8Array, opening: Uint8Array) {
  if (opening.length !== 32) throw new Error("Invalid opening length");
  const canonical = canonicalMetadata(metadata, file.length);
  const fileDigest = sha256(file);
  const metadataDigest = sha256(canonical);
  const preimage = Buffer.concat([utf8("PassageProof:commit:v1\0"), opening, fileDigest, metadataDigest]);
  return { canonical, fileDigest, metadataDigest, preimage, digest: sha256(preimage) };
}
export function assetName(kind: "document" | "registry", hash: unknown, index: unknown) {
  if (kind !== "document" && kind !== "registry") throw new Error("Unsupported asset kind");
  const domain = kind === "document" ? "doc-id" : "registry-id";
  const preimage = Buffer.concat([utf8(`PassageProof:${domain}:v1\0`), hex(hash, 32), uint(decimal(index, U32), 4)]);
  return { preimage, digest: sha256(preimage) };
}

export type Deployment = Readonly<{ networkMagic: string; deploymentId: string }>;
const headerFields = ["schemaVersion", "networkMagic", "deploymentId", "registryPolicy", "registryName",
  "documentPolicy", "documentName", "action", "revision", "previousHeaderDigest", "commitment", "keyEpoch"] as const;
function deployment(value: WireObject, expected: Deployment): readonly [Buffer, Buffer] {
  const magic = decimal(value.networkMagic, U32);
  const id = hex(value.deploymentId, 32);
  if (value.networkMagic !== expected.networkMagic || value.deploymentId !== expected.deploymentId) {
    throw new Error("Wrong deployment");
  }
  return [uint(magic, 4), id];
}
export function header(input: Uint8Array, expected: Deployment, priorDigest?: Uint8Array) {
  const value = parseWire(input);
  requireFields(value, headerFields);
  if (value.schemaVersion !== "1") throw new Error("Unsupported schema");
  const [network, id] = deployment(value, expected);
  const revision = decimal(value.revision, MAX_COUNTER, 1n);
  const previous = hex(value.previousHeaderDigest, 32);
  const issue = value.action === "issue";
  if (issue ? revision !== 1n || !previous.equals(Buffer.alloc(32)) || priorDigest !== undefined
    : value.action !== "revise" || revision < 2n || !priorDigest || !previous.equals(priorDigest)) {
    throw new Error("Invalid action, revision or predecessor");
  }
  const fields = [utf8("PassageProof:revision:v1\0"), uint(1n, 2), network, id,
    hex(value.registryPolicy, 28), hex(value.registryName, 32), hex(value.documentPolicy, 28),
    hex(value.documentName, 32), uint(issue ? 1n : 2n, 1), uint(revision, 8), previous,
    hex(value.commitment, 32), uint(decimal(value.keyEpoch), 8)];
  const bytes = Buffer.concat(fields);
  return { fields, bytes, digest: sha256(bytes) };
}
export function decodeHeader(input: Uint8Array, expected: Deployment, priorDigest?: Uint8Array): WireObject {
  const bytes = Buffer.from(input);
  if (bytes.length !== 264 || !bytes.subarray(0, 25).equals(utf8("PassageProof:revision:v1\0"))) {
    throw new Error("Invalid header length or domain");
  }
  const action = bytes[183] === 1 ? "issue" : bytes[183] === 2 ? "revise" : null;
  const value = {
    schemaVersion: bytes.readUInt16BE(25).toString(), networkMagic: bytes.readUInt32BE(27).toString(),
    deploymentId: bytes.subarray(31, 63).toString("hex"), registryPolicy: bytes.subarray(63, 91).toString("hex"),
    registryName: bytes.subarray(91, 123).toString("hex"), documentPolicy: bytes.subarray(123, 151).toString("hex"),
    documentName: bytes.subarray(151, 183).toString("hex"), action, revision: bytes.readBigUInt64BE(184).toString(),
    previousHeaderDigest: bytes.subarray(192, 224).toString("hex"), commitment: bytes.subarray(224, 256).toString("hex"),
    keyEpoch: bytes.readBigUInt64BE(256).toString(),
  };
  header(utf8(JSON.stringify(value)), expected, priorDigest);
  return value;
}
export function enrollment(input: Uint8Array, expected: Deployment) {
  const value = parseWire(input);
  requireFields(value, ["networkMagic", "deploymentId", "registryPolicy", "registryName", "newEpoch",
    "newTransactionKeyHash", "newDocumentPublicKey"]);
  const [network, id] = deployment(value, expected);
  const fields = [utf8("PassageProof:enroll:v1\0"), network, id, hex(value.registryPolicy, 28),
    hex(value.registryName, 32), uint(decimal(value.newEpoch), 8), hex(value.newTransactionKeyHash, 28),
    hex(value.newDocumentPublicKey, 32)];
  const bytes = Buffer.concat(fields);
  return { fields, bytes, digest: sha256(bytes) };
}
