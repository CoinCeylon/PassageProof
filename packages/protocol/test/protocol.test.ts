import { strict as assert } from "node:assert";
import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  assetName, canonicalMetadata, commitment, decimal, decodeHeader, enrollment, freshOpening,
  header, MAX_COUNTER, nextCounter, parseWire, sha256,
} from "../src/encoding.js";
import { importPublicKey, rawPublicKey, signDigest, verificationOutcome, verifyDigest } from "../src/signature.js";

type Wire = Record<string, string>;
type Signed = { publicKey: string; signature: string; digest: string };
type Revision = Signed & { input: Wire; file: string; byteLength: string; opening: string; metadata: string;
  metadataHex: string; fileDigest: string; metadataDigest: string; commitmentPreimage: string; header: string; fields: string[] };
type Fixtures = {
  revisions: [Revision, Revision];
  enrollment: Signed & { input: Wire; preimage: string; fields: string[] };
  assets: { kind: "document" | "registry"; seed: string; outputIndex: string; preimage: string; digest: string }[];
  negative: { name: string; publicKey: string; digest: string; signature: string }[];
  rfc8032: { publicKey: string; signature: string; message: string };
};
const f: Fixtures = JSON.parse(readFileSync("packages/protocol/test/fixtures/protocol-v1.json", "utf8"));
const bytes = (hex: string) => Buffer.from(hex, "hex");
const hex = (value: Buffer) => value.toString("hex");
const wire = (value: unknown) => Buffer.from(JSON.stringify(value));
const root = { networkMagic: "1", deploymentId: "11".repeat(32) };
const first = f.revisions[0];
const second = f.revisions[1];
const prior = bytes(first.digest);
// RFC 8032 test key, public and intentionally of no operational authority.
const rfcSeed = "9d61b19deffd5a60ba844af492ec2cc4" + "4449c5697b326919703bac031cae7f60";
const fixtureKey = createPrivateKey({ key: bytes("302e020100300506032b657004220420" + rfcSeed), format: "der", type: "pkcs8" });

test("RFC 8032 known answer and raw key round-trip", () => {
  const pub = importPublicKey(bytes(f.rfc8032.publicKey));
  assert.equal(hex(rawPublicKey(pub)), f.rfc8032.publicKey);
  assert.equal(hex(rawPublicKey(createPublicKey(fixtureKey))), f.rfc8032.publicKey);
  assert(verify(null, bytes(f.rfc8032.message), pub, bytes(f.rfc8032.signature)));
  assert.equal(hex(sign(null, bytes(f.rfc8032.message), fixtureKey)), f.rfc8032.signature);
  assert.throws(() => signDigest(Buffer.alloc(31), fixtureKey));
  assert.throws(() => signDigest(prior, pub));
});
for (const [i, v] of f.revisions.entries()) {
  test(`revision ${i + 1}: commitment, intermediate bytes and signature`, () => {
    const c = commitment(bytes(v.file), Buffer.from(v.metadata), bytes(v.opening));
    assert.equal(bytes(v.file).length.toString(), v.byteLength);
    assert.equal(hex(c.canonical), v.metadataHex);
    assert.equal(hex(c.fileDigest), v.fileDigest);
    assert.equal(hex(c.metadataDigest), v.metadataDigest);
    assert.equal(hex(c.preimage), v.commitmentPreimage);
    assert.equal(c.preimage.length, 119);
    assert.equal(hex(c.digest), v.input.commitment);
    const preceding = i ? prior : undefined;
    const h = header(wire(v.input), root, preceding);
    assert.deepEqual(h.fields.map(hex), v.fields);
    assert.equal(h.bytes.length, 264);
    assert.equal(hex(h.bytes), v.header);
    assert.equal(hex(h.digest), v.digest);
    assert.deepEqual(decodeHeader(h.bytes, root, preceding), v.input);
    assert.equal(hex(signDigest(h.digest, fixtureKey)), v.signature);
    assert.equal(verifyDigest(h.digest, bytes(v.signature), bytes(v.publicKey)), "valid");
  });
}
test("enrollment and asset domain vectors", () => {
  const e = enrollment(wire(f.enrollment.input), root);
  assert.equal(e.bytes.length, 187);
  assert.deepEqual(e.fields.map(hex), f.enrollment.fields);
  assert.equal(hex(e.bytes), f.enrollment.preimage);
  assert.equal(hex(e.digest), f.enrollment.digest);
  assert.equal(hex(signDigest(e.digest, fixtureKey)), f.enrollment.signature);
  assert.equal(verifyDigest(e.digest, bytes(f.enrollment.signature), bytes(f.enrollment.publicKey)), "valid");
  const changed = enrollment(wire({ ...f.enrollment.input, newEpoch: "1" }), root);
  assert.equal(verifyDigest(changed.digest, bytes(f.enrollment.signature), bytes(f.enrollment.publicKey)), "invalid");
  for (const a of f.assets) {
    const actual = assetName(a.kind, a.seed, a.outputIndex);
    assert.equal(actual.preimage.length, a.kind === "document" ? 59 : 64);
    assert.equal(hex(actual.preimage), a.preimage);
    assert.equal(hex(actual.digest), a.digest);
  }
  assert.throws(() => assetName("document", "11".repeat(32), "4294967296"));
});
for (const v of f.negative) {
  test(`Ed25519 rejects ${v.name}`, (t) => {
    let native: boolean | "exception";
    try {
      const spki = Buffer.concat([bytes("302a300506032b6570032100"), bytes(v.publicKey)]);
      native = verify(null, bytes(v.digest), createPublicKey({ key: spki, format: "der", type: "spki" }), bytes(v.signature));
    } catch {
      native = "exception";
    }
    const outcome = verifyDigest(bytes(v.digest), bytes(v.signature), bytes(v.publicKey));
    t.diagnostic(`native=${native} protocol=${outcome}`);
    assert.equal(outcome, "invalid");
  });
}
test("verification errors, unsupported labels and unavailable crypto fail closed", () => {
  const sig = bytes(first.signature);
  const key = bytes(first.publicKey);
  assert.equal(verifyDigest(prior, sig, key, "Ed25519ph"), "invalid");
  assert.equal(verifyDigest(prior, sig, key, "Ed25519", "unknown"), "invalid");
  assert.equal(verifyDigest(prior.subarray(1), sig, key), "invalid");
  assert.equal(verificationOutcome(() => { throw new Error("test exception"); }), "invalid");
  assert.equal(verificationOutcome(() => { throw Object.assign(new Error(), { code: "ERR_OSSL_EVP_UNSUPPORTED" }); }), "unavailable");
  assert.equal(verificationOutcome(null), "unavailable");
});
test("commitment changes with file, metadata and opening; hashes are raw bytes", () => {
  const file = bytes(first.file);
  const metadata = Buffer.from(first.metadata);
  const opening = bytes(first.opening);
  const expected = commitment(file, metadata, opening).digest;
  const changed = Buffer.from(file);
  changed[50] = changed[50]! ^ 1;
  assert.notDeepEqual(commitment(changed, metadata, opening).digest, expected);
  assert.notDeepEqual(commitment(file, Buffer.from(first.metadata.replace("contract", "offer")), opening).digest, expected);
  assert.notDeepEqual(commitment(file, metadata, freshOpening()).digest, expected);
  assert.throws(() => commitment(file, metadata, Buffer.alloc(31)));
  assert.equal(hex(sha256(Buffer.alloc(0))), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(hex(sha256(Buffer.from("a"))), "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb");
  const max = 10 * 1024 * 1024;
  const metadataFor = (length: number) => wire({ ...parseWire(metadata), byteLength: String(length) });
  assert.equal(hex(commitment(Buffer.alloc(max), metadataFor(max), opening).fileDigest),
    "e5b844cc57f57094ea4585e235f36c78c1cd222262bb89d53c94dcb4d6b3e55d");
  assert.throws(() => commitment(Buffer.alloc(max + 1), metadataFor(max + 1), opening));
});
test("exact unsigned decimal boundaries and overflow", () => {
  for (const v of ["0", "1", "9007199254740991", "9007199254740992", "9007199254740993", "9223372036854775807"]) {
    assert.equal(decimal(v).toString(), v);
  }
  assert.equal(nextCounter(MAX_COUNTER - 1n), MAX_COUNTER);
  for (const v of [null, 0, 1, 1n, "", "-1", "-0", "+1", "01", "1.0", "1e3", " 1", "1\n", "١",
    "9223372036854775808", "99999999999999999999"]) assert.throws(() => decimal(v));
  assert.throws(() => nextCounter(MAX_COUNTER));
  assert.throws(() => nextCounter(-1n));
});
test("strict UTF-8, complete JSON and duplicate member rejection", () => {
  const good = Buffer.from(first.metadata);
  for (const bad of [Buffer.concat([bytes("efbbbf"), good]), bytes("7b2278223a22c080227d"), bytes("7b2278223a22eda080227d"),
    Buffer.from(String.raw`{"x":"\uD800"}`), Buffer.from(String.raw`{"x":"a","\u0078":"b"}`),
    Buffer.from('{"x":"a","x":"b"}'), Buffer.from('{"x":"a",}'), Buffer.from('{}{}'), Buffer.from('{}x'),
    Buffer.from('{"x":1}'), Buffer.from('{"x":{"nested":"a"}}')]) assert.throws(() => parseWire(bad));
  assert.equal(parseWire(Buffer.from('{"x":"🌙"}')).x, "🌙");
  assert.equal(parseWire(Buffer.from(String.raw`{"x":"\uD83C\uDF19"}`)).x, "🌙");
  const meta = parseWire(good);
  const pretty = Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(meta).reverse()), null, 2) + "\n");
  assert.deepEqual(canonicalMetadata(pretty, Number(first.byteLength)), good);
  assert.throws(() => canonicalMetadata(pretty, Number(first.byteLength), true));
  assert.throws(() => canonicalMetadata(Buffer.concat([good, Buffer.alloc(4096, 32)]), Number(first.byteLength)));
});
test("metadata schema, byte count and UTC Gregorian millisecond profile", () => {
  const meta = parseWire(Buffer.from(first.metadata));
  const length = Number(first.byteLength);
  for (const v of [{ schemaVersion: "2" }, { mediaType: "text/plain" }, { byteLength: String(length + 1) },
    { documentType: "visa" }, { extra: "value" }, { byteLength: length }, { byteLength: undefined },
    ...["0000-01-01T00:00:00.000Z", "1900-02-29T00:00:00.000Z", "2026-02-30T00:00:00.000Z",
      "2026-01-01T24:00:00.000Z", "2026-01-01T00:00:60.000Z", "2026-01-01T00:00:00Z",
      "2026-01-01T00:00:00.000+00:00", "2026-01-01t00:00:00.000z", "2026-01-01T00:00:00.0001Z"]
      .map((claimedIssuedAt) => ({ claimedIssuedAt }))]) assert.throws(() => canonicalMetadata(wire({ ...meta, ...v }), length));
  for (const claimedIssuedAt of ["0001-01-01T00:00:00.000Z", "2000-02-29T23:59:59.999Z", "9999-12-31T00:00:00.000Z"]) {
    canonicalMetadata(wire({ ...meta, claimedIssuedAt }), length);
  }
});
test("header binding, strict binary consumption and malformed inputs", () => {
  const sig = bytes(first.signature), key = bytes(first.publicKey);
  for (const fields of [{ networkMagic: "2" }, { deploymentId: "12".repeat(32) }, { revision: "0" },
    { action: "revoke" }, { schemaVersion: "2" }, { keyEpoch: "9223372036854775808" }, { documentName: "aa" },
    { documentName: "A1".repeat(32) }, { previousHeaderDigest: "01".repeat(32) }]) {
    assert.throws(() => header(wire({ ...first.input, ...fields }), root));
  }
  for (const fields of [{ documentName: "a1".repeat(32) }, { commitment: "bc".repeat(32) }, { keyEpoch: "9007199254740992" }]) {
    assert.equal(verifyDigest(header(wire({ ...first.input, ...fields }), root).digest, sig, key), "invalid");
  }
  for (const changedRoot of [{ ...root, networkMagic: "2" }, { ...root, deploymentId: "12".repeat(32) }]) {
    const changed = header(wire({ ...first.input, ...changedRoot }), changedRoot);
    assert.equal(verifyDigest(changed.digest, sig, key), "invalid");
  }
  const revised = header(wire({ ...second.input, revision: "3" }), root, prior);
  assert.equal(verifyDigest(revised.digest, bytes(second.signature), key), "invalid");
  assert.throws(() => header(wire(second.input), root, Buffer.alloc(32)));
  const encoded = bytes(first.header);
  const wrongDomain = Buffer.concat([encoded.subarray(0, 24), Buffer.from(String.raw`\0`), encoded.subarray(25)]);
  for (const v of [encoded.subarray(1), Buffer.concat([encoded, Buffer.alloc(1)]), wrongDomain]) {
    assert.throws(() => decodeHeader(v, root));
  }
  for (const [offset, value] of [[26, 2], [183, 3]] as const) {
    const changed = Buffer.from(encoded);
    changed[offset] = value;
    assert.throws(() => decodeHeader(changed, root));
  }
});
