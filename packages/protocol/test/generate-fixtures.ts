// Explicit regeneration only. Normal tests read frozen fixtures.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const bytes = (value: string) => Buffer.from(value, "hex");
const ascii = (value: string) => Buffer.from(value, "utf8");
const sha = (value: Uint8Array) => hex(createHash("sha256").update(value).digest());
const integer = (n: string, count: number) => BigInt(n).toString(16).padStart(count * 2, "0");
const domain = (name: string) => hex(ascii(`PassageProof:${name}:v1\0`));
const fill = (pair: string, count: number) => pair.repeat(count);
// Public, disposable RFC 8032 section 7.1 test key. Never use for an issuer or wallet.
const rfcSeed = "9d61b19deffd5a60ba844af492ec2cc4" + "4449c5697b326919703bac031cae7f60";
const key = createPrivateKey({key: bytes("302e020100300506032b657004220420" + rfcSeed), format: "der", type: "pkcs8"});
const publicKey = hex(createPublicKey(key).export({format: "der", type: "spki"}).subarray(-32));
const signHex = (value: string) => hex(sign(null, bytes(value), key));
const networkMagic = "1";
const deploymentId = fill("11", 32);
const registryPolicy = fill("21", 28);
const documentPolicy = fill("31", 28);
const assets = (["document", "registry"] as const).map((kind, index) => {
  const seed = fill(index ? "22" : "32", 32);
  const outputIndex = index ? "0" : "4294967295";
  const preimage = domain(index ? "registry-id" : "doc-id") + seed + integer(outputIndex, 4);
  return { kind, seed, outputIndex, preimage, digest: sha(bytes(preimage)) };
});
const registryName = assets[1]!.digest;
const documentName = assets[0]!.digest;
let previousHeaderDigest = fill("00", 32);
const revisions = ["issue", "revise"].map((action, index) => {
  const stream = `BT /F1 12 Tf 20 80 Td (Synthetic revision ${index + 1}) Tj ET\n`;
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    `<< /Length ${stream.length} >>\nstream\n${stream}endstream`,
  ];
  let pdf = "%PDF-1.4\n";
  const offsets = objects.map((object, i) => {
    const offset = pdf.length;
    pdf += `${i + 1} 0 obj\n${object}\nendobj\n`;
    return offset;
  });
  const xref = pdf.length;
  pdf += "xref\n0 6\n0000000000 65535 f \n" +
    offsets.map((offset) => `${String(offset).padStart(10, "0")} 00000 n \n`).join("") +
    `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  const file = ascii(pdf);
  const byteLength = file.length.toString();
  const metadata = `{"byteLength":"${byteLength}","claimedIssuedAt":${index ? '"2026-11-18T00:00:00.000Z"' : "null"},"documentType":"contract","mediaType":"application/pdf","schemaVersion":"1"}`;
  const fileDigest = sha(file);
  const metadataHex = hex(ascii(metadata));
  const metadataDigest = sha(bytes(metadataHex));
  const opening = fill(index ? "42" : "41", 32);
  const commitmentPreimage = domain("commit") + opening + fileDigest + metadataDigest;
  const commitment = sha(bytes(commitmentPreimage));
  const revision = String(index + 1);
  const keyEpoch = index ? "9223372036854775807" : "9007199254740993";
  const input = { schemaVersion: "1", networkMagic, deploymentId, registryPolicy, registryName, documentPolicy,
    documentName, action, revision, previousHeaderDigest, commitment, keyEpoch };
  const fields = [domain("revision"), "0001", integer(networkMagic, 4), deploymentId, registryPolicy,
    registryName, documentPolicy, documentName, integer(revision, 1), integer(revision, 8),
    previousHeaderDigest, commitment, integer(keyEpoch, 8)];
  const header = fields.join("");
  const digest = sha(bytes(header));
  previousHeaderDigest = digest;
  return { file: hex(file), byteLength, metadata, metadataHex, opening, fileDigest, metadataDigest,
    commitmentPreimage, input, fields, header, digest, publicKey, signature: signHex(digest) };
});
const input = { networkMagic, deploymentId, registryPolicy, registryName, newEpoch: "0",
  newTransactionKeyHash: fill("51", 28), newDocumentPublicKey: publicKey };
const fields = [domain("enroll"), integer(networkMagic, 4), deploymentId, registryPolicy, registryName,
  integer(input.newEpoch, 8), input.newTransactionKeyHash, publicKey];
const preimage = fields.join("");
const digest = sha(bytes(preimage));
const enrollment = { input, fields, preimage, digest, publicKey, signature: signHex(digest) };
const rfc8032 = { message: "", publicKey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", signature:
  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
  "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" };

const base = revisions[0]!;
const head = base.signature.slice(0, 64);
const tail = base.signature.slice(64);
const order = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (n: bigint) => hex(bytes(n.toString(16).padStart(64, "0")).reverse());
const zero = fill("00", 32);
const identity = "01" + fill("00", 31);
const torsion = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05";
const noncanonical = le((1n << 255n) - 19n);
const offCurve = "02" + fill("00", 31);
const wrongRfcPublicKey =
  "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const invalid = (name: string, verificationKey = publicKey, signature = base.signature, digest = base.digest) =>
  ({ name, publicKey: verificationKey, signature, digest });
const negative = [
  invalid("s_equal_l", publicKey, head + le(order)),
  invalid("s_greater_l", publicKey, head + le(order + 1n)),
  invalid("noncanonical_key", noncanonical),
  invalid("noncanonical_r", publicKey, noncanonical + tail),
  invalid("off_curve_key", offCurve),
  invalid("off_curve_r", publicKey, offCurve + tail),
  invalid("identity_key", identity),
  invalid("identity_r", publicKey, identity + tail),
  invalid("small_order_key", torsion),
  invalid("small_order_r", publicKey, torsion + tail),
  invalid("zero_key", zero),
  invalid("zero_signature", publicKey, zero + zero),
  invalid("truncated_key", publicKey.slice(2)),
  invalid("overlong_key", publicKey + "00"),
  invalid("truncated_signature", publicKey, base.signature.slice(2)),
  invalid("overlong_signature", publicKey, base.signature + "00"),
  invalid("wrong_key", wrongRfcPublicKey),
  invalid("wrong_digest", publicKey, base.signature, sha(ascii("other"))),
  invalid("wrong_domain", publicKey, base.signature, enrollment.digest),
];
writeFileSync("packages/protocol/test/fixtures/protocol-v1.json",
  JSON.stringify({ description: "Deliberately public synthetic fixtures with no deployed authority",
    revisions, assets, enrollment, rfc8032, negative }, null, 2) + "\n");

const ak = (value: string) => `#"${value}"`;
const test = (name: string, expression: string, fails = false) =>
  `test ${name}()${fails ? " fail" : ""} {\n  ${expression}\n}\n\n`;
const root = ak(deploymentId);
const revisionRecords = revisions.map((v) => {
  const h = v.input;
  return `protocol.Revision { schema: 1, network: ${h.networkMagic}, deployment: ${root},
    registry_policy: ${ak(h.registryPolicy)}, registry_name: ${ak(h.registryName)},
    document_policy: ${ak(h.documentPolicy)}, document_name: ${ak(h.documentName)},
    action: ${h.action === "issue" ? 1 : 2}, revision: ${h.revision},
    previous: ${ak(h.previousHeaderDigest)}, commitment: ${ak(h.commitment)}, epoch: ${h.keyEpoch} }`;
});
const first = revisions[0]!;
let aiken = `// Frozen projection of protocol-v1.json. Regenerate explicitly and verify the diff.
use aiken/crypto.{sha2_256, verify_ed25519_signature}
use protocol

const root = ${root}
const pk = ${ak(publicKey)}
const first_digest = ${ak(first.digest)}
const first_sig = ${ak(first.signature)}

`;
revisionRecords.forEach((record, i) => {
  const v = revisions[i]!;
  const name = `revision_${i + 1}`;
  const prior = i === 0 ? "None" : "Some(first_digest)";
  aiken += `fn ${name}() -> protocol.Revision { ${record} }\n\n`;
  aiken += test(`${name}_golden`, `let h = ${name}()
  let encoded = protocol.revision_bytes(h, 1, root, ${prior})
  encoded == ${ak(v.header)} && sha2_256(encoded) == ${ak(v.digest)} &&
    protocol.verify_revision(h, 1, root, ${prior}, pk, ${ak(v.signature)})`);
  aiken += test(`commitment_${i + 1}_golden`, `let encoded = protocol.commitment_bytes(${ak(v.opening)}, ${ak(v.fileDigest)}, ${ak(v.metadataDigest)})
  encoded == ${ak(v.commitmentPreimage)} && sha2_256(encoded) == ${ak(v.input.commitment)}`);
});
for (const v of assets) {
  aiken += test(`${v.kind}_name_golden`, `let encoded = protocol.asset_bytes(${v.kind === "registry" ? "True" : "False"}, ${ak(v.seed)}, ${v.outputIndex})
  encoded == ${ak(v.preimage)} && sha2_256(encoded) == ${ak(v.digest)}`);
}
aiken += `fn enrollment_record() -> protocol.Enrollment {
  protocol.Enrollment { network: 1, deployment: root, registry_policy: ${ak(input.registryPolicy)},
    registry_name: ${ak(input.registryName)}, epoch: 0, wallet: ${ak(input.newTransactionKeyHash)}, key: pk }
}\n\n`;
aiken += test("enrollment_golden", `let e = enrollment_record()
  let encoded = protocol.enrollment_bytes(e, 1, root)
  encoded == ${ak(enrollment.preimage)} && sha2_256(encoded) == ${ak(enrollment.digest)} &&
    protocol.verify_enrollment(e, 1, root, ${ak(enrollment.signature)})`);
aiken += test("rfc8032_known_answer", `verify_ed25519_signature(pk, #"", ${ak(rfc8032.signature)})`);
for (const v of negative) {
  aiken += test(`reject_${v.name}`, `!protocol.verify_digest(${ak(v.publicKey)}, ${ak(v.digest)}, ${ak(v.signature)})`);
  const raw = `verify_ed25519_signature(${ak(v.publicKey)}, ${ak(v.digest)}, ${ak(v.signature)})`;
  aiken += v.publicKey.length !== 64 || v.signature.length !== 128
    ? test(`raw_${v.name}`, raw, true)
    : test(`raw_${v.name}`, `let accepted = ${raw}
  trace @"native accepted": accepted
  !accepted`);
}
for (const [name, change] of [
  ["network", "network: 2"], ["deployment", `deployment: ${ak(fill("33", 32))}`],
  ["schema", "schema: 2"], ["action", "action: 3"], ["revision", "revision: 0"],
  ["counter_overflow", "epoch: 9223372036854775808"], ["negative_epoch", "epoch: -1"],
  ["malformed_field", 'document_name: #"ab"'],
]!) {
  aiken += test(`reject_${name}`, `let h = protocol.Revision { ..revision_1(), ${change} }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)`, true);
}
for (const [name, change] of [
  ["document", `document_name: ${ak(fill("33", 32))}`],
  ["commitment", `commitment: ${ak(fill("33", 32))}`],
  ["epoch", "epoch: 9007199254740992"],
]!) {
  aiken += test(`reject_changed_${name}`, `let h = protocol.Revision { ..revision_1(), ${change} }
  !protocol.verify_revision(h, 1, root, None, pk, first_sig)`);
}
aiken += test("reject_changed_revision", `let h = protocol.Revision { ..revision_2(), revision: 3 }
  !protocol.verify_revision(h, 1, root, Some(first_digest), pk, ${ak(revisions[1]!.signature)})`);
aiken += test("reject_wrong_predecessor", 'protocol.verify_revision(revision_2(), 1, root, Some(#"00"), pk, first_sig)', true);
aiken += test("reject_enrollment_substitution", `let e = protocol.Enrollment { ..enrollment_record(), epoch: 1 }
  !protocol.verify_enrollment(e, 1, root, ${ak(enrollment.signature)})`);
aiken += test("reject_wrong_enrollment_domain", " !protocol.verify_enrollment(enrollment_record(), 1, root, first_sig)");
writeFileSync("contracts/cardano/lib/protocol_vectors.ak", aiken);
