// Deliberately public signatures for local ScriptContext fixtures. No wallet key is involved.
import { createPrivateKey } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { header } from "../src/encoding.js";
import { signDigest } from "../src/signature.js";

type Vector = { input: Record<string, string>; digest: string; signature: string };
const base: { revisions: [Vector, Vector]; enrollment: Vector } =
  JSON.parse(readFileSync("packages/protocol/test/fixtures/protocol-v1.json", "utf8"));
// RFC 8032 section 7.1 public test seed, shared with P1.1. It has no deployed authority.
const seed = "9d61b19deffd5a60ba844af492ec2cc4" + "4449c5697b326919703bac031cae7f60";
const key = createPrivateKey({ key: Buffer.from("302e020100300506032b657004220420" + seed, "hex"), format: "der", type: "pkcs8" });
const root = { networkMagic: base.revisions[0].input.networkMagic!, deploymentId: base.revisions[0].input.deploymentId! };
const out: Record<string, string> = {
  deployment: root.deploymentId,
  registry_policy: base.revisions[0].input.registryPolicy!,
  registry_name: base.revisions[0].input.registryName!,
  document_policy: base.revisions[0].input.documentPolicy!,
  document_name: base.revisions[0].input.documentName!,
  issuer_public_key: base.enrollment.input.newDocumentPublicKey!,
  issuer_wallet: base.enrollment.input.newTransactionKeyHash!,
  enrollment_proof: base.enrollment.signature,
};
let prior: Buffer | undefined;
for (const [i, v] of base.revisions.entries()) {
  const input = { ...v.input, keyEpoch: "0", previousHeaderDigest: prior?.toString("hex") ?? "00".repeat(32) };
  const result = header(Buffer.from(JSON.stringify(input)), root, prior);
  out[`header_${i + 1}`] = result.digest.toString("hex");
  out[`signature_${i + 1}`] = signDigest(result.digest, key).toString("hex");
  out[`commitment_${i + 1}`] = v.input.commitment!;
  prior = result.digest;
}
writeFileSync("contracts/cardano/lib/pilot_vectors.ak",
  "// Frozen P2.1 synthetic vectors. Regenerate explicitly with the public RFC fixture key.\n\n" +
  Object.entries(out).map(([k, v]) => `pub const ${k} = #"${v}"\n`).join("\n"));
