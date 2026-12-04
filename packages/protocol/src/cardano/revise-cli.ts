import { execFileSync } from "node:child_process";
import { createCipheriv, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { commitment, freshOpening, parseWire, sha256 } from "../encoding.js";
import { decodeManifest } from "../manifest.js";
import { replaySpend } from "./aiken-replay.js";
import { REVISION_OWNER_REVIEW_VALIDITY_SLOTS } from "./bootstrap.js";
import { localDocument, readLocal, revisionFiles } from "./demo-vault.js";
import { applyDocumentScripts } from "./issue.js";
import { parseRef, PreprodProvider } from "./preprod.js";
import { buildUnsignedRevision2, prepareRevision2, quoteRevision2, revisionInputs, type RevisionRequest } from "./revise.js";
import { checkLocalDocument, firstIssue, verifyFirstIssue, type LocalDocument } from "./verify-first-issue.js";

const manifestHash = "eef52c2db4bbb331815e655e173d9771982203ae4c6f59d7f89864e52faf85ae";
const files = revisionFiles(2);
const artifact = join(files.vault, "revision-2.document-preparation.json");
const provider = new PreprodProvider();
const json = (value: unknown) => JSON.stringify(value, (_, item) => typeof item === "bigint" ? item.toString() : item, 2);
function require(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function syntheticPdf() {
  const text = [
    "PASSAGEPROOF - SYNTHETIC DEMO ONLY", "Fictional employment offer - Revision 2",
    "Role: Sample warehouse assistant", "Compensation: 1,200 DEMO units per month",
    "Orientation: 8 paid hours before the first shift",
    "No real person, ID number, or recruitment fee.", "This fixture is not an actual employment offer.",
  ];
  const stream = "BT /F1 12 Tf 45 755 Td 20 TL\n" + text.map(line => `(${line}) Tj T*`).join("\n") + "\nET\n";
  const objects = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    `<< /Length ${Buffer.byteLength(stream)} >>\nstream\n${stream}endstream`, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"];
  let pdf = "%PDF-1.4\n";
  const positions = objects.map((object, i) => {
    const start = Buffer.byteLength(pdf);
    pdf += `${i + 1} 0 obj\n${object}\nendobj\n`;
    return start;
  });
  return Buffer.from(pdf + "xref\n0 6\n0000000000 65535 f \n" +
    positions.map(p => `${String(p).padStart(10, "0")} 00000 n \n`).join("") +
    `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${Buffer.byteLength(pdf)}\n%%EOF\n`);
}

function pinnedBlueprint() {
  const bytes = readLocal(join(revisionFiles(1).vault, "deployment-candidate.v1.json"), 4 * 1024 * 1024);
  require(sha256(bytes).toString("hex") === manifestHash, "Pinned pilot manifest differs");
  const manifest = decodeManifest(bytes);
  require(manifest.bootstrapTransactionId === firstIssue.bootstrapTransactionId &&
    manifest.deploymentId === firstIssue.deploymentId && manifest.governancePaymentKeyHash === firstIssue.governancePaymentKeyHash &&
    manifest.registrySeed.transactionId === firstIssue.bootstrapSeed.txHash &&
    manifest.registrySeed.outputIndex === String(firstIssue.bootstrapSeed.outputIndex), "Manifest and pilot root differ");
  const blueprint = Buffer.from(manifest.blueprint.bytesHex, "hex");
  const scripts = applyDocumentScripts(blueprint, firstIssue, { txHash: firstIssue.bootstrapTransactionId, outputIndex: 1 });
  for (const [index, applied] of [scripts.bootstrap.registry, scripts.bootstrap.mint, scripts.state, scripts.mint].entries()) {
    const pinned = manifest.instances[index];
    require(pinned?.scriptHash === applied.hash && pinned.appliedScript.bytesHex === applied.single, "Manifest script application mismatch");
  }
  require(manifest.instances[1]?.assetName === scripts.bootstrap.assetName && manifest.instances[3]?.assetName === scripts.name,
    "Manifest asset name derivation mismatch");
  return { blueprint, scripts };
}

async function inputs(pinned: ReturnType<typeof pinnedBlueprint>): Promise<RevisionRequest> {
  const { blueprint, scripts } = pinned;
  const [chain, registry, current, feeInput, collateral] = await Promise.all([
    provider.snapshot(), provider.assetOutputs(scripts.bootstrap.mint.hash, scripts.bootstrap.assetName),
    provider.assetOutputs(scripts.mint.hash, scripts.name), provider.utxo(parseRef(revisionInputs.fee)),
    provider.utxo(parseRef(revisionInputs.collateral)),
  ]);
  require(registry.length === 1 && current.length === 1 && registry[0] && current[0], "Current singleton state unavailable or ambiguous");
  return { chain, blueprint, registry: registry[0], document: current[0], feeInput, collateral };
}

function artifactReview(local: LocalDocument, input: RevisionRequest) {
  const hashes = commitment(local.pdf, local.canonicalMetadata, local.opening);
  try {
    const plan = prepareRevision2(input, hashes.digest.toString("hex"));
    const request = Buffer.from(JSON.stringify({
      fields: plan.fields, headerBytes: plan.headerBytes, headerDigest: plan.headerDigest, pdf: Buffer.from(local.pdf).toString("hex"),
      opening: local.opening.toString("hex"), metadata: JSON.parse(local.canonicalMetadata.toString("utf8")),
      fileDigest: hashes.fileDigest.toString("hex"), metadataDigest: hashes.metadataDigest.toString("hex"),
    }));
    try {
      const reproduced = JSON.parse(execFileSync("python3", ["tools/cardano/revision_header_oracle.py"],
        { input: request, encoding: "utf8", timeout: 15_000, stdio: ["pipe", "pipe", "pipe"] }));
      require(reproduced.result === "PASS" && reproduced.headerDigest === plan.headerDigest &&
        reproduced.pdfDigestAgreement && reproduced.metadataDigestAgreement, "Independent header/commitment reconstruction failed");
      return { plan, reproduced };
    } finally {
      request.fill(0);
    }
  } finally {
    for (const value of [hashes.canonical, hashes.fileDigest, hashes.metadataDigest, hashes.preimage]) value.fill(0);
  }
}

function createLocal(input: RevisionRequest) {
  const pdf = syntheticPdf();
  const local = { pdf, opening: freshOpening(), canonicalMetadata: Buffer.from(JSON.stringify({
    byteLength: String(pdf.length), claimedIssuedAt: "2026-11-26T08:00:00.000Z", documentType: "offer",
    mediaType: "application/pdf", schemaVersion: "1",
  })) };
  const key = randomBytes(32), nonce = randomBytes(12);
  try {
    const { plan, reproduced } = artifactReview(local, input);
    const aad = files.aad(plan.headerDigest);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(aad));
    const plaintext = Buffer.from(JSON.stringify({
      opening: local.opening.toString("hex"), metadata: JSON.parse(local.canonicalMetadata.toString("utf8")),
    }));
    let ciphertext: Buffer;
    try {
      ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    } finally {
      plaintext.fill(0);
    }
    // Exclusive creation preserves the original revision and any already-prepared revision-2 files.
    mkdirSync(files.vault, { mode: 0o700 });
    writeFileSync(files.key, key, { flag: "wx", mode: 0o600 });
    writeFileSync(files.pdf, pdf, { flag: "wx", mode: 0o600 });
    writeFileSync(files.opening, json({ schema: "1", algorithm: "AES-256-GCM", keyId: files.keyId, aad,
      nonce: nonce.toString("hex"), tag: cipher.getAuthTag().toString("hex"), ciphertext: ciphertext.toString("hex") }),
    { flag: "wx", mode: 0o600 });
    writeFileSync(artifact, json({ headerDigest: plan.headerDigest, fields: plan.fields, headerBytes: plan.headerBytes, reproduced }),
      { flag: "wx", mode: 0o600 });
  } finally {
    key.fill(0);
    local.opening.fill(0);
    local.canonicalMetadata.fill(0);
  }
}

function stateStamp(input: RevisionRequest) {
  return json([input.registry, input.document, input.feeInput, input.collateral, input.chain.parametersSha256]);
}

async function main() {
  const [command, proofFile, aiken, ...extra] = process.argv.slice(2);
  require(extra.length === 0 && ((command === "prepare" && !proofFile) ||
    (command === "build" && proofFile && aiken)), "Usage: revise-cli.js prepare | build DETACHED_PROOF_JSON AIKEN");
  const pinned = pinnedBlueprint();
  const original = await verifyFirstIssue(provider, pinned.blueprint, digest => localDocument(1, digest));
  require(original.result === "VALID" && (original.evidence.document as { revisionStatus: string }).revisionStatus === "current",
    "Fresh independent proof of the current revision-1 PDF and chain state is required");
  const input = await inputs(pinned);
  if (command === "prepare" && !existsSync(artifact)) createLocal(input);
  const preparation = parseWireReference();
  const local = localDocument(2, preparation.headerDigest);
  try {
    const { plan, reproduced } = artifactReview(local, input);
    require(plan.headerDigest === preparation.headerDigest && plan.headerBytes === preparation.headerBytes, "Prepared revision bytes changed");
    const common = { network: "preprod", manifestSha256: manifestHash, headerDigest: plan.headerDigest,
      headerBytes: plan.headerBytes, fields: plan.fields, documentKey: plan.documentKey, independent: reproduced,
      inputs: revisionInputs, observation: input.chain.tip, parameterHash: input.chain.parametersSha256,
      lovelace: { previous: input.document.lovelace, feeInput: input.feeInput.lovelace, collateral: input.collateral.lovelace },
      stateOutput: { address: plan.script.address, unit: plan.unit, lovelace: plan.deposit, datum: plan.datum },
      changeAddress: input.feeInput.address, conditionalCollateralAddress: input.collateral.address,
      requiredPaymentCredentials: plan.signers };
    if (command === "prepare") {
      const review = { ...common, status: "DETACHED_SIGNATURE_REQUIRED", quote: quoteRevision2(input, plan),
        bodyHash: null, expiry: null, plannedValiditySlots: REVISION_OWNER_REVIEW_VALIDITY_SLOTS,
        authorization: "One Ed25519 signature using the existing issuer-document key over the raw 32-byte header digest." };
      const path = join(files.vault, `revision-2.signing-review.${input.chain.tip.slot}.json`);
      if (existsSync(path)) {
        require(readLocal(path, 16384, true).toString("utf8") === json(review) + "\n", "Review already exists with different evidence");
      } else {
        writeFileSync(path, json(review) + "\n", { flag: "wx", mode: 0o600 });
      }
      return { ...review, reviewPath: path };
    }
    require(proofFile && aiken, "Detached proof and pinned Aiken are required");
    const proof = parseWire(readLocal(proofFile, 4096, true));
    require(Object.keys(proof).length === 3 && proof.digest === plan.headerDigest && proof.publicKey === plan.documentKey &&
      typeof proof.signature === "string", "Detached proof does not match the reviewed request");
    const tx = await buildUnsignedRevision2(input, plan.fields.commitment, proof.signature, REVISION_OWNER_REVIEW_VALIDITY_SLOTS);
    checkLocalDocument(local, plan.fields.commitment, [tx.cbor]);
    const [nodeExecution, aikenExecution] = await Promise.all([
      provider.evaluateUnsignedPilot(tx.cbor, "spend", tx.redeemerIndex),
      Promise.resolve().then(() => replaySpend(tx.cbor, [
        { output: input.document, inline: input.document.inlineDatum, unit: plan.unit },
        { output: input.registry, inline: input.registry.inlineDatum, unit: plan.registryUnit },
        { output: input.feeInput }, { output: input.collateral },
      ], aiken)),
    ]);
    for (const execution of [nodeExecution, aikenExecution]) require(execution.mem === tx.localExecution.mem &&
      execution.steps === tx.localExecution.steps, "Aiken, Scalus and live Ogmios disagree");
    const latest = await inputs(pinned);
    require(stateStamp(latest) === stateStamp(input) && latest.chain.tip.slot >= tx.validity.startSlot &&
      latest.chain.tip.slot + 120 < tx.validity.expirySlotExclusive && Date.now() / 1000 + 120 < 1655683200 + tx.validity.expirySlotExclusive,
    "Inputs or parameters changed, or revision candidate is too close to expiry");
    const review = { ...common, status: "UNSIGNED_FOR_REVIEW", ...tx, nodeExecution, aikenExecution,
      signedSize: { tagged: tx.unsignedBytes + 207, untagged: tx.unsignedBytes + 204 },
      expiryUtc: new Date((1655683200 + tx.validity.expirySlotExclusive) * 1000).toISOString() };
    const dest = join(files.vault, `revision-2-${tx.bodyHash}.unsigned-review.json`);
    writeFileSync(dest, json(review) + "\n", { flag: "wx", mode: 0o600 });
    const { cbor: _omitted, ...summary } = review;
    return { ...summary, reviewPath: dest };
  } finally {
    local.opening.fill(0);
    local.canonicalMetadata.fill(0);
  }
}
function parseWireReference(): { headerDigest: string; headerBytes: string } {
  const stored = JSON.parse(readLocal(artifact, 8192, true).toString("utf8"));
  require(/^[0-9a-f]{64}$/.test(stored.headerDigest) && /^[0-9a-f]{528}$/.test(stored.headerBytes), "Invalid preparation record");
  return stored;
}
try {
  console.log(json(await main()));
} catch (error) {
  const reason = error instanceof Error && error.message.startsWith("Usage:") ? error.message :
    "Revision preparation failed safely. Check fresh Preprod evidence, local artifacts and the detached-proof gate.";
  console.log(json({ result: "UNKNOWN", reason }));
  process.exitCode = 2;
}
