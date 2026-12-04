import assert from "node:assert/strict";
import { createHash, randomBytes, sign } from "node:crypto";
import { chmodSync, linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  analyzeRegistryLineage,
  computeEnrollmentDigest,
  checkRotationFreshness,
  type DocumentTransition,
  type RegistryTransition,
  verifyLifecycleDocument,
} from "../src/cardano/lifecycle.js";
import { buildSyntheticFixture, type DemoScenario, runPhase3Demo } from "../src/cardano/phase3-demo.js";
import { commitment, header, hex, sha256 } from "../src/encoding.js";
import { createVerificationBundle, exportVerificationBundleFile, importAndVerifyBundleFile, verifyPortableBundle } from "../src/storage/bundle.js";
import { fileKeyProvider, LocalCaseVault, RETENTION_MS, readOwnerFile, writeOwnerFile, ensureOwnerDir } from "../src/storage/local-vault.js";

const DEPLOYMENT = "11".repeat(32);
const GOV_HASH = "41".repeat(28);
const REG_POLICY = "21".repeat(28);
const REG_NAME = "7c".repeat(32);
const DOC_POLICY = "31".repeat(28);
const DOC_NAME = "24".repeat(32);

test("Phase 3 demo scenarios all produce expected deterministic outcomes", () => {
  const cases: [DemoScenario, string][] = [
    ["valid", "VALID"],
    ["suspend", "VALID"],
    ["rotate", "VALID"],
    ["compromise", "COMPROMISED"],
    ["revoke", "REVOKED"],
    ["tampered-bundle", "INVALID"],
    ["missing-evidence", "UNKNOWN"],
  ];
  for (const [scenario, expected] of cases) {
    const out = runPhase3Demo(scenario) as { mode: string; outcome: { result: string } };
    assert.equal(out.mode, "SIMULATED_LOCAL");
    assert.equal(out.outcome.result, expected, `scenario ${scenario}`);
  }
  const sup = runPhase3Demo("superseded") as {
    revision1: { result: string; revisionStatus: string };
    revision2: { result: string; revisionStatus: string };
  };
  assert.equal(sup.revision1.result, "VALID");
  assert.equal(sup.revision1.revisionStatus, "superseded");
  assert.equal(sup.revision2.result, "VALID");
  assert.equal(sup.revision2.revisionStatus, "current");

  const mc = runPhase3Demo("multi-case") as { caseAlphaDeleted: boolean; caseBetaPreservedAndVerified: boolean };
  assert.equal(mc.caseAlphaDeleted, true);
  assert.equal(mc.caseBetaPreservedAndVerified, true);
});

test("rejects forged issuer/governance signatures, unauthorized suspension, and unsafe resume", () => {
  const fx = buildSyntheticFixture();

  // Forged issuer signature
  const forgedDoc: DocumentTransition = {
    ...fx.doc1,
    action: { action: "issue", signature: "ff".repeat(64) },
  };
  assert.equal(
    verifyLifecycleDocument({
      networkMagic: 1,
      deploymentId: DEPLOYMENT,
      governanceKeyHash: GOV_HASH,
      registryLineage: [fx.reg0],
      documentLineage: [forgedDoc],
      targetRevision: 1n,
    }).result,
    "INVALID",
  );

  // Unauthorized suspension (missing governance signer)
  const unauthSuspend: RegistryTransition = {
    ref: "aa".repeat(32) + "#1",
    previousRef: fx.reg0.ref,
    action: { action: "suspend" },
    datum: { ...fx.reg0.datum, registryRevision: 1n, status: "suspended" },
    signers: [fx.k0.walletHash],
  };
  assert.equal(
    analyzeRegistryLineage([fx.reg0, unauthSuspend], 1, DEPLOYMENT, GOV_HASH).status,
    "invalid",
  );

  // Unsafe resume after mark_compromised
  const comp: RegistryTransition = {
    ref: "aa".repeat(32) + "#1",
    previousRef: fx.reg0.ref,
    action: { action: "mark_compromised", epoch: 0n },
    datum: { ...fx.reg0.datum, registryRevision: 1n, status: "suspended", unsafeThroughEpoch: 0n },
    signers: [GOV_HASH],
  };
  const unsafeResume: RegistryTransition = {
    ref: "aa".repeat(32) + "#2",
    previousRef: comp.ref,
    action: { action: "resume" },
    datum: { ...comp.datum, registryRevision: 2n, status: "active" },
    signers: [GOV_HASH],
  };
  assert.equal(
    analyzeRegistryLineage([fx.reg0, comp, unsafeResume], 1, DEPLOYMENT, GOV_HASH).status,
    "invalid",
  );
});

test("enforces bounded complete-history key-reuse checks across epochs", () => {
  const fx = buildSyntheticFixture();
  const rot1Digest = computeEnrollmentDigest(1, DEPLOYMENT, REG_POLICY, REG_NAME, 1n, fx.k1.walletHash, fx.k1.pubHex);
  const rot1: RegistryTransition = {
    ref: "aa".repeat(32) + "#1",
    previousRef: fx.reg0.ref,
    action: { action: "rotate", proof: sign(null, rot1Digest, fx.k1.priv).toString("hex") },
    datum: {
      ...fx.reg0.datum,
      registryRevision: 1n,
      keyEpoch: 1n,
      documentPublicKey: fx.k1.pubHex,
      transactionKeyHash: fx.k1.walletHash,
    },
    signers: [GOV_HASH, fx.k1.walletHash],
  };

  const history = analyzeRegistryLineage([fx.reg0, rot1], 1, DEPLOYMENT, GOV_HASH);
  assert.equal(history.status, "ok");
  // Pre-signing freshness check rejects reusing epoch-0 key at epoch 2
  const freshCheck = checkRotationFreshness(history, fx.k0.pubHex, "55".repeat(28));
  assert.equal(freshCheck.ok, false);

  // Even if someone forces a rotation back to epoch-0 key, verifier rejects reuse
  const rot2Digest = computeEnrollmentDigest(1, DEPLOYMENT, REG_POLICY, REG_NAME, 2n, fx.k0.walletHash, fx.k0.pubHex);
  const rot2Reuse: RegistryTransition = {
    ref: "aa".repeat(32) + "#2",
    previousRef: rot1.ref,
    action: { action: "rotate", proof: sign(null, rot2Digest, fx.k0.priv).toString("hex") },
    datum: {
      ...rot1.datum,
      registryRevision: 2n,
      keyEpoch: 2n,
      documentPublicKey: fx.k0.pubHex,
      transactionKeyHash: fx.k0.walletHash,
    },
    signers: [GOV_HASH, fx.k0.walletHash],
  };
  assert.equal(
    analyzeRegistryLineage([fx.reg0, rot1, rot2Reuse], 1, DEPLOYMENT, GOV_HASH).status,
    "invalid",
  );

  // If epoch 0 was compromised and reused at epoch 2, epoch 2 is marked COMPROMISED
  const comp0: RegistryTransition = {
    ref: "aa".repeat(32) + "#1",
    previousRef: fx.reg0.ref,
    action: { action: "mark_compromised", epoch: 0n },
    datum: { ...fx.reg0.datum, registryRevision: 1n, status: "suspended", unsafeThroughEpoch: 0n },
    signers: [GOV_HASH],
  };
  const rot1Comp: RegistryTransition = { ...rot1, ref: "aa".repeat(32) + "#2", previousRef: comp0.ref, datum: { ...rot1.datum, registryRevision: 2n, status: "suspended", unsafeThroughEpoch: 0n } };
  const rot2CompReuse: RegistryTransition = { ...rot2Reuse, ref: "aa".repeat(32) + "#3", previousRef: rot1Comp.ref, datum: { ...rot2Reuse.datum, registryRevision: 3n, status: "suspended", unsafeThroughEpoch: 0n } };
  const compHist = analyzeRegistryLineage([fx.reg0, comp0, rot1Comp, rot2CompReuse], 1, DEPLOYMENT, GOV_HASH);
  assert.equal(compHist.status, "ok");
  if (compHist.status === "ok") {
    assert(compHist.compromisedEpochs.has(2n));
  }
});

test("rejects forged predecessor, NFT mismatch, post-revocation revision, and cyclic history", () => {
  const fx = buildSyntheticFixture();

  // Forged predecessor link
  const badPred: DocumentTransition = {
    ...fx.doc2,
    datum: { ...fx.doc2.datum, previousHeaderDigest: "cc".repeat(32) },
  };
  assert.equal(
    verifyLifecycleDocument({
      networkMagic: 1,
      deploymentId: DEPLOYMENT,
      governanceKeyHash: GOV_HASH,
      registryLineage: [fx.reg0],
      documentLineage: [fx.doc1, badPred],
      targetRevision: 2n,
    }).result,
    "INVALID",
  );

  // Document NFT identity change
  const nftSwap: DocumentTransition = {
    ...fx.doc2,
    datum: { ...fx.doc2.datum, documentName: "99".repeat(32) },
  };
  assert.equal(
    verifyLifecycleDocument({
      networkMagic: 1,
      deploymentId: DEPLOYMENT,
      governanceKeyHash: GOV_HASH,
      registryLineage: [fx.reg0],
      documentLineage: [fx.doc1, nftSwap],
      targetRevision: 2n,
    }).result,
    "INVALID",
  );

  // Post-revocation revision rejected
  const rev: DocumentTransition = {
    ref: "dd".repeat(32) + "#0",
    previousRef: fx.doc1.ref,
    action: { action: "revoke", branch: "governance" },
    datum: { ...fx.doc1.datum, status: "revoked" },
    signers: [GOV_HASH],
    registryRefAtAction: fx.reg0.ref,
  };
  const postRev: DocumentTransition = {
    ...fx.doc2,
    previousRef: rev.ref,
  };
  assert.equal(
    verifyLifecycleDocument({
      networkMagic: 1,
      deploymentId: DEPLOYMENT,
      governanceKeyHash: GOV_HASH,
      registryLineage: [fx.reg0],
      documentLineage: [fx.doc1, rev, postRev],
      targetRevision: 1n,
    }).result,
    "INVALID",
  );

  // Cyclic reference yields UNKNOWN
  const cyclic: RegistryTransition = {
    ...fx.reg0,
    previousRef: fx.reg0.ref,
    action: { action: "suspend" },
    datum: { ...fx.reg0.datum, registryRevision: 1n, status: "suspended" },
    signers: [GOV_HASH],
  };
  assert.equal(
    analyzeRegistryLineage([fx.reg0, cyclic], 1, DEPLOYMENT, GOV_HASH).status,
    "unknown",
  );

  // Modified PDF & modified opening return INVALID
  const badPdf = Buffer.from(fx.pdf1);
  badPdf[10] = badPdf[10]! ^ 1;
  assert.equal(
    verifyLifecycleDocument({
      networkMagic: 1,
      deploymentId: DEPLOYMENT,
      governanceKeyHash: GOV_HASH,
      registryLineage: [fx.reg0],
      documentLineage: [fx.doc1],
      targetRevision: 1n,
      localDocument: { pdf: badPdf, canonicalMetadata: fx.meta1, opening: fx.open1 },
    }).result,
    "INVALID",
  );
});

test("portable bundle rejects tampering, malformed JSON, and cross-case substitution", () => {
  const fx = buildSyntheticFixture();
  const dir = mkdtempSync(join(tmpdir(), "pp-bundle-"));
  try {
    const bundle = createVerificationBundle({
      bundleId: "b-1",
      caseId: "case-1",
      networkMagic: 1,
      deploymentId: DEPLOYMENT,
      governanceKeyHash: GOV_HASH,
      documentAsset: { policyId: DOC_POLICY, assetName: DOC_NAME },
      targetRevision: 1n,
      registryLineage: [fx.reg0],
      documentLineage: [fx.doc1],
      disclosedDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
    });
    const path = join(dir, "bundle.json");
    exportVerificationBundleFile(path, bundle);
    // A self-contained checksum does not authenticate the supplied Cardano history.
    assert.equal(importAndVerifyBundleFile(path, { expectedCaseId: "case-1" }).result, "UNKNOWN");
    // Cross-case substitution rejected
    assert.equal(importAndVerifyBundleFile(path, { expectedCaseId: "case-2" }).result, "INVALID");
    // Wrong document asset rejected
    assert.equal(
      importAndVerifyBundleFile(path, { expectedDocumentAsset: { policyId: DOC_POLICY, assetName: "99".repeat(32) } }).result,
      "INVALID",
    );
    // Malformed JSON rejected
    assert.equal(verifyPortableBundle("{bad-json").result, "INVALID");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("local vault enforces encryption, path-traversal, symlink, permission, audit redaction, and 7-day expiry", () => {
  const fx = buildSyntheticFixture();
  const dir = mkdtempSync(join(tmpdir(), "pp-vault-"));
  try {
    const keyPath = join(dir, "master.key");
    writeFileSync(keyPath, randomBytes(32), { mode: 0o600 });
    const vault = new LocalCaseVault(join(dir, "vault"), fileKeyProvider(keyPath, "test-key"));

    const imported = vault.importCaseDocument("case-alpha", "offer-r1", fx.pdf1, { secretSalary: "1200 DEMO" }, "worker-1", 1_000_000);
    const opened = vault.openCaseDocument("case-alpha", "offer-r1", "worker-1", 1_000_100);
    assert.equal(commitment(opened.pdf, opened.canonicalMetadata, opened.opening).digest.toString("hex"), imported.commitmentHex);
    opened.pdf.fill(0);
    opened.canonicalMetadata.fill(0);
    opened.opening.fill(0);

    // Path traversal rejected
    assert.throws(() => vault.importCaseDocument("../escape", "offer-r1", fx.pdf1, {}), /Invalid caseId/);
    // Active /JavaScript PDF rejected
    assert.throws(
      () => vault.importCaseDocument("case-alpha", "bad", Buffer.from("%PDF-1.4\n/JavaScript\n"), {}),
      /Unsupported or active PDF/,
    );

    // Audit log contains zero confidential strings
    const auditText = readFileSync(vault.auditPath, "utf8");
    assert(!auditText.includes("secretSalary"));
    assert(!auditText.includes("1200 DEMO"));
    assert(!auditText.includes("%PDF-1.4"));
    assert(!auditText.includes(imported.openingHex));

    // Symlink rejected
    const sym = join(vault.casesDir, "case-alpha", "sym.pdf.enc.json");
    symlinkSync(join(vault.casesDir, "case-alpha", "offer-r1.pdf.enc.json"), sym);
    assert.throws(() => vault.openCaseDocument("case-alpha", "sym"), /ELOOP|too many levels|symlink/i);

    // 7-day retention expiry enforced and swept
    assert.throws(
      () => vault.openCaseDocument("case-alpha", "offer-r1", "worker-1", 1_000_000 + RETENTION_MS + 1),
      /expired/,
    );
    const swept = vault.sweepExpired(1_000_000 + RETENTION_MS + 1);
    assert.deepEqual(swept, ["case-alpha"]);

    // Wrong key-file permissions rejected (0644)
    chmodSync(keyPath, 0o644);
    assert.throws(
      () => vault.importCaseDocument("case-beta", "offer-r1", fx.pdf1, {}),
      /0600/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});


test("local vault rejects modified GCM tags, cross-case ciphertext swaps and missing master keys", () => {
  const fx = buildSyntheticFixture();
  const root = mkdtempSync(join(tmpdir(), "pp-aead-"));
  try {
    const keyPath = join(root, "master.key");
    writeFileSync(keyPath, randomBytes(32), { mode: 0o600 });
    const vault = new LocalCaseVault(join(root, "vault"), fileKeyProvider(keyPath, "test-master"));
    vault.importCaseDocument("case-a", "offer", fx.pdf1, { privateSalary: "DEMO ONLY" });
    vault.importCaseDocument("case-b", "offer", fx.pdf2, {});
    const aPath = join(vault.casesDir, "case-a", "offer.pdf.enc.json");
    const bPath = join(vault.casesDir, "case-b", "offer.pdf.enc.json");
    const savedA = readFileSync(aPath, "utf8");
    const savedB = readFileSync(bPath, "utf8");

    const modified = JSON.parse(savedA) as { tag: string };
    modified.tag = (modified.tag[0] === "a" ? "b" : "a") + modified.tag.slice(1);
    writeFileSync(aPath, JSON.stringify(modified), { mode: 0o600 });
    assert.throws(() => vault.openCaseDocument("case-a", "offer"), /authenticat|invalid|state/i);

    writeFileSync(aPath, savedA, { mode: 0o600 });
    writeFileSync(bPath, savedA, { mode: 0o600 });
    assert.throws(() => vault.openCaseDocument("case-b", "offer"), /case binding mismatch/i);
    writeFileSync(bPath, savedB, { mode: 0o600 });

    rmSync(keyPath);
    assert.throws(() => vault.openCaseDocument("case-a", "offer"), /ENOENT|no such file/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("recomputed public bundle checksum cannot promote unanchored data to VALID", () => {
  const fx = buildSyntheticFixture();
  const bundle = createVerificationBundle({
    bundleId: "portable-test",
    caseId: "case-a",
    networkMagic: 1,
    deploymentId: DEPLOYMENT,
    governanceKeyHash: GOV_HASH,
    documentAsset: { policyId: DOC_POLICY, assetName: DOC_NAME },
    targetRevision: 1n,
    registryLineage: [fx.reg0],
    documentLineage: [fx.doc1],
    disclosedDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
    exportedAtIso: "2026-11-30T00:00:00.000Z",
  });
  assert.equal(verifyPortableBundle(bundle).result, "UNKNOWN");

  // A third party can rewrite an unkeyed checksum. It is not a trusted chain receipt.
  const modified = { ...bundle, caseId: "case-b" };
  const { integritySha256: unused, ...payload } = modified;
  void unused;
  modified.integritySha256 = createHash("sha256").update(
    JSON.stringify(payload, (_k, value: unknown) => typeof value === "bigint" ? value.toString() : value),
  ).digest("hex");
  assert.equal(verifyPortableBundle(modified).result, "UNKNOWN");
  assert.equal(verifyPortableBundle(modified, { expectedCaseId: "case-a" }).result, "INVALID");

  const malformed = { ...bundle, targetRevision: "not-a-number" };
  const { integritySha256: unusedMalformed, ...badPayload } = malformed;
  void unusedMalformed;
  malformed.integritySha256 = createHash("sha256").update(
    JSON.stringify(badPayload, (_k, value: unknown) => typeof value === "bigint" ? value.toString() : value),
  ).digest("hex");
  assert.equal(
    verifyPortableBundle(JSON.stringify(malformed, (_k, value: unknown) => typeof value === "bigint" ? value.toString() : value)).result,
    "INVALID",
  );
});


test("offline lifecycle refuses missing registry snapshots and unauthorized wallet signers", () => {
  const fx = buildSyntheticFixture();
  const verify = (steps: DocumentTransition[]) => verifyLifecycleDocument({
    networkMagic: 1,
    deploymentId: DEPLOYMENT,
    governanceKeyHash: GOV_HASH,
    registryLineage: [fx.reg0],
    documentLineage: steps,
    targetRevision: 1n,
  }).result;

  const { registryRefAtAction: ignored, ...unanchoredIssue } = fx.doc1;
  void ignored;
  assert.equal(verify([unanchoredIssue]), "UNKNOWN");
  assert.equal(verify([{ ...fx.doc1, signers: [] }]), "INVALID");
  assert.equal(
    verify([fx.doc1, { ...fx.doc2, registryRefAtAction: "cc".repeat(32) + "#9" }]),
    "UNKNOWN",
  );
  assert.equal(verify([fx.doc1, { ...fx.doc2, signers: [] }]), "INVALID");

  const revoked: DocumentTransition = {
    ref: "dd".repeat(32) + "#0",
    previousRef: fx.doc1.ref,
    action: { action: "revoke", branch: "governance" },
    datum: { ...fx.doc1.datum, status: "revoked" },
    signers: [GOV_HASH],
  };
  assert.equal(verify([fx.doc1, revoked]), "UNKNOWN");
});


test("vault authenticates retention dates and rejects case-directory symlinks", () => {
  const root = mkdtempSync(join(tmpdir(), "pp-retention-"));
  try {
    const keyPath = join(root, "master.key");
    writeFileSync(keyPath, randomBytes(32), { mode: 0o600 });
    const vault = new LocalCaseVault(join(root, "vault"), fileKeyProvider(keyPath, "test-master"));
    const now = 1_000_000;
    const fx = buildSyntheticFixture();
    vault.importCaseDocument("case-a", "offer", fx.pdf1, {}, "operator", now);
    const path = join(vault.casesDir, "case-a", "offer.pdf.enc.json");
    const env = JSON.parse(readFileSync(path, "utf8"));
    env.createdAtMs += RETENTION_MS;
    env.expiresAtMs += RETENTION_MS;
    env.aad = JSON.stringify(["PassageProof-local-v2", env.keyId, env.caseId, env.objectId, env.objectType, env.createdAtMs, env.expiresAtMs]);
    writeFileSync(path, JSON.stringify(env), { mode: 0o600 });
    assert.throws(() => vault.openCaseDocument("case-a", "offer", "operator", now + RETENTION_MS + 1), /authenticat|invalid|state/i);
    symlinkSync(join(vault.casesDir, "case-a"), join(vault.casesDir, "alias"));
    assert.throws(() => vault.openCaseDocument("alias", "offer"), /symlink/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("atomic owner writes reject symlink, hard-link and unsafe permission targets", () => {
  const root=mkdtempSync(join(tmpdir(),"pp-atomic-"));
  try {
    const file=join(root,"private");
    writeOwnerFile(file,"first");
    writeOwnerFile(file,"second");
    assert.equal(readOwnerFile(file,100).toString(),"second");
    const alias=join(root,"hard-link");
    linkSync(file,alias);
    assert.throws(()=>readOwnerFile(file,100),/owner-only/);
    assert.throws(()=>writeOwnerFile(alias,"overwrite"),/unsafe/);
    assert.equal(readFileSync(file,"utf8"),"second");
    rmSync(alias);
    const dangling=join(root,"dangling");
    symlinkSync(join(root,"absent"),dangling);
    assert.throws(()=>writeOwnerFile(dangling,"overwrite"),/symlink/);
    chmodSync(file,0o644);
    assert.throws(()=>writeOwnerFile(file,"overwrite"),/unsafe/);
    chmodSync(root,0o755);
    assert.throws(()=>ensureOwnerDir(root),/0700/);
    chmodSync(root,0o700);
  } finally {rmSync(root,{recursive:true,force:true});}
});
