import { createHash, createPrivateKey, createPublicKey, randomBytes, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalMetadata, commitment } from "../encoding.js";
import { type DocumentDatum, type RegistryDatum } from "../state-codec.js";
import { createVerificationBundle, verifyPortableBundle } from "../storage/bundle.js";
import { fileKeyProvider, LocalCaseVault } from "../storage/local-vault.js";

import {
  computeEnrollmentDigest,
  computeHeaderDigest,
  type DocumentTransition,
  type RegistryTransition,
  verifyLifecycleDocument,
} from "./lifecycle.js";

const DEPLOYMENT = "11".repeat(32);
const GOV_HASH = "41".repeat(28);
const REG_POLICY = "21".repeat(28);
const REG_NAME = "7c".repeat(32);
const DOC_POLICY = "31".repeat(28);
const DOC_NAME = "24".repeat(32);

export type DemoScenario =
  | "valid"
  | "superseded"
  | "suspend"
  | "rotate"
  | "compromise"
  | "revoke"
  | "tampered-bundle"
  | "missing-evidence"
  | "multi-case";

function makeEd25519(seedByte: number) {
  const seed = Buffer.alloc(32, seedByte);
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const priv = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const spki = createPublicKey(priv).export({ format: "der", type: "spki" }) as Buffer;
  const pubHex = spki.subarray(spki.length - 32).toString("hex");
  const walletHash = createHash("blake2b512").update(Buffer.from(pubHex, "hex")).digest().subarray(0, 28).toString("hex");
  return { priv, pubHex, walletHash };
}

function syntheticMetadata(pdf: Buffer): Buffer {
  return canonicalMetadata(Buffer.from(JSON.stringify({
    schemaVersion: "1",
    byteLength: String(pdf.length),
    claimedIssuedAt: null,
    documentType: "offer",
    mediaType: "application/pdf",
  })), pdf.length);
}

export function buildSyntheticFixture() {
  const k0 = makeEd25519(0x10);
  const k1 = makeEd25519(0x20);
  const pdf1 = Buffer.from("%PDF-1.4\n% Synthetic Offer R1\n1 0 obj <<>> endobj\n%%EOF\n", "ascii");
  const pdf2 = Buffer.from("%PDF-1.4\n% Synthetic Offer R2\n1 0 obj <<>> endobj\n%%EOF\n", "ascii");
  const meta1 = syntheticMetadata(pdf1);
  const meta2 = syntheticMetadata(pdf2);
  const open1 = Buffer.alloc(32, 0xa1);
  const open2 = Buffer.alloc(32, 0xa2);
  const comm1 = commitment(pdf1, meta1, open1).digest.toString("hex");
  const comm2 = commitment(pdf2, meta2, open2).digest.toString("hex");

  const bootDigest = computeEnrollmentDigest(1, DEPLOYMENT, REG_POLICY, REG_NAME, 0n, k0.walletHash, k0.pubHex);
  const bootProof = sign(null, bootDigest, k0.priv).toString("hex");
  const reg0Datum: RegistryDatum = {
    schemaVersion: 1n,
    deploymentId: DEPLOYMENT,
    registryPolicy: REG_POLICY,
    registryName: REG_NAME,
    registryRevision: 0n,
    keyEpoch: 0n,
    documentPublicKey: k0.pubHex,
    transactionKeyHash: k0.walletHash,
    status: "active",
    unsafeThroughEpoch: null,
  };
  const reg0: RegistryTransition = {
    ref: "aa".repeat(32) + "#0",
    action: { action: "bootstrap", proof: bootProof },
    datum: reg0Datum,
    signers: [GOV_HASH, k0.walletHash],
  };

  const doc1Datum: DocumentDatum = {
    schemaVersion: 1n,
    deploymentId: DEPLOYMENT,
    registryPolicy: REG_POLICY,
    registryName: REG_NAME,
    documentPolicy: DOC_POLICY,
    documentName: DOC_NAME,
    revision: 1n,
    commitment: comm1,
    previousHeaderDigest: "00".repeat(32),
    headerDigest: "00".repeat(32),
    keyEpoch: 0n,
    status: "active",
  };
  const h1 = computeHeaderDigest(1, DEPLOYMENT, doc1Datum, "issue").toString("hex");
  doc1Datum.headerDigest = h1;
  const sig1 = sign(null, Buffer.from(h1, "hex"), k0.priv).toString("hex");
  const doc1: DocumentTransition = {
    ref: "bb".repeat(32) + "#0",
    action: { action: "issue", signature: sig1 },
    datum: doc1Datum,
    signers: [k0.walletHash],
    registryRefAtAction: reg0.ref,
  };

  const doc2Datum: DocumentDatum = {
    ...doc1Datum,
    revision: 2n,
    commitment: comm2,
    previousHeaderDigest: h1,
    headerDigest: "00".repeat(32),
  };
  const h2 = computeHeaderDigest(1, DEPLOYMENT, doc2Datum, "revise", Buffer.from(h1, "hex")).toString("hex");
  doc2Datum.headerDigest = h2;
  const sig2 = sign(null, Buffer.from(h2, "hex"), k0.priv).toString("hex");
  const doc2: DocumentTransition = {
    ref: "cc".repeat(32) + "#0",
    previousRef: doc1.ref,
    action: { action: "revise", signature: sig2 },
    datum: doc2Datum,
    signers: [k0.walletHash],
    registryRefAtAction: reg0.ref,
  };

  return { k0, k1, reg0, doc1, doc2, pdf1, meta1, open1, pdf2, meta2, open2 };
}

export function runPhase3Demo(scenario: DemoScenario): Record<string, unknown> {
  const fx = buildSyntheticFixture();
  const base = { mode: "SIMULATED_LOCAL" as const, scenario };

  if (scenario === "valid") {
    return {
      ...base,
      outcome: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [fx.reg0],
        documentLineage: [fx.doc1],
        targetRevision: 1n,
        localDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
      }),
    };
  }

  if (scenario === "superseded") {
    return {
      ...base,
      revision1: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [fx.reg0],
        documentLineage: [fx.doc1, fx.doc2],
        targetRevision: 1n,
        localDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
      }),
      revision2: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [fx.reg0],
        documentLineage: [fx.doc1, fx.doc2],
        targetRevision: 2n,
        localDocument: { pdf: fx.pdf2, canonicalMetadata: fx.meta2, opening: fx.open2 },
      }),
    };
  }

  if (scenario === "suspend") {
    const regSusp: RegistryTransition = {
      ref: "aa".repeat(32) + "#1",
      previousRef: fx.reg0.ref,
      action: { action: "suspend" },
      datum: { ...fx.reg0.datum, registryRevision: 1n, status: "suspended" },
      signers: [GOV_HASH],
    };
    return {
      ...base,
      outcome: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [fx.reg0, regSusp],
        documentLineage: [fx.doc1],
        targetRevision: 1n,
        localDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
      }),
    };
  }

  if (scenario === "rotate") {
    const rotDigest = computeEnrollmentDigest(1, DEPLOYMENT, REG_POLICY, REG_NAME, 1n, fx.k1.walletHash, fx.k1.pubHex);
    const rotProof = sign(null, rotDigest, fx.k1.priv).toString("hex");
    const regRot: RegistryTransition = {
      ref: "aa".repeat(32) + "#1",
      previousRef: fx.reg0.ref,
      action: { action: "rotate", proof: rotProof },
      datum: {
        ...fx.reg0.datum,
        registryRevision: 1n,
        keyEpoch: 1n,
        documentPublicKey: fx.k1.pubHex,
        transactionKeyHash: fx.k1.walletHash,
      },
      signers: [GOV_HASH, fx.k1.walletHash],
    };
    return {
      ...base,
      outcome: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [fx.reg0, regRot],
        documentLineage: [fx.doc1],
        targetRevision: 1n,
        localDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
      }),
    };
  }

  if (scenario === "compromise") {
    const regComp: RegistryTransition = {
      ref: "aa".repeat(32) + "#1",
      previousRef: fx.reg0.ref,
      action: { action: "mark_compromised", epoch: 0n },
      datum: { ...fx.reg0.datum, registryRevision: 1n, status: "suspended", unsafeThroughEpoch: 0n },
      signers: [GOV_HASH],
    };
    return {
      ...base,
      outcome: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [fx.reg0, regComp],
        documentLineage: [fx.doc1],
        targetRevision: 1n,
        localDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
      }),
    };
  }

  if (scenario === "revoke") {
    const docRev: DocumentTransition = {
      ref: "dd".repeat(32) + "#0",
      previousRef: fx.doc1.ref,
      action: { action: "revoke", branch: "issuer" },
      datum: { ...fx.doc1.datum, status: "revoked" },
      signers: [fx.k0.walletHash],
      registryRefAtAction: fx.reg0.ref,
    };
    return {
      ...base,
      outcome: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [fx.reg0],
        documentLineage: [fx.doc1, docRev],
        targetRevision: 1n,
        localDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
      }),
    };
  }

  if (scenario === "tampered-bundle") {
    const bundle = createVerificationBundle({
      bundleId: "demo-bundle-1",
      caseId: "case-alpha",
      networkMagic: 1,
      deploymentId: DEPLOYMENT,
      governanceKeyHash: GOV_HASH,
      documentAsset: { policyId: DOC_POLICY, assetName: DOC_NAME },
      targetRevision: 1n,
      registryLineage: [fx.reg0],
      documentLineage: [fx.doc1],
      disclosedDocument: { pdf: fx.pdf1, canonicalMetadata: fx.meta1, opening: fx.open1 },
    });
    const tampered = { ...bundle, targetRevision: "2" };
    return {
      ...base,
      outcome: verifyPortableBundle(tampered),
    };
  }

  if (scenario === "missing-evidence") {
    return {
      ...base,
      outcome: verifyLifecycleDocument({
        networkMagic: 1,
        deploymentId: DEPLOYMENT,
        governanceKeyHash: GOV_HASH,
        registryLineage: [],
        documentLineage: [fx.doc1],
        targetRevision: 1n,
      }),
    };
  }

  // multi-case isolation
  const dir = mkdtempSync(join(tmpdir(), "pp-multicase-"));
  try {
    const keyPath = join(dir, "master.key");
    writeFileSync(keyPath, randomBytes(32), { mode: 0o600 });
    const vault = new LocalCaseVault(join(dir, "vault"), fileKeyProvider(keyPath, "demo-master"));
    const a = vault.importCaseDocument("case-alpha", "offer-r1", fx.pdf1, { role: "warehouse" });
    const b = vault.importCaseDocument("case-beta", "offer-r1", fx.pdf2, { role: "driver" });
    vault.deleteCase("case-alpha");
    const openedB = vault.openCaseDocument("case-beta", "offer-r1");
    const bMatches = commitment(openedB.pdf, openedB.canonicalMetadata, openedB.opening).digest.toString("hex") === b.commitmentHex;
    openedB.pdf.fill(0);
    openedB.canonicalMetadata.fill(0);
    openedB.opening.fill(0);
    return {
      ...base,
      caseAlphaImportedCommitment: a.commitmentHex,
      caseAlphaDeleted: true,
      caseBetaPreservedAndVerified: bMatches,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
