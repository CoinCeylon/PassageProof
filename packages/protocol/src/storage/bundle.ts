import { createHash } from "node:crypto";
import { canonicalMetadata, hex } from "../encoding.js";
import {
  type DocumentTransition,
  type LifecycleResult,
  type RegistryTransition,
  verifyLifecycleDocument,
} from "../cardano/lifecycle.js";
import { type LocalDocument } from "../cardano/verify-first-issue.js";
import { readOwnerFile, validateSafeId, writeOwnerFile } from "./local-vault.js";

export type VerificationBundle = {
  schemaVersion: 1;
  bundleId: string;
  caseId: string;
  networkMagic: number;
  deploymentId: string;
  governanceKeyHash: string;
  documentAsset: { policyId: string; assetName: string };
  targetRevision: string;
  registryLineage: RegistryTransition[];
  documentLineage: DocumentTransition[];
  disclosedDocument?: {
    warning: "CONTAINS_CONFIDENTIAL_DOCUMENT_AND_OPENING";
    pdfBase64: string;
    canonicalMetadataBase64: string;
    openingHex: string;
  };
  exportedAtIso: string;
  integritySha256: string;
};

function serializeBigints(_key: string, value: unknown): unknown {
  return typeof value === "bigint" ? value.toString() : value;
}

function bundlePayloadDigest(bundle: Omit<VerificationBundle, "integritySha256">): string {
  const canonical = JSON.stringify(bundle, serializeBigints);
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

function reviverRestoreBigints(bundle: VerificationBundle): VerificationBundle {
  return {
    ...bundle,
    registryLineage: bundle.registryLineage.map(step => ({
      ...step,
      action:
        step.action.action === "mark_compromised"
          ? { action: "mark_compromised", epoch: BigInt(step.action.epoch) }
          : step.action,
      datum: {
        ...step.datum,
        registryRevision: BigInt(step.datum.registryRevision),
        keyEpoch: BigInt(step.datum.keyEpoch),
        unsafeThroughEpoch:
          step.datum.unsafeThroughEpoch === null ? null : BigInt(step.datum.unsafeThroughEpoch),
      },
    })),
    documentLineage: bundle.documentLineage.map(step => ({
      ...step,
      datum: {
        ...step.datum,
        revision: BigInt(step.datum.revision),
        keyEpoch: BigInt(step.datum.keyEpoch),
      },
    })),
  };
}

export function createVerificationBundle(params: {
  bundleId: string;
  caseId: string;
  networkMagic: number;
  deploymentId: string;
  governanceKeyHash: string;
  documentAsset: { policyId: string; assetName: string };
  targetRevision: bigint;
  registryLineage: RegistryTransition[];
  documentLineage: DocumentTransition[];
  disclosedDocument?: LocalDocument;
  exportedAtIso?: string;
}): VerificationBundle {
  validateSafeId(params.bundleId, "bundleId");
  validateSafeId(params.caseId, "caseId");
  const payload: Omit<VerificationBundle, "integritySha256"> = {
    schemaVersion: 1,
    bundleId: params.bundleId,
    caseId: params.caseId,
    networkMagic: params.networkMagic,
    deploymentId: params.deploymentId,
    governanceKeyHash: params.governanceKeyHash,
    documentAsset: params.documentAsset,
    targetRevision: params.targetRevision.toString(),
    registryLineage: params.registryLineage,
    documentLineage: params.documentLineage,
    ...(params.disclosedDocument
      ? {
          disclosedDocument: {
            warning: "CONTAINS_CONFIDENTIAL_DOCUMENT_AND_OPENING",
            pdfBase64: Buffer.from(params.disclosedDocument.pdf).toString("base64"),
            canonicalMetadataBase64: params.disclosedDocument.canonicalMetadata.toString("base64"),
            openingHex: params.disclosedDocument.opening.toString("hex"),
          },
        }
      : {}),
    exportedAtIso: params.exportedAtIso ?? new Date().toISOString(),
  };
  return {
    ...payload,
    integritySha256: bundlePayloadDigest(payload),
  };
}

export function exportVerificationBundleFile(outPath: string, bundle: VerificationBundle): void {
  writeOwnerFile(outPath, JSON.stringify(bundle, serializeBigints, 2) + "\n");
}

export function verifyPortableBundle(
  rawBundle: string | VerificationBundle,
  options?: {
    expectedCaseId?: string;
    expectedDocumentAsset?: { policyId: string; assetName: string };
    localDocument?: LocalDocument;
  },
): LifecycleResult {
  const scope = "Demo issuer — no official identity verification." as const;
  const invalid = (reason: string): LifecycleResult => ({ result: "INVALID", reason, scope });
  let parsed: VerificationBundle;
  try {
    parsed = typeof rawBundle === "string" ? JSON.parse(rawBundle) as VerificationBundle : rawBundle;
    if (!parsed || parsed.schemaVersion !== 1 ||
        typeof parsed.integritySha256 !== "string" || !parsed.documentAsset ||
        !Array.isArray(parsed.registryLineage) || !Array.isArray(parsed.documentLineage)) {
      return invalid("Unsupported or missing verification bundle fields.");
    }
    const { integritySha256, ...rest } = parsed;
    if (bundlePayloadDigest(rest) !== integritySha256) {
      return invalid("Verification bundle integrity checksum mismatch.");
    }
    if (options?.expectedCaseId && parsed.caseId !== options.expectedCaseId) {
      return invalid("Cross-case bundle substitution rejected.");
    }
    if (options?.expectedDocumentAsset &&
        (parsed.documentAsset.policyId !== options.expectedDocumentAsset.policyId ||
         parsed.documentAsset.assetName !== options.expectedDocumentAsset.assetName)) {
      return invalid("Document asset identity mismatch in verification bundle.");
    }

    const restored = reviverRestoreBigints(parsed);
    if (restored.documentLineage.some(step =>
      step.datum.documentPolicy !== restored.documentAsset.policyId ||
      step.datum.documentName !== restored.documentAsset.assetName)) {
      return invalid("Bundle document asset does not match the included document lineage.");
    }
    let doc: LocalDocument | undefined = options?.localDocument;
    if (!doc && restored.disclosedDocument) {
      const disclosed = restored.disclosedDocument;
      if (disclosed.warning !== "CONTAINS_CONFIDENTIAL_DOCUMENT_AND_OPENING" ||
          typeof disclosed.pdfBase64 !== "string" ||
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(disclosed.pdfBase64) ||
          disclosed.pdfBase64.length > 14 * 1024 * 1024 ||
          typeof disclosed.canonicalMetadataBase64 !== "string" ||
          typeof disclosed.openingHex !== "string") {
        return invalid("Malformed or oversized disclosed document.");
      }
      const pdf = Buffer.from(disclosed.pdfBase64, "base64");
      const rawMeta = Buffer.from(disclosed.canonicalMetadataBase64, "base64");
      doc = {
        pdf,
        canonicalMetadata: canonicalMetadata(rawMeta, pdf.length, true),
        opening: hex(disclosed.openingHex, 32),
      };
    }

    const localResult = verifyLifecycleDocument({
      networkMagic: restored.networkMagic,
      deploymentId: restored.deploymentId,
      governanceKeyHash: restored.governanceKeyHash,
      registryLineage: restored.registryLineage,
      documentLineage: restored.documentLineage,
      targetRevision: BigInt(restored.targetRevision),
      ...(doc ? { localDocument: doc } : {}),
    });
    if (localResult.result === "INVALID") return localResult;
    // IMPORTANT: These references, signer lists, registry keys, and statuses come
    // from the bundle itself, not from independently observed, confirmed chain data.
    // A SHA-256 bundle checksum is NOT a signature and can be recomputed by an attacker.
    // Only the live independent Cardano verifier can make a trusted VALID claim.
    return {
      result: "UNKNOWN",
      reason: "Local cryptographic inspection returned " + localResult.result + ", but this portable bundle has no independently authenticated on-chain provenance or pinned registry authority. Verify its document NFT and revision history against live Cardano Preprod.",
      scope,
    };
  } catch {
    return invalid("Malformed or unsupported verification bundle contents.");
  }
}

export function importAndVerifyBundleFile(
  filePath: string,
  options?: Parameters<typeof verifyPortableBundle>[1],
): LifecycleResult {
  const bytes = readOwnerFile(filePath, 25 * 1024 * 1024, false);
  return verifyPortableBundle(bytes.toString("utf8"), options);
}
