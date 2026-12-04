import { commitment, enrollment, header, hex } from "../encoding.js";
import { verifyDigest } from "../signature.js";
import { type DocumentDatum, type RegistryDatum } from "../state-codec.js";
import { type LocalDocument } from "./verify-first-issue.js";

export const MAX_LIFECYCLE_TRANSITIONS = 256;

export type LifecycleVerdict = "VALID" | "INVALID" | "COMPROMISED" | "REVOKED" | "UNKNOWN";

export type RegistryAction =
  | { action: "rotate"; proof: string }
  | { action: "suspend" }
  | { action: "resume" }
  | { action: "mark_compromised"; epoch: bigint }
  | { action: "revoke" };

export type RegistryTransition = {
  ref: string;
  previousRef?: string;
  action: RegistryAction | { action: "bootstrap"; proof: string };
  datum: RegistryDatum;
  signers: string[]; // 28-byte lowercase hex key hashes
};

export type DocumentTransition = {
  ref: string;
  previousRef?: string;
  action: { action: "issue"; signature: string } | { action: "revise"; signature: string } | { action: "revoke"; branch: "issuer" | "governance" };
  datum: DocumentDatum;
  signers: string[];
  registryRefAtAction?: string;
};

export type LifecycleInput = {
  networkMagic: number;
  deploymentId: string;
  governanceKeyHash: string;
  registryLineage: RegistryTransition[];
  documentLineage: DocumentTransition[];
  targetRevision: bigint;
  localDocument?: LocalDocument;
};

export type LifecycleResult = {
  result: LifecycleVerdict;
  reason: string;
  revisionStatus?: "current" | "superseded";
  registryStatus?: RegistryDatum["status"];
  keyStatus?: "trusted" | "compromised";
  historicalSignatureValid?: boolean;
  revokedBy?: "issuer" | "governance";
  currentRef?: string;
  currentRevision?: string;
  scope: "Demo issuer — no official identity verification.";
};

const SCOPE = "Demo issuer — no official identity verification." as const;

function epochSafe(datum: RegistryDatum): boolean {
  return datum.unsafeThroughEpoch === null || datum.keyEpoch > datum.unsafeThroughEpoch;
}

function checkEd25519(digest: Buffer, sigHex: string, pubHex: string): "valid" | "invalid" | "unavailable" {
  return verifyDigest(digest, hex(sigHex, 64), hex(pubHex, 32));
}

export function computeEnrollmentDigest(
  networkMagic: number,
  deploymentId: string,
  registryPolicy: string,
  registryName: string,
  newEpoch: bigint,
  newTransactionKeyHash: string,
  newDocumentPublicKey: string,
): Buffer {
  return enrollment(
    Buffer.from(
      JSON.stringify({
        networkMagic: String(networkMagic),
        deploymentId,
        registryPolicy,
        registryName,
        newEpoch: newEpoch.toString(),
        newTransactionKeyHash,
        newDocumentPublicKey,
      }),
    ),
    { networkMagic: String(networkMagic), deploymentId },
  ).digest;
}

export function computeHeaderDigest(
  networkMagic: number,
  deploymentId: string,
  d: DocumentDatum,
  action: "issue" | "revise",
  priorDigest?: Buffer,
): Buffer {
  return header(
    Buffer.from(
      JSON.stringify({
        schemaVersion: "1",
        networkMagic: String(networkMagic),
        deploymentId,
        registryPolicy: d.registryPolicy,
        registryName: d.registryName,
        documentPolicy: d.documentPolicy,
        documentName: d.documentName,
        action,
        revision: d.revision.toString(),
        previousHeaderDigest: d.previousHeaderDigest,
        commitment: d.commitment,
        keyEpoch: d.keyEpoch.toString(),
      }),
    ),
    { networkMagic: String(networkMagic), deploymentId },
    priorDigest,
  ).digest;
}

export type RegistryHistoryAnalysis =
  | {
      status: "ok";
      current: RegistryDatum;
      currentRef: string;
      epochs: Map<bigint, { docKey: string; txKey: string }>;
      maxUnsafeEpoch: bigint | null;
      compromisedEpochs: Set<bigint>;
      byRef: Map<string, RegistryDatum>;
    }
  | { status: "invalid" | "unknown"; reason: string };

export function analyzeRegistryLineage(
  lineage: RegistryTransition[],
  networkMagic: number,
  deploymentId: string,
  governanceKeyHash: string,
): RegistryHistoryAnalysis {
  if (lineage.length === 0 || lineage.length > MAX_LIFECYCLE_TRANSITIONS) {
    return { status: "unknown", reason: "Registry lineage missing or exceeds 256-transition bound." };
  }
  const seenRefs = new Set<string>();
  const byRef = new Map<string, RegistryDatum>();
  const epochs = new Map<bigint, { docKey: string; txKey: string }>();
  const usedDocKeys = new Map<string, bigint>();
  const usedTxKeys = new Map<string, bigint>();
  const compromisedEpochs = new Set<bigint>();
  let maxUnsafeEpoch: bigint | null = null;

  const first = lineage[0]!;
  if (first.action.action !== "bootstrap") {
    return { status: "unknown", reason: "Registry lineage does not start with bootstrap." };
  }
  const d0 = first.datum;
  if (
    d0.deploymentId !== deploymentId ||
    d0.registryRevision !== 0n ||
    d0.keyEpoch !== 0n ||
    d0.status !== "active" ||
    d0.unsafeThroughEpoch !== null ||
    d0.transactionKeyHash === governanceKeyHash ||
    !first.signers.includes(governanceKeyHash) ||
    !first.signers.includes(d0.transactionKeyHash)
  ) {
    return { status: "invalid", reason: "Invalid registry bootstrap datum or signers." };
  }
  const bootDigest = computeEnrollmentDigest(
    networkMagic,
    deploymentId,
    d0.registryPolicy,
    d0.registryName,
    0n,
    d0.transactionKeyHash,
    d0.documentPublicKey,
  );
  const bootSig = checkEd25519(bootDigest, first.action.proof, d0.documentPublicKey);
  if (bootSig === "unavailable") return { status: "unknown", reason: "Ed25519 verification unavailable." };
  if (bootSig === "invalid") return { status: "invalid", reason: "Invalid bootstrap enrollment proof." };

  seenRefs.add(first.ref);
  byRef.set(first.ref, d0);
  epochs.set(0n, { docKey: d0.documentPublicKey, txKey: d0.transactionKeyHash });
  usedDocKeys.set(d0.documentPublicKey, 0n);
  usedTxKeys.set(d0.transactionKeyHash, 0n);

  let prev = first;
  for (let i = 1; i < lineage.length; i++) {
    const step = lineage[i]!;
    if (seenRefs.has(step.ref)) {
      return { status: "unknown", reason: "Cyclic or duplicate registry output reference." };
    }
    if (step.previousRef !== prev.ref) {
      return { status: "unknown", reason: "Discontinuous registry lineage reference." };
    }
    if (!step.signers.includes(governanceKeyHash)) {
      return { status: "invalid", reason: "Registry spend missing governance signature." };
    }
    const cur = prev.datum;
    const next = step.datum;
    if (
      next.schemaVersion !== cur.schemaVersion ||
      next.deploymentId !== cur.deploymentId ||
      next.registryPolicy !== cur.registryPolicy ||
      next.registryName !== cur.registryName ||
      next.registryRevision !== cur.registryRevision + 1n
    ) {
      return { status: "invalid", reason: "Registry spend violated immutable identity or revision monotonicity." };
    }
    const act = step.action;
    if (act.action === "bootstrap") {
      return { status: "invalid", reason: "Unexpected bootstrap action in registry spend." };
    } else if (act.action === "suspend") {
      if (
        cur.status !== "active" ||
        next.status !== "suspended" ||
        next.keyEpoch !== cur.keyEpoch ||
        next.documentPublicKey !== cur.documentPublicKey ||
        next.transactionKeyHash !== cur.transactionKeyHash ||
        next.unsafeThroughEpoch !== cur.unsafeThroughEpoch
      ) {
        return { status: "invalid", reason: "Invalid registry suspension transition." };
      }
    } else if (act.action === "resume") {
      if (
        cur.status !== "suspended" ||
        !epochSafe(cur) ||
        next.status !== "active" ||
        next.keyEpoch !== cur.keyEpoch ||
        next.documentPublicKey !== cur.documentPublicKey ||
        next.transactionKeyHash !== cur.transactionKeyHash ||
        next.unsafeThroughEpoch !== cur.unsafeThroughEpoch
      ) {
        return { status: "invalid", reason: "Invalid registry resume transition or unsafe epoch." };
      }
      // Bounded complete-history check: current epoch keys must not match any earlier epoch.
      const prevDocEpoch = usedDocKeys.get(next.documentPublicKey);
      const prevTxEpoch = usedTxKeys.get(next.transactionKeyHash);
      if (
        (prevDocEpoch !== undefined && prevDocEpoch < next.keyEpoch) ||
        (prevTxEpoch !== undefined && prevTxEpoch < next.keyEpoch)
      ) {
        compromisedEpochs.add(next.keyEpoch);
      }
    } else if (act.action === "mark_compromised") {
      if (
        cur.status === "revoked" ||
        act.epoch > cur.keyEpoch ||
        (cur.unsafeThroughEpoch !== null && act.epoch <= cur.unsafeThroughEpoch) ||
        next.status !== "suspended" ||
        next.unsafeThroughEpoch !== act.epoch ||
        next.keyEpoch !== cur.keyEpoch ||
        next.documentPublicKey !== cur.documentPublicKey ||
        next.transactionKeyHash !== cur.transactionKeyHash
      ) {
        return { status: "invalid", reason: "Invalid mark-compromised transition." };
      }
      maxUnsafeEpoch = act.epoch;
      for (const e of epochs.keys()) {
        if (e <= act.epoch) compromisedEpochs.add(e);
      }
    } else if (act.action === "revoke") {
      if (
        (cur.status !== "active" && cur.status !== "suspended") ||
        next.status !== "revoked" ||
        next.keyEpoch !== cur.keyEpoch ||
        next.documentPublicKey !== cur.documentPublicKey ||
        next.transactionKeyHash !== cur.transactionKeyHash ||
        next.unsafeThroughEpoch !== cur.unsafeThroughEpoch
      ) {
        return { status: "invalid", reason: "Invalid registry revocation transition." };
      }
    } else if (act.action === "rotate") {
      if (
        cur.status === "revoked" ||
        next.keyEpoch !== cur.keyEpoch + 1n ||
        next.documentPublicKey === cur.documentPublicKey ||
        next.transactionKeyHash === cur.transactionKeyHash ||
        next.transactionKeyHash === governanceKeyHash ||
        !step.signers.includes(next.transactionKeyHash) ||
        next.status !== cur.status ||
        next.unsafeThroughEpoch !== cur.unsafeThroughEpoch
      ) {
        return { status: "invalid", reason: "Invalid key rotation transition or missing new wallet signature." };
      }
      const rotDigest = computeEnrollmentDigest(
        networkMagic,
        deploymentId,
        next.registryPolicy,
        next.registryName,
        next.keyEpoch,
        next.transactionKeyHash,
        next.documentPublicKey,
      );
      const rotSig = checkEd25519(rotDigest, act.proof, next.documentPublicKey);
      if (rotSig === "unavailable") return { status: "unknown", reason: "Ed25519 verification unavailable." };
      if (rotSig === "invalid") return { status: "invalid", reason: "Invalid rotation enrollment proof." };

      // Bounded complete-history key-reuse check:
      const priorDocEpoch = usedDocKeys.get(next.documentPublicKey);
      const priorTxEpoch = usedTxKeys.get(next.transactionKeyHash);
      if (priorDocEpoch !== undefined || priorTxEpoch !== undefined) {
        if (
          (priorDocEpoch !== undefined && compromisedEpochs.has(priorDocEpoch)) ||
          (priorTxEpoch !== undefined && compromisedEpochs.has(priorTxEpoch))
        ) {
          compromisedEpochs.add(next.keyEpoch);
        } else {
          return { status: "invalid", reason: "Key rotation reused a historical key from an earlier epoch." };
        }
      }
      epochs.set(next.keyEpoch, { docKey: next.documentPublicKey, txKey: next.transactionKeyHash });
      usedDocKeys.set(next.documentPublicKey, next.keyEpoch);
      usedTxKeys.set(next.transactionKeyHash, next.keyEpoch);
    }

    seenRefs.add(step.ref);
    byRef.set(step.ref, next);
    prev = step;
  }

  return {
    status: "ok",
    current: prev.datum,
    currentRef: prev.ref,
    epochs,
    maxUnsafeEpoch,
    compromisedEpochs,
    byRef,
  };
}

export function checkRotationFreshness(
  history: RegistryHistoryAnalysis,
  proposedDocKey: string,
  proposedTxKey: string,
): { ok: true } | { ok: false; reason: string } {
  if (history.status !== "ok") {
    return { ok: false, reason: history.reason };
  }
  if (history.current.status === "revoked") {
    return { ok: false, reason: "Cannot rotate a revoked registry." };
  }
  for (const [epoch, pair] of history.epochs.entries()) {
    if (pair.docKey === proposedDocKey) {
      return { ok: false, reason: `Proposed document key was already used in epoch ${epoch.toString()}.` };
    }
    if (pair.txKey === proposedTxKey) {
      return { ok: false, reason: `Proposed transaction key was already used in epoch ${epoch.toString()}.` };
    }
  }
  return { ok: true };
}

export function verifyLifecycleDocument(input: LifecycleInput): LifecycleResult {
  const reg = analyzeRegistryLineage(
    input.registryLineage,
    input.networkMagic,
    input.deploymentId,
    input.governanceKeyHash,
  );
  if (reg.status !== "ok") {
    return { result: reg.status === "unknown" ? "UNKNOWN" : "INVALID", reason: reg.reason, scope: SCOPE };
  }

  const docs = input.documentLineage;
  if (docs.length === 0 || docs.length > MAX_LIFECYCLE_TRANSITIONS) {
    return { result: "UNKNOWN", reason: "Document lineage missing or exceeds 256-transition bound.", scope: SCOPE };
  }

  const seenDocRefs = new Set<string>();
  let targetDatum: DocumentDatum | null = null;
  let revokedBy: "issuer" | "governance" | undefined;
  let prevDoc: DocumentTransition | null = null;
  let latestActiveRevision = 0n;

  for (let i = 0; i < docs.length; i++) {
    const step = docs[i]!;
    if (seenDocRefs.has(step.ref)) {
      return { result: "UNKNOWN", reason: "Cyclic or duplicate document output reference.", scope: SCOPE };
    }
    seenDocRefs.add(step.ref);
    const d = step.datum;
    if (
      d.deploymentId !== input.deploymentId ||
      d.registryPolicy !== reg.current.registryPolicy ||
      d.registryName !== reg.current.registryName
    ) {
      return { result: "INVALID", reason: "Document datum deployment or registry identity mismatch.", scope: SCOPE };
    }

    if (i === 0) {
      if (step.action.action !== "issue") {
        return { result: "UNKNOWN", reason: "Document lineage does not start with issuance.", scope: SCOPE };
      }
      if (
        d.revision !== 1n ||
        d.previousHeaderDigest !== "00".repeat(32) ||
        d.status !== "active"
      ) {
        return { result: "INVALID", reason: "Invalid initial document datum.", scope: SCOPE };
      }
      const epochKeys = reg.epochs.get(d.keyEpoch);
      if (!epochKeys) {
        return { result: "UNKNOWN", reason: "Missing registry epoch for document issuance.", scope: SCOPE };
      }
      const regSnap = step.registryRefAtAction ? reg.byRef.get(step.registryRefAtAction) : undefined;
      if (!regSnap) {
        return { result: "UNKNOWN", reason: "Missing authenticated registry snapshot at issuance.", scope: SCOPE };
      }
      if (regSnap.status !== "active" || !epochSafe(regSnap) ||
          regSnap.keyEpoch !== d.keyEpoch || regSnap.documentPublicKey !== epochKeys.docKey ||
          !step.signers.includes(regSnap.transactionKeyHash)) {
        return { result: "INVALID", reason: "Document issuance registry epoch or wallet authorization mismatch.", scope: SCOPE };
      }
      const expectedDigest = computeHeaderDigest(input.networkMagic, input.deploymentId, d, "issue").toString("hex");
      if (expectedDigest !== d.headerDigest) {
        return { result: "INVALID", reason: "Document header digest mismatch at revision 1.", scope: SCOPE };
      }
      const sig = checkEd25519(hex(expectedDigest, 32), step.action.signature, epochKeys.docKey);
      if (sig === "unavailable") return { result: "UNKNOWN", reason: "Ed25519 verification unavailable.", scope: SCOPE };
      if (sig === "invalid") return { result: "INVALID", reason: "Forged issuer signature at revision 1.", scope: SCOPE };
      latestActiveRevision = 1n;
    } else {
      if (!prevDoc || step.previousRef !== prevDoc.ref) {
        return { result: "UNKNOWN", reason: "Discontinuous document lineage reference.", scope: SCOPE };
      }
      if (prevDoc.datum.status === "revoked") {
        return { result: "INVALID", reason: "Unauthorized transition after terminal document revocation.", scope: SCOPE };
      }
      if (
        d.documentPolicy !== prevDoc.datum.documentPolicy ||
        d.documentName !== prevDoc.datum.documentName
      ) {
        return { result: "INVALID", reason: "Document NFT identity changed across transition.", scope: SCOPE };
      }

      if (step.action.action === "revise") {
        if (
          d.revision !== prevDoc.datum.revision + 1n ||
          d.previousHeaderDigest !== prevDoc.datum.headerDigest ||
          d.commitment === prevDoc.datum.commitment ||
          d.status !== "active"
        ) {
          return { result: "INVALID", reason: "Invalid document revision linkage or state.", scope: SCOPE };
        }
        const epochKeys = reg.epochs.get(d.keyEpoch);
        if (!epochKeys) {
          return { result: "UNKNOWN", reason: "Missing registry epoch for document revision.", scope: SCOPE };
        }
        const regSnap = step.registryRefAtAction ? reg.byRef.get(step.registryRefAtAction) : undefined;
        if (!regSnap) {
          return { result: "UNKNOWN", reason: "Missing authenticated registry snapshot at revision.", scope: SCOPE };
        }
        if (regSnap.status !== "active" || !epochSafe(regSnap) ||
            regSnap.keyEpoch !== d.keyEpoch || regSnap.documentPublicKey !== epochKeys.docKey ||
            !step.signers.includes(regSnap.transactionKeyHash)) {
          return { result: "INVALID", reason: "Document revision registry epoch or wallet authorization mismatch.", scope: SCOPE };
        }
        const expectedDigest = computeHeaderDigest(
          input.networkMagic,
          input.deploymentId,
          d,
          "revise",
          hex(prevDoc.datum.headerDigest, 32),
        ).toString("hex");
        if (expectedDigest !== d.headerDigest) {
          return { result: "INVALID", reason: `Document header digest mismatch at revision ${d.revision.toString()}.`, scope: SCOPE };
        }
        const sig = checkEd25519(hex(expectedDigest, 32), step.action.signature, epochKeys.docKey);
        if (sig === "unavailable") return { result: "UNKNOWN", reason: "Ed25519 verification unavailable.", scope: SCOPE };
        if (sig === "invalid") return { result: "INVALID", reason: `Forged issuer signature at revision ${d.revision.toString()}.`, scope: SCOPE };
        latestActiveRevision = d.revision;
      } else if (step.action.action === "revoke") {
        if (
          d.status !== "revoked" ||
          d.revision !== prevDoc.datum.revision ||
          d.commitment !== prevDoc.datum.commitment ||
          d.headerDigest !== prevDoc.datum.headerDigest ||
          d.previousHeaderDigest !== prevDoc.datum.previousHeaderDigest ||
          d.keyEpoch !== prevDoc.datum.keyEpoch
        ) {
          return { result: "INVALID", reason: "Document revocation mutated immutable fields.", scope: SCOPE };
        }
        const revocationRegistry = step.registryRefAtAction ? reg.byRef.get(step.registryRefAtAction) : undefined;
        if (!revocationRegistry) {
          return { result: "UNKNOWN", reason: "Missing authenticated registry snapshot at revocation.", scope: SCOPE };
        }
        if (step.action.branch === "governance") {
          if (!step.signers.includes(input.governanceKeyHash)) {
            return { result: "INVALID", reason: "Governance revocation missing governance signature.", scope: SCOPE };
          }
        } else if (revocationRegistry.status !== "active" ||
                   !epochSafe(revocationRegistry) ||
                   !step.signers.includes(revocationRegistry.transactionKeyHash)) {
          return { result: "INVALID", reason: "Issuer revocation unauthorized or registry suspended/compromised.", scope: SCOPE };
        }
        revokedBy = step.action.branch;
      } else {
        return { result: "INVALID", reason: "Unexpected issuance action in continuing document lineage.", scope: SCOPE };
      }
    }

    if (d.revision === input.targetRevision && d.status === "active") {
      targetDatum = d;
    }
    prevDoc = step;
  }

  if (!targetDatum) {
    return { result: "UNKNOWN", reason: `Target revision ${input.targetRevision.toString()} not found in lineage.`, scope: SCOPE };
  }

  if (input.localDocument) {
    const computed = commitment(
      input.localDocument.pdf,
      input.localDocument.canonicalMetadata,
      input.localDocument.opening,
    ).digest.toString("hex");
    if (computed !== targetDatum.commitment) {
      return {
        result: "INVALID",
        reason: "Local PDF, metadata or opening does not match the anchored commitment.",
        scope: SCOPE,
      };
    }
  }

  const isCompromised = reg.compromisedEpochs.has(targetDatum.keyEpoch);
  const revisionStatus: "current" | "superseded" =
    input.targetRevision < latestActiveRevision ? "superseded" : "current";
  const currentRef = prevDoc!.ref;

  if (isCompromised) {
    return {
      result: "COMPROMISED",
      reason: revokedBy
        ? `Historical signature is cryptographically valid, but key epoch ${targetDatum.keyEpoch.toString()} is marked compromised and the document is revoked (${revokedBy}).`
        : `Historical signature is cryptographically valid, but key epoch ${targetDatum.keyEpoch.toString()} is marked compromised.`,
      revisionStatus,
      registryStatus: reg.current.status,
      keyStatus: "compromised",
      historicalSignatureValid: true,
      ...(revokedBy ? { revokedBy } : {}),
      currentRef,
      currentRevision: latestActiveRevision.toString(),
      scope: SCOPE,
    };
  }

  if (revokedBy) {
    return {
      result: "REVOKED",
      reason: `Document was terminally revoked via the ${revokedBy} branch; historical signature remains cryptographically valid.`,
      revisionStatus,
      registryStatus: reg.current.status,
      keyStatus: "trusted",
      historicalSignatureValid: true,
      revokedBy,
      currentRef,
      currentRevision: latestActiveRevision.toString(),
      scope: SCOPE,
    };
  }

  const statusNote =
    reg.current.status === "active"
      ? ""
      : ` Note: issuer registry is currently ${reg.current.status}.`;
  return {
    result: "VALID",
    reason: !input.localDocument ? "Historical authorization verified; no local PDF or opening was supplied for content verification." + statusNote :
      revisionStatus === "superseded"
        ? `The local PDF matches a historically authorized, superseded revision.${statusNote}`
        : `The local PDF matches the current revision authorized by the PassageProof demo registry.${statusNote}`,
    revisionStatus,
    registryStatus: reg.current.status,
    keyStatus: "trusted",
    historicalSignatureValid: true,
    currentRef,
    currentRevision: latestActiveRevision.toString(),
    scope: SCOPE,
  };
}
