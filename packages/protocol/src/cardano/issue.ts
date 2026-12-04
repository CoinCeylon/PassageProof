import { blake2b, HexBlob } from "@meshsdk/core-cst";
import { getUtxoMinLovelace } from "@meshsdk/transaction";
import { assetName, header, hex } from "../encoding.js";
import { constr } from "../plutus-data.js";
import { verifyDigest } from "../signature.js";
import { decodeRegistryDatum, encodeDocumentDatum, encodeRedeemer } from "../state-codec.js";
import { applyBootstrapScripts, buildUnsignedMint, checkedInput, OWNER_REVIEW_VALIDITY_SLOTS, pinnedPilotScripts } from "./bootstrap.js";
import { parseRef, type ChainOutput, type Snapshot, type TxRef } from "./preprod.js";

/** The confirmed bootstrap trust root must be supplied independently of a document bundle. */
export type PilotIssueRequest = {
  chain: Snapshot;
  blueprint: Uint8Array;
  root: { bootstrapTransactionId: string; bootstrapSeed: TxRef; registryDatumHash: string;
    deploymentId: string; governancePaymentKeyHash: string };
  registry: ChainOutput & { inlineDatum: string };
  seed: ChainOutput;
  collateral: ChainOutput;
  commitment: string;
};

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function refKey(ref: TxRef): string { return `${ref.txHash}#${ref.outputIndex}`; }

export function applyDocumentScripts(blueprint: Uint8Array,
  root: Pick<PilotIssueRequest["root"], "bootstrapSeed" | "deploymentId" | "governancePaymentKeyHash">, seed: TxRef) {
  parseRef(refKey(seed));
  const bootstrap = applyBootstrapScripts(blueprint, root.bootstrapSeed, root.deploymentId, root.governancePaymentKeyHash);
  const apply = pinnedPilotScripts(blueprint);
  const registryAsset = constr(0, hex(bootstrap.mint.hash, 28), hex(bootstrap.assetName, 32));
  const common = [registryAsset, hex(bootstrap.registry.hash, 28), hex(root.deploymentId, 32), 1n];
  const state = apply("document_state.document_state.spend", [...common, hex(root.governancePaymentKeyHash, 28)]);
  const mint = apply("document_mint.document_mint.mint", [
    constr(0, hex(seed.txHash, 32), BigInt(seed.outputIndex)), hex(state.hash, 28), ...common,
  ]);
  return { bootstrap, state, mint, name: assetName("document", seed.txHash, String(seed.outputIndex)).digest.toString("hex") };
}

export function prepareIssueHeader(input: PilotIssueRequest) {
  const { root, registry, seed, collateral, chain } = input;
  hex(root.bootstrapTransactionId, 32);
  check(refKey(registry.ref) === `${root.bootstrapTransactionId}#0`, "Registry reference is outside the immutable pilot bootstrap");
  check(!registry.spent && registry.height > 0 && registry.height <= chain.tip.height - 3 && registry.lovelace > 0n &&
    registry.hasDatum && !registry.hasReferenceScript, "Registry reference is unavailable or lacks three blocks of depth");
  check(new Set([registry.ref, seed.ref, collateral.ref, root.bootstrapSeed].map(refKey)).size === 4,
    "Registry, bootstrap seed, issue seed and collateral must be distinct");
  const scripts = applyDocumentScripts(input.blueprint, root, seed.ref);
  const registryUnit = scripts.bootstrap.mint.hash + scripts.bootstrap.assetName;
  const [asset] = registry.assets as { policy_id?: unknown; asset_name?: unknown; quantity?: unknown }[];
  check(registry.address === scripts.bootstrap.registry.address && registry.assets.length === 1 &&
    asset?.policy_id === scripts.bootstrap.mint.hash && asset.asset_name === scripts.bootstrap.assetName && asset.quantity === "1",
  "Registry address or singleton NFT mismatch");
  const datumBytes = hex(registry.inlineDatum, registry.inlineDatum.length / 2);
  check(blake2b.hash(HexBlob(datumBytes.toString("hex")), 32) === root.registryDatumHash,
    "Registry datum does not match the confirmed bootstrap bytes");
  const registryDatum = decodeRegistryDatum(datumBytes);
  check(registryDatum.deploymentId === root.deploymentId && registryDatum.registryPolicy === scripts.bootstrap.mint.hash &&
    registryDatum.registryName === scripts.bootstrap.assetName && registryDatum.registryRevision === 0n &&
    registryDatum.keyEpoch === 0n && registryDatum.status === "active" && registryDatum.unsafeThroughEpoch === null,
  "Registry datum does not authorize this pilot issue");
  const issuer = registryDatum.transactionKeyHash;
  const governance = root.governancePaymentKeyHash;
  check(issuer !== governance, "Issuer and governance credentials must be distinct");
  checkedInput(seed, chain, [issuer]);
  // The dedicated governance output is reserved for collateral. Its owner must witness the transaction.
  checkedInput(collateral, chain, [governance]);
  const headerFields = {
    schemaVersion: "1", networkMagic: "1", deploymentId: root.deploymentId,
    registryPolicy: scripts.bootstrap.mint.hash, registryName: scripts.bootstrap.assetName,
    documentPolicy: scripts.mint.hash, documentName: scripts.name, action: "issue", revision: "1",
    previousHeaderDigest: "00".repeat(32), commitment: input.commitment, keyEpoch: "0",
  };
  const encoded = header(Buffer.from(JSON.stringify(headerFields)), headerFields);
  const headerDigest = encoded.digest.toString("hex");
  const datum = encodeDocumentDatum({
    schemaVersion: 1n, deploymentId: root.deploymentId, registryPolicy: headerFields.registryPolicy,
    registryName: headerFields.registryName, documentPolicy: headerFields.documentPolicy, documentName: scripts.name,
    revision: 1n, commitment: input.commitment, previousHeaderDigest: headerFields.previousHeaderDigest,
    headerDigest, keyEpoch: 0n, status: "active",
  }).toString("hex");
  return { scripts, headerFields, headerDigest, headerBytes: encoded.bytes.toString("hex"), datum,
    documentPublicKey: registryDatum.documentPublicKey, registryUnit, requiredSigners: [issuer, governance].sort() };
}

/** Build and locally evaluate after a separately authorized detached document signature exists. */
export async function buildUnsignedIssue(input: PilotIssueRequest, detachedSignature: string,
  options: { validitySlots?: number } = {}) {
  const validitySlots = options.validitySlots ?? 600;
  check(validitySlots === 600 || validitySlots === OWNER_REVIEW_VALIDITY_SLOTS,
    "Unsupported Preprod issue validity window");
  const plan = prepareIssueHeader(input);
  check(verifyDigest(hex(plan.headerDigest, 32), hex(detachedSignature, 64), hex(plan.documentPublicKey, 32)) === "valid",
    "Invalid detached issue header signature");
  const redeemer = encodeRedeemer("document_mint", { action: "issue", signature: detachedSignature }).toString("hex");
  const unit = plan.scripts.mint.hash + plan.scripts.name;
  const minimum = getUtxoMinLovelace({ address: plan.scripts.state.address,
    amount: [{ unit: "lovelace", quantity: "0" }, { unit, quantity: "1" }], plutusData: plan.datum },
  input.chain.parameters.coinsPerByte);
  const { stateLovelace: documentLovelace, ...result } = await buildUnsignedMint({
    input, mint: plan.scripts.mint, state: plan.scripts.state, datum: plan.datum, redeemer, unit, minimum,
    requiredSigners: plan.requiredSigners, reference: { output: input.registry, datum: input.registry.inlineDatum, unit: plan.registryUnit },
    validity: { startSlot: input.chain.tip.slot, expirySlotExclusive: input.chain.tip.slot + validitySlots },
  });
  return { ...result, documentLovelace, documentAddress: plan.scripts.state.address,
    documentPolicy: plan.scripts.mint.hash, documentName: plan.scripts.name, datumCbor: plan.datum,
    requiredSigners: plan.requiredSigners, headerDigest: plan.headerDigest,
    registryReference: input.registry.ref, parametersSha256: input.chain.parametersSha256 };
}
