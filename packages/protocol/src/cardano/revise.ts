import { blake2b, HexBlob } from "@meshsdk/core-cst";
import { getUtxoMinLovelace } from "@meshsdk/transaction";
import { hex } from "../encoding.js";
import { verifyDigest } from "../signature.js";
import { decodeDocumentDatum, decodeRegistryDatum, encodeRedeemer } from "../state-codec.js";
import { buildUnsignedRevisionSpend, checkedInput, OWNER_REVIEW_VALIDITY_SLOTS, REVISION_OWNER_REVIEW_VALIDITY_SLOTS, quoteRevisionSpend } from "./bootstrap.js";
import { applyDocumentScripts } from "./issue.js";
import { type AssetOutput, type ChainOutput, type Snapshot, type TxRef } from "./preprod.js";
import { prepareSuccessor } from "./revision-state.js";
import { firstIssue } from "./verify-first-issue.js";

const issueDigest = "26be98e67452376adcd7ce29ee945de2016216cb8d8958d90c1597850d4f4573";
export const revisionInputs = {
  previous: `${firstIssue.issuanceTransactionId}#0`,
  fee: `${firstIssue.issuanceTransactionId}#1`,
  collateral: `${firstIssue.bootstrapSeed.txHash}#0`,
  registry: `${firstIssue.bootstrapTransactionId}#0`,
};
export type RevisionRequest = {
  chain: Snapshot; blueprint: Uint8Array; document: AssetOutput; registry: AssetOutput;
  feeInput: ChainOutput; collateral: ChainOutput;
};
function check(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new Error(reason);
}
const ref = (value: TxRef) => `${value.txHash}#${value.outputIndex}`;

export function prepareRevision2(input: RevisionRequest, commitment: string, now = Date.now()) {
  const { chain, registry, document, feeInput, collateral } = input;
  const age = now / 1000 - chain.tip.time;
  check(age >= -15 && age <= 120 && chain.tip.time === 1655683200 + chain.tip.slot, "Stale or inconsistent Preprod snapshot");
  check(ref(document.ref) === revisionInputs.previous && ref(registry.ref) === revisionInputs.registry &&
    ref(feeInput.ref) === revisionInputs.fee && ref(collateral.ref) === revisionInputs.collateral, "Unexpected pilot revision input");
  const scripts = applyDocumentScripts(input.blueprint, firstIssue, { txHash: firstIssue.bootstrapTransactionId, outputIndex: 1 });
  const states = [
    { row: registry, address: scripts.bootstrap.registry.address, policy: scripts.bootstrap.mint.hash, name: scripts.bootstrap.assetName },
    { row: document, address: scripts.state.address, policy: scripts.mint.hash, name: scripts.name },
  ];
  for (const { row, address, policy, name } of states) {
    const token = row.assets[0] as Record<string, unknown> | undefined;
    check(!row.spent && row.height > 0 && row.height <= chain.tip.height - 3 && row.lovelace > 0n && row.hasDatum &&
      !row.hasReferenceScript && row.address === address && row.assets.length === 1 && token?.policy_id === policy &&
      token.asset_name === name && token.quantity === "1" && blake2b.hash(HexBlob(row.inlineDatum), 32) === row.datumHash,
    "Spent, shallow or counterfeit revision input");
  }
  check(registry.datumHash === firstIssue.registryDatumHash, "Wrong registry datum");
  check(document.datumHash === "f744a2127995110f70e0a769cfcd9c959c36a55d5aedaad9db5f4883d627d0bd" &&
    document.lovelace === 2_366_190n, "Current document differs from the authenticated revision-1 output");
  const issuer = decodeRegistryDatum(Buffer.from(registry.inlineDatum, "hex"));
  check(issuer.status === "active" && issuer.keyEpoch === 0n && issuer.registryRevision === 0n && issuer.unsafeThroughEpoch === null &&
    issuer.deploymentId === firstIssue.deploymentId && issuer.registryPolicy === scripts.bootstrap.mint.hash &&
    issuer.registryName === scripts.bootstrap.assetName, "Issuer is not authorized under the pinned pilot");
  const prior = decodeDocumentDatum(Buffer.from(document.inlineDatum, "hex"));
  check(prior.revision === 1n && prior.keyEpoch === issuer.keyEpoch && prior.headerDigest === issueDigest &&
    prior.previousHeaderDigest === "00".repeat(32) && prior.deploymentId === issuer.deploymentId &&
    prior.registryPolicy === issuer.registryPolicy && prior.registryName === issuer.registryName &&
    prior.documentPolicy === scripts.mint.hash && prior.documentName === scripts.name,
  "Wrong revision-1 document datum");
  checkedInput(feeInput, chain, [issuer.transactionKeyHash]);
  checkedInput(collateral, chain, [firstIssue.governancePaymentKeyHash]);
  check(issuer.transactionKeyHash !== firstIssue.governancePaymentKeyHash, "Expected distinct signers");
  const successor = prepareSuccessor(prior, commitment, issuer.keyEpoch);
  const unit = prior.documentPolicy + prior.documentName;
  const minimum = getUtxoMinLovelace({ address: document.address, amount: [
    { unit: "lovelace", quantity: document.lovelace.toString() }, { unit, quantity: "1" },
  ], plutusData: successor.datum }, chain.parameters.coinsPerByte);
  return { ...successor, script: scripts.state, unit,
    deposit: minimum > document.lovelace ? minimum : document.lovelace,
    registryUnit: issuer.registryPolicy + issuer.registryName, documentKey: issuer.documentPublicKey,
    signers: [issuer.transactionKeyHash, firstIssue.governancePaymentKeyHash].sort() };
}

function spendContext(input: RevisionRequest, plan: ReturnType<typeof prepareRevision2>, signature: string, slots: number) {
  check([600, OWNER_REVIEW_VALIDITY_SLOTS, REVISION_OWNER_REVIEW_VALIDITY_SLOTS].includes(slots), "Unsupported revision validity window");
  const startSlot = input.chain.tip.slot;
  const expirySlotExclusive = startSlot + slots;
  return {
    input: { chain: input.chain, seed: input.feeInput, collateral: input.collateral },
    state: plan.script, unit: plan.unit, datum: plan.datum, minimum: plan.deposit, requiredSigners: plan.signers,
    spend: { output: input.document, datum: input.document.inlineDatum },
    reference: { output: input.registry, datum: input.registry.inlineDatum, unit: plan.registryUnit },
    redeemer: encodeRedeemer("document_state", { action: "revise", signature }).toString("hex"),
    validity: { startSlot, expirySlotExclusive },
  };
}

export function quoteRevision2(input: RevisionRequest, plan: ReturnType<typeof prepareRevision2>) {
  return quoteRevisionSpend(spendContext(input, plan, "00".repeat(64), REVISION_OWNER_REVIEW_VALIDITY_SLOTS));
}

export async function buildUnsignedRevision2(input: RevisionRequest, commitment: string, signature: string, slots = 600) {
  const plan = prepareRevision2(input, commitment);
  check(verifyDigest(hex(plan.headerDigest, 32), hex(signature, 64), hex(plan.documentKey, 32)) === "valid",
    "A valid detached issuer-document revision signature is required");
  const context = spendContext(input, plan, signature, slots);
  const tx = await buildUnsignedRevisionSpend(context);
  check(Date.now() / 1000 < 1655683200 + context.validity.expirySlotExclusive, "Revision candidate expired during evaluation");
  return { ...tx, headerDigest: plan.headerDigest, parameterHash: input.chain.parametersSha256 };
}
