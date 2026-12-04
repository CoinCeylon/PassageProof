import {
  applyParamsToScript, AssetId, blake2b, CredentialType, deserializeAddress, deserializeTx,
  HexBlob, normalizePlutusScript, OfflineEvaluatorScalus, PlutusV3Script,
  RedeemerTag, resolvePlutusScriptAddress, resolvePlutusScriptHash, Transaction, TransactionBody,
} from "@meshsdk/core-cst";
import { getUtxoMinLovelace, MeshTxBuilder } from "@meshsdk/transaction";
import { assetName, enrollment, hex, sha256 } from "../encoding.js";
import { constr, encodeData, type PlutusData } from "../plutus-data.js";
import { encodeRedeemer, encodeRegistryDatum } from "../state-codec.js";
import { verifyDigest } from "../signature.js";
import { parseRef, type ChainOutput, type Execution, type PreprodParameters, type Snapshot, type TxRef } from "./preprod.js";

const BLUEPRINT_SHA256 = "ba7893d056d40bf5718e4326d261af771669bc0dd1ce7b57709ec79cbc803cda";
const SIGNING_SIZE_RESERVE = 220; // Two Shelley vkey witnesses plus CBOR framing.
const REVISION_SIGNING_SIZE_RESERVE = 320; // Extra headroom for the separately reviewed revision spend.
const PRICE_SCALE = 10n ** 12n;
const TESTNET = 0;
const DEFAULT_VALIDITY_SLOTS = 600;
export const OWNER_REVIEW_VALIDITY_SLOTS = 3600;
export const REVISION_OWNER_REVIEW_VALIDITY_SLOTS = 7200;

type Applied = { single: string; mesh: string; hash: string; address: string };
export type BootstrapParameters = {
  deploymentId: string; governancePaymentKeyHash: string; issuerPaymentKeyHash: string;
  issuerPublicKey: string; enrollmentProof: string;
};
export type BootstrapRequest = {
  chain: Snapshot; seed: ChainOutput; collateral: ChainOutput;
  settings: BootstrapParameters; blueprint: Uint8Array; validitySlots?: number;
};
export type BootstrapScripts = { registry: Applied; mint: Applied; assetName: string };
type MintContext = {
  input: { chain: Snapshot; seed: ChainOutput; collateral: ChainOutput };
  mint: Applied; state: Applied; requiredSigners: string[]; datum: string; redeemer: string;
  unit: string; minimum: bigint; validity: { startSlot: number; expirySlotExclusive: number };
  reference?: { output: ChainOutput; datum: string; unit: string };
};
type SpendContext = Omit<MintContext, "mint"> & {
  spend: { output: ChainOutput; datum: string };
};
type PilotContext = MintContext | SpendContext;
type MeshUtxo = Parameters<OfflineEvaluatorScalus["evaluateTx"]>[1];
type Amount = { unit: string; quantity: string };

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function digest(bytes: Uint8Array): string { return sha256(bytes).toString("hex"); }
function refKey(ref: TxRef): string { return `${ref.txHash}#${ref.outputIndex}`; }
function money(value: bigint): Amount { return { unit: "lovelace", quantity: value.toString() }; }
function ceil(numerator: bigint, denominator: bigint) { return (numerator + denominator - 1n) / denominator; }
function rationalPrice(price: number): bigint {
  const exact = price.toFixed(12);
  check(Number(exact) === price && price > 0 && price < 1000, "Unsupported execution price precision");
  return BigInt(exact.replace(".", ""));
}

export function pinnedPilotScripts(blueprint: Uint8Array) {
  check(digest(blueprint) === BLUEPRINT_SHA256, "Unpinned bootstrap blueprint");
  const parsed = JSON.parse(Buffer.from(blueprint).toString("utf8")) as
    { preamble: { plutusVersion: string }; validators: { title: string; compiledCode: string }[] };
  check(parsed.preamble.plutusVersion === "v3", "Expected Plutus V3");
  return (title: string, parameters: PlutusData[]): Applied => {
    const template = parsed.validators.find(v => v.title === title);
    check(template, "Pilot template unavailable");
    const mesh = applyParamsToScript(template.compiledCode, parameters.map(v => encodeData(v).toString("hex")), "CBOR");
    const single = normalizePlutusScript(mesh, "SingleCBOR");
    const hash = new PlutusV3Script(HexBlob(single)).hash().toString();
    const independent = blake2b.hash(HexBlob("03" + single), 28);
    const address = resolvePlutusScriptAddress({ code: mesh, version: "V3" }, TESTNET);
    check(hash === independent && hash === resolvePlutusScriptHash(address), "Applied script hash disagreement");
    return { single, mesh, hash, address };
  };
}

export function applyBootstrapScripts(blueprint: Uint8Array, seed: TxRef,
  deploymentId: string, governancePaymentKeyHash: string): BootstrapScripts {
  parseRef(refKey(seed));
  const apply = pinnedPilotScripts(blueprint);
  const root = [hex(deploymentId, 32), 1n, hex(governancePaymentKeyHash, 28)];
  const registry = apply("registry_state.registry_state.spend", root);
  const outputReference = constr(0, hex(seed.txHash, 32), BigInt(seed.outputIndex));
  const mint = apply("registry_bootstrap.registry_bootstrap.mint", [outputReference, hex(registry.hash, 28), ...root]);
  return { registry, mint, assetName: assetName("registry", seed.txHash, String(seed.outputIndex)).digest.toString("hex") };
}

export function enrollmentDigest(
  scripts: BootstrapScripts, settings: Omit<BootstrapParameters, "enrollmentProof">,
): Buffer {
  return enrollment(Buffer.from(JSON.stringify({
    networkMagic: "1", deploymentId: settings.deploymentId,
    registryPolicy: scripts.mint.hash, registryName: scripts.assetName, newEpoch: "0",
    newTransactionKeyHash: settings.issuerPaymentKeyHash, newDocumentPublicKey: settings.issuerPublicKey,
  })), { networkMagic: "1", deploymentId: settings.deploymentId }).digest;
}

export function checkedInput(input: ChainOutput, snapshot: Snapshot, assumeSigners: string[]): void {
  parseRef(refKey(input.ref));
  check(!input.spent && input.height > 0 && input.height <= snapshot.tip.height - 3, "Input is spent or lacks three blocks of depth");
  check(input.assets.length === 0 && !input.hasDatum && !input.hasReferenceScript && input.lovelace > 0n,
    "Seed and collateral must be plain lovelace outputs");
  const address = deserializeAddress(input.address);
  const cred = address.asEnterprise()?.getPaymentCredential() ?? address.asBase()?.getPaymentCredential();
  check(address.getNetworkId() === TESTNET && cred?.type === CredentialType.KeyHash &&
    assumeSigners.includes(cred.hash.toString()) && address.toBech32() === input.address,
  "Input is not a testnet key output owned by an approved signer");
}

export function validateFundingInputs(settings: BootstrapParameters, chain: Snapshot,
  seed: ChainOutput, collateral: ChainOutput): string[] {
  const requiredSigners = [settings.governancePaymentKeyHash, settings.issuerPaymentKeyHash].sort();
  check(requiredSigners[0] !== requiredSigners[1], "Governance and issuer signer must be different");
  requiredSigners.forEach(s => hex(s, 28));
  check(refKey(seed.ref) !== refKey(collateral.ref), "Seed and collateral must be distinct UTxOs");
  checkedInput(seed, chain, requiredSigners);
  checkedInput(collateral, chain, requiredSigners);
  return requiredSigners;
}

function prepare(input: BootstrapRequest) {
  const { chain, settings, seed, collateral } = input;
  const validitySlots = input.validitySlots ?? DEFAULT_VALIDITY_SLOTS;
  check(validitySlots === DEFAULT_VALIDITY_SLOTS || validitySlots === OWNER_REVIEW_VALIDITY_SLOTS,
    "Unsupported Preprod bootstrap validity window");
  const validity = { startSlot: chain.tip.slot, expirySlotExclusive: chain.tip.slot + validitySlots };
  const requiredSigners = validateFundingInputs(settings, chain, seed, collateral);
  const scripts = applyBootstrapScripts(input.blueprint, seed.ref, settings.deploymentId, settings.governancePaymentKeyHash);
  const proof = hex(settings.enrollmentProof, 64);
  const expectedDigest = enrollmentDigest(scripts, settings);
  check(verifyDigest(expectedDigest, proof, hex(settings.issuerPublicKey, 32)) === "valid", "Invalid enrollment possession proof");
  const datum = encodeRegistryDatum({
    schemaVersion: 1n, deploymentId: settings.deploymentId,
    registryPolicy: scripts.mint.hash, registryName: scripts.assetName, registryRevision: 0n, keyEpoch: 0n,
    documentPublicKey: settings.issuerPublicKey, transactionKeyHash: settings.issuerPaymentKeyHash,
    status: "active", unsafeThroughEpoch: null,
  }).toString("hex");
  const redeemer = encodeRedeemer("registry_bootstrap", { action: "bootstrap", newKeyProof: settings.enrollmentProof }).toString("hex");
  const unit = scripts.mint.hash + scripts.assetName;
  const nft = { unit, quantity: "1" };
  const minimum = getUtxoMinLovelace({ address: scripts.registry.address, amount: [money(0n), nft], plutusData: datum }, chain.parameters.coinsPerByte);
  return { input, scripts, mint: scripts.mint, state: scripts.registry, requiredSigners, datum, redeemer, unit, minimum, validity,
    expectedDigest: expectedDigest.toString("hex") };
}

function serialize(ctx: PilotContext, fee: bigint, budget: Execution): string {
  const { chain, seed, collateral } = ctx.input;
  const { parameters: p } = chain;
  const change = seed.lovelace - fee - ctx.minimum + ("spend" in ctx ? ctx.spend.output.lovelace : 0n);
  const totalCollateral = ceil(fee * BigInt(p.collateralPercent), 100n);
  const collateralReturn = collateral.lovelace - totalCollateral;
  check(change >= getUtxoMinLovelace({ address: seed.address, amount: [money(change)] }, p.coinsPerByte),
    "Seed has insufficient lovelace for state, fee and change");
  check(p.maxCollateralInputs >= 1 && collateralReturn >= getUtxoMinLovelace(
    { address: collateral.address, amount: [money(collateralReturn)] }, p.coinsPerByte),
  "Collateral cannot cover the fee and a minimum-ADA return");

  const tx = new MeshTxBuilder({ params: {
    minFeeA: p.feePerByte, minFeeB: p.feeFixed, coinsPerUtxoSize: p.coinsPerByte,
    maxTxSize: p.maxTxSize, maxTxExMem: String(p.maxMemory), maxTxExSteps: String(p.maxSteps),
    maxValSize: p.maxValueSize, priceMem: p.memoryPrice, priceStep: p.stepsPrice,
    collateralPercent: p.collateralPercent, maxCollateralInputs: p.maxCollateralInputs,
    minFeeRefScriptCostPerByte: p.refScriptPrice,
  } });
  tx.setNetwork("preprod").setCostModels(p.costModels);
  const addFeeInput = () => tx.txIn(seed.ref.txHash, seed.ref.outputIndex, [money(seed.lovelace)], seed.address, 0);
  if ("spend" in ctx) {
    const { output } = ctx.spend;
    // Mesh completeSync preserves insertion order when assigning the spend pointer.
    const scriptFirst = output.ref.txHash < seed.ref.txHash ||
      (output.ref.txHash === seed.ref.txHash && output.ref.outputIndex < seed.ref.outputIndex);
    if (!scriptFirst) addFeeInput();
    tx.spendingPlutusScriptV3().txIn(output.ref.txHash, output.ref.outputIndex,
      [money(output.lovelace), { unit: ctx.unit, quantity: "1" }], output.address, 0)
      .txInInlineDatumPresent().txInScript(ctx.state.mesh).txInRedeemerValue(ctx.redeemer, "CBOR", budget);
    if (scriptFirst) addFeeInput();
  } else {
    addFeeInput();
  }
  tx.txInCollateral(collateral.ref.txHash, collateral.ref.outputIndex, [money(collateral.lovelace)], collateral.address)
    .setTotalCollateral(String(totalCollateral)).setCollateralReturnAddress(collateral.address)
    .changeAddress(seed.address).setFee(String(fee))
    .invalidBefore(ctx.validity.startSlot).invalidHereafter(ctx.validity.expirySlotExclusive)
    .txOut(ctx.state.address, [money(ctx.minimum), { unit: ctx.unit, quantity: "1" }]).txOutInlineDatumValue(ctx.datum, "CBOR")
    .txOut(seed.address, [money(change)]);
  if ("mint" in ctx) {
    tx.mintPlutusScriptV3().mint("1", ctx.mint.hash, ctx.unit.slice(56))
      .mintingScript(ctx.mint.mesh).mintRedeemerValue(ctx.redeemer, "CBOR", budget);
  }
  if (ctx.reference) tx.readOnlyTxInReference(ctx.reference.output.ref.txHash, ctx.reference.output.ref.outputIndex);
  ctx.requiredSigners.forEach(hash => tx.requiredSignerHash(hash));
  const serialized = deserializeTx(tx.completeSync());
  const aux = serialized.auxiliaryData()?.toCore();
  check(!aux?.blob?.size && !aux?.scripts?.length, "SDK introduced unexpected auxiliary content");
  const { auxiliaryDataHash: _omitted, ...core } = serialized.body().toCore();
  // Mesh emits an empty auxiliary envelope by default. Keep it out of the unsigned artifact.
  const body = TransactionBody.fromCore(core);
  body.setNetworkId(TESTNET);
  return new Transaction(body, serialized.witnessSet()).toCbor();
}

function signingReserve(ctx: PilotContext): number {
  return "spend" in ctx ? REVISION_SIGNING_SIZE_RESERVE : SIGNING_SIZE_RESERVE;
}

function minimumFee(cbor: string, p: PreprodParameters, budget: Execution, reserveBytes: number): bigint {
  const executionFee = ceil(rationalPrice(p.memoryPrice) * BigInt(budget.mem) +
    rationalPrice(p.stepsPrice) * BigInt(budget.steps), PRICE_SCALE);
  return BigInt(p.feeFixed) + BigInt(p.feePerByte) * BigInt(cbor.length / 2 + reserveBytes) + executionFee;
}

function inspect(ctx: PilotContext, cbor: string, fee: bigint, budget: Execution) {
  const { seed, collateral, chain } = ctx.input;
  const tx = deserializeTx(cbor);
  const body = tx.body();
  const witnesses = tx.witnessSet();
  const spend = "spend" in ctx ? ctx.spend.output : undefined;
  const expectedInputs = [refKey(seed.ref), ...(spend ? [refKey(spend.ref)] : [])];
  const refs = (inputs: ReturnType<typeof body.inputs> | undefined) => inputs?.values().map(
    i => `${i.transactionId()}#${i.index()}`) ?? [];
  check(tx.isValid(), "Mint transaction has an invalid script flag");
  check(!tx.auxiliaryData() && !body.auxiliaryDataHash(), "Mint transaction must carry no metadata");
  check((witnesses.vkeys()?.values().length ?? 0) === 0 && (witnesses.bootstraps()?.values().length ?? 0) === 0,
    "Mint transaction must carry no payment signatures");
  check(JSON.stringify(refs(body.inputs()).sort()) === JSON.stringify(expectedInputs.sort()) &&
    JSON.stringify(refs(body.collateral())) === JSON.stringify([refKey(collateral.ref)]) &&
    JSON.stringify(refs(body.referenceInputs())) === JSON.stringify(ctx.reference ? [refKey(ctx.reference.output.ref)] : []),
  "Unexpected mint transaction inputs");
  check(body.networkId() === TESTNET &&
    body.validityStartInterval() === ctx.validity.startSlot && body.ttl() === ctx.validity.expirySlotExclusive &&
    !body.certs() && !body.withdrawals() && !body.votingProcedures() && !body.proposalProcedures() &&
    !body.donation() && !body.update(), "Unexpected transaction actions or validity");
  check(JSON.stringify(body.requiredSigners()?.values().map(h => h.toCore()).sort()) === JSON.stringify(ctx.requiredSigners),
    "Unexpected required signer set");
  const scripts = witnesses.plutusV3Scripts()?.values() ?? [];
  const expectedScript = "mint" in ctx ? ctx.mint : ctx.state;
  check(scripts.length === 1 && scripts[0]?.rawBytes() === expectedScript.single &&
    scripts[0]?.hash() === expectedScript.hash && !witnesses.plutusV1Scripts() && !witnesses.plutusV2Scripts() &&
    !witnesses.nativeScripts() && !witnesses.plutusData(), "Unexpected script/datum witnesses");
  const r = witnesses.redeemers()?.values() ?? [];
  const orderedInputs = body.inputs().values().slice().sort((a, b) =>
    a.transactionId().localeCompare(b.transactionId()) || Number(a.index()) - Number(b.index()));
  const spendIndex = spend ? orderedInputs.findIndex(input => `${input.transactionId()}#${input.index()}` === refKey(spend.ref)) : 0;
  check(r.length === 1 && r[0]?.tag() === (spend ? RedeemerTag.Spend : RedeemerTag.Mint) && r[0].index() === BigInt(spendIndex) &&
    r[0].data().toCbor() === ctx.redeemer && r[0].exUnits().mem() === BigInt(budget.mem) &&
    r[0].exUnits().steps() === BigInt(budget.steps) && body.scriptDataHash(), "Unexpected pilot redeemer");
  check(spend ? !body.mint() : body.mint()?.size === 1 && body.mint()?.get(AssetId(ctx.unit)) === 1n, "Unexpected minted assets");
  const outputs = body.outputs();
  const [state, change] = outputs;
  check(outputs.length === 2 && state && change && state.address().toBech32() === ctx.state.address &&
    state.amount().coin() === ctx.minimum && state.amount().multiasset()?.size === 1 &&
    state.amount().multiasset()?.get(AssetId(ctx.unit)) === 1n &&
    state.datum()?.asInlineData()?.toCbor() === ctx.datum && !state.scriptRef() &&
    change.address().toBech32() === seed.address && !change.amount().multiasset()?.size &&
    !change.datum() && !change.scriptRef() && change.amount().coin() + state.amount().coin() + fee === seed.lovelace + (spend?.lovelace ?? 0n),
  "Unexpected minted state or change output");
  const locked = ceil(fee * BigInt(chain.parameters.collateralPercent), 100n);
  const returned = body.collateralReturn();
  check(body.totalCollateral() === locked && returned?.address().toBech32() === collateral.address &&
    returned.amount().coin() + locked === collateral.lovelace && !returned.amount().multiasset()?.size &&
    !returned.datum() && !returned.scriptRef(), "Unexpected collateral return");
  check(outputs.every(output => output.amount().coin() >=
    (160n + BigInt(output.toCbor().length / 2)) * BigInt(chain.parameters.coinsPerByte)) &&
    returned.amount().coin() >= (160n + BigInt(returned.toCbor().length / 2)) * BigInt(chain.parameters.coinsPerByte) &&
    state.amount().toCbor().length / 2 <= chain.parameters.maxValueSize, "Output fails min ADA or value size checks");
  const estimatedSignedBytes = cbor.length / 2 + signingReserve(ctx);
  check(body.fee() === fee && fee >= minimumFee(cbor, chain.parameters, budget, signingReserve(ctx)) &&
    estimatedSignedBytes <= chain.parameters.maxTxSize, "Insufficient fee or transaction exceeds size limit");
  return { unsignedCborSha256: digest(Buffer.from(cbor, "hex")), bodyHash: body.hash().toString(),
    unsignedBytes: cbor.length / 2, estimatedSignedBytes, fee: fee.toString(),
    stateLovelace: ctx.minimum.toString(), changeLovelace: change.amount().coin().toString(), redeemerIndex: spendIndex,
    collateralLovelaceAtRisk: locked.toString(), collateralReturn: returned.amount().coin().toString() };
}

async function evaluateLocal(ctx: PilotContext, cbor: string): Promise<{ budget: Execution; index: number }> {
  const { seed, collateral, chain } = ctx.input;
  const unavailable = async (): Promise<never> => { throw new Error("Mint evaluator encountered an unresolved input"); };
  const local = new OfflineEvaluatorScalus({
    fetchAccountInfo: unavailable, fetchAddressUTxOs: unavailable, fetchAddressTxs: unavailable,
    fetchAssetAddresses: unavailable, fetchAssetMetadata: unavailable, fetchBlockInfo: unavailable,
    fetchCollectionAssets: unavailable, fetchProtocolParameters: unavailable, fetchCostModels: unavailable,
    fetchTxInfo: unavailable, fetchUTxOs: unavailable, fetchGovernanceProposal: unavailable, get: unavailable,
  }, "preprod", undefined, chain.parameters.costModels);
  const utxos: MeshUtxo = [seed, collateral].map(u => ({
    input: u.ref, output: { address: u.address, amount: [money(u.lovelace)] },
  }));
  const states = [...(ctx.reference ? [ctx.reference] : []), ...("spend" in ctx ? [{ ...ctx.spend, unit: ctx.unit }] : [])];
  for (const { output, datum, unit } of states) {
    utxos.push({ input: output.ref, output: { address: output.address,
      amount: [money(output.lovelace), { unit, quantity: "1" }], plutusData: datum } });
  }
  const results = await local.evaluateTx(cbor, utxos);
  check(results.length === 1 && results[0]?.tag === ("spend" in ctx ? "SPEND" : "MINT"), "Unexpected local execution result");
  return results[0];
}

export async function buildUnsignedBootstrap(input: BootstrapRequest) {
  const ctx = prepare(input);
  const { stateLovelace: registryLovelace, ...result } = await buildUnsignedMint(ctx);
  return { ...result, registryLovelace, registryAddress: ctx.scripts.registry.address,
    registryScriptHash: ctx.scripts.registry.hash, policyId: ctx.scripts.mint.hash, assetName: ctx.scripts.assetName,
    requiredSigners: ctx.requiredSigners, datumCbor: ctx.datum,
    enrollmentDigest: ctx.expectedDigest, parametersSha256: input.chain.parametersSha256 };
}

/** Internal mint transaction assembly. Callers authenticate inputs and the detached script signature first. */
export async function buildUnsignedMint(ctx: MintContext) {
  return buildUnsignedPilot(ctx);
}

export async function buildUnsignedRevisionSpend(ctx: SpendContext) {
  check(ctx.minimum >= ctx.spend.output.lovelace && ctx.reference, "Revision must preserve the deposit and reference the registry");
  const { startSlot, expirySlotExclusive } = ctx.validity;
  check(Number.isSafeInteger(startSlot) && Number.isSafeInteger(expirySlotExclusive) && startSlot >= 0 &&
    [DEFAULT_VALIDITY_SLOTS, OWNER_REVIEW_VALIDITY_SLOTS, REVISION_OWNER_REVIEW_VALIDITY_SLOTS].includes(expirySlotExclusive - startSlot),
  "Invalid revision transaction validity interval");
  const states = [ctx.spend.output, ctx.reference.output];
  check(states.every(state => !state.spent && state.height > 0 && state.height <= ctx.input.chain.tip.height - 3 &&
    state.hasDatum && !state.hasReferenceScript), "Revision requires confirmed unspent state inputs");
  return buildUnsignedPilot(ctx);
}

/** Internal unsigned registry assembly. Caller must independently authenticate the current NFT,
 * full registry history, and authorization before using this on live inputs. */
export async function buildUnsignedRegistrySpend(ctx: SpendContext) {
  check(!ctx.reference && ctx.minimum >= ctx.spend.output.lovelace, "Registry spend must preserve its deposit and not reference itself");
  const { startSlot, expirySlotExclusive } = ctx.validity;
  check(Number.isSafeInteger(startSlot) && Number.isSafeInteger(expirySlotExclusive) && startSlot >= 0 &&
    [DEFAULT_VALIDITY_SLOTS, OWNER_REVIEW_VALIDITY_SLOTS, REVISION_OWNER_REVIEW_VALIDITY_SLOTS].includes(expirySlotExclusive - startSlot),
  "Invalid registry transaction validity interval");
  const state = ctx.spend.output;
  check(!state.spent && state.height > 0 && state.height <= ctx.input.chain.tip.height - 3 &&
    state.hasDatum && !state.hasReferenceScript && state.address === ctx.state.address,
  "Registry requires a confirmed unspent state input");
  checkedInput(ctx.input.seed, ctx.input.chain, ctx.requiredSigners);
  checkedInput(ctx.input.collateral, ctx.input.chain, ctx.requiredSigners);
  check(new Set([refKey(state.ref), refKey(ctx.input.seed.ref), refKey(ctx.input.collateral.ref)]).size === 3,
    "Registry state, fee and collateral must differ");
  return buildUnsignedPilot(ctx);
}

// Size a review quote without producing a signable body or evaluating an invalid placeholder on Preprod.
export function quoteRevisionSpend(ctx: SpendContext) {
  const p = ctx.input.chain.parameters;
  const budget = { mem: p.maxMemory, steps: p.maxSteps };
  let fee = BigInt(p.feeFixed);
  for (let iteration = 0; iteration < 8; iteration++) {
    const cbor = serialize(ctx, fee, budget);
    const minimum = minimumFee(cbor, p, budget, signingReserve(ctx));
    if (fee >= minimum) {
      const decoded = inspect(ctx, cbor, fee, budget);
      return { feeCeilingLovelace: fee.toString(), taggedSignedBytes: decoded.unsignedBytes + 207,
        untaggedSignedBytes: decoded.unsignedBytes + 204, reserveBytes: signingReserve(ctx),
        stateLovelace: decoded.stateLovelace, changeAtQuotedFee: decoded.changeLovelace,
        collateralAtRiskAtQuotedFee: decoded.collateralLovelaceAtRisk,
        collateralReturnAtQuotedFee: decoded.collateralReturn, quotedBudget: budget };
    }
    fee = minimum;
  }
  throw new Error("Revision sizing quote did not stabilize");
}

async function buildUnsignedPilot(ctx: PilotContext) {
  const p = ctx.input.chain.parameters;
  let fee = BigInt(p.feeFixed);
  let budget = { mem: p.maxMemory, steps: p.maxSteps };
  for (let iteration = 0; iteration < 8; iteration++) {
    const cbor = serialize(ctx, fee, budget);
    const { budget: used, index } = await evaluateLocal(ctx, cbor);
    check(Number.isSafeInteger(used.mem) && used.mem > 0 && Number.isSafeInteger(used.steps) && used.steps > 0,
      "Invalid local execution units");
    const required = { mem: Math.ceil(used.mem * 1.1), steps: Math.ceil(used.steps * 1.1) };
    check(required.mem <= p.maxMemory && required.steps <= p.maxSteps, "Mint exceeds maximum execution budget");
    const nextFee = minimumFee(cbor, p, required, signingReserve(ctx));
    if (fee >= nextFee && budget.mem === required.mem && budget.steps === required.steps) {
      const decoded = inspect(ctx, cbor, fee, budget);
      check(index === decoded.redeemerIndex, "Local evaluator returned the wrong redeemer index");
      return { cbor, ...decoded, localExecution: used, budget, validity: ctx.validity };
    }
    fee = nextFee;
    budget = required;
  }
  throw new Error("Unsigned mint fee and budget did not stabilize");
}
