import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { blake2b, CredentialType, Ed25519KeyHashHex, EnterpriseAddress, HexBlob } from "@meshsdk/core-cst";
import { getUtxoMinLovelace } from "@meshsdk/transaction";
import { buildUnsignedMint } from "../src/cardano/bootstrap.js";
import { applyDocumentScripts, buildUnsignedIssue, prepareIssueHeader, type PilotIssueRequest } from "../src/cardano/issue.js";
import { parseProtocolParameters, type ChainOutput } from "../src/cardano/preprod.js";
import { decodeDocumentDatum, decodeRegistryDatum, encodeRedeemer, encodeRegistryDatum, type RegistryDatum } from "../src/state-codec.js";

const blueprint = readFileSync("evidence/p2.1/plutus-templates.json");
const artifacts = JSON.parse(readFileSync("evidence/p2.1/pilot-artifacts.json", "utf8"));
const vectors = JSON.parse(readFileSync("packages/protocol/test/fixtures/protocol-v1.json", "utf8"));
const issuer: string = vectors.enrollment.input.newTransactionKeyHash;
const identity = { deploymentId: "12".repeat(32), governancePaymentKeyHash: "41".repeat(28), bootstrapTransactionId: "ab".repeat(32),
  bootstrapSeed: { txHash: "22".repeat(32), outputIndex: 0 } };
const seed = { txHash: "32".repeat(32), outputIndex: 0 };
const collateral = { txHash: "82".repeat(32), outputIndex: 1 };
const scripts = applyDocumentScripts(blueprint, identity, seed);
const rawParameters = readFileSync("evidence/p2.2/preprod-protocol-parameters.json");
const payment = (hash: string) => EnterpriseAddress.fromCredentials(0, {
  type: CredentialType.KeyHash, hash: Ed25519KeyHashHex(hash),
}).toAddress().toBech32().toString();
const funding = (ref: typeof seed, owner: string): ChainOutput => ({
  ref, address: payment(owner), lovelace: 25_000_000n, height: 990, spent: false, assets: [], hasDatum: false, hasReferenceScript: false,
});
const datum: RegistryDatum = {
  schemaVersion: 1n, deploymentId: identity.deploymentId, registryPolicy: scripts.bootstrap.mint.hash,
  registryName: scripts.bootstrap.assetName, registryRevision: 0n, keyEpoch: 0n,
  documentPublicKey: vectors.enrollment.input.newDocumentPublicKey, transactionKeyHash: issuer,
  status: "active", unsafeThroughEpoch: null,
};
const datumHash = (datumHex: string) => blake2b.hash(HexBlob(datumHex), 32);
const initialDatum = encodeRegistryDatum(datum).toString("hex");
const root = { ...identity, registryDatumHash: datumHash(initialDatum) };
const request = (): PilotIssueRequest => ({
  blueprint, root: structuredClone(root), commitment: "35".repeat(32),
  chain: { tip: { hash: "71".repeat(32), epoch: 326, height: 1000, slot: 139288278, time: 1794971478 },
    parameters: parseProtocolParameters(JSON.parse(rawParameters.toString("utf8"))),
    parametersSha256: createHash("sha256").update(rawParameters).digest("hex") },
  registry: { ...funding({ txHash: root.bootstrapTransactionId, outputIndex: 0 }, issuer),
    address: scripts.bootstrap.registry.address, hasDatum: true, inlineDatum: initialDatum,
    assets: [{ policy_id: scripts.bootstrap.mint.hash, asset_name: scripts.bootstrap.assetName, quantity: "1" }] },
  seed: funding(seed, issuer), collateral: funding(collateral, root.governancePaymentKeyHash),
});

test("issue uses the exact independently derived document scripts and seed-specific name", () => {
  assert.equal(scripts.state.single, artifacts.instances[2].appliedScriptCborHex);
  assert.equal(scripts.state.address, artifacts.instances[2].address);
  assert.equal(scripts.mint.single, artifacts.instances[3].appliedScriptCborHex);
  assert.equal(scripts.mint.hash, artifacts.instances[3].policyId);
  assert.equal(scripts.name, artifacts.instances[3].assetName);
  const alternate = applyDocumentScripts(blueprint, root, { ...seed, outputIndex: 1 });
  assert.notEqual(alternate.mint.hash, scripts.mint.hash);
  assert.notEqual(alternate.name, scripts.name);
});

test("revision-1 signing request binds the seed, policy and authenticated registry epoch", () => {
  const { headerBytes, headerDigest, headerFields, datum: bytes, requiredSigners } = prepareIssueHeader(request());
  assert.equal(headerBytes.length, 264 * 2);
  assert.equal(createHash("sha256").update(Buffer.from(headerBytes, "hex")).digest("hex"), headerDigest);
  const state = decodeDocumentDatum(Buffer.from(bytes, "hex"));
  assert.equal(state.revision, 1n);
  assert.equal(state.keyEpoch, 0n);
  assert.equal(state.previousHeaderDigest, "00".repeat(32));
  assert.equal(state.headerDigest, headerDigest);
  assert.equal(state.commitment, headerFields.commitment);
  assert.equal(state.documentPolicy, scripts.mint.hash);
  assert.equal(state.documentName, scripts.name);
  assert.equal(state.status, "active");
  assert.deepEqual(requiredSigners, [issuer, root.governancePaymentKeyHash].sort());
});

const registryMutation = (r: PilotIssueRequest, change: Partial<RegistryDatum>) => {
  r.registry.inlineDatum = encodeRegistryDatum({ ...decodeRegistryDatum(Buffer.from(r.registry.inlineDatum, "hex")), ...change }).toString("hex");
  r.root.registryDatumHash = datumHash(r.registry.inlineDatum);
};
const bad: [string, (r: PilotIssueRequest) => void, RegExp][] = [
  ["counterfeit lookalike outref", r => { r.registry = { ...r.registry, ref: { ...r.registry.ref, outputIndex: 2 } }; }, /outside the immutable/],
  ["spent registry", r => { r.registry = { ...r.registry, spent: true }; }, /unavailable/],
  ["shallow registry", r => { r.registry = { ...r.registry, height: 998 }; }, /depth/],
  ["wrong address", r => { r.registry = { ...r.registry, address: scripts.state.address }; }, /singleton NFT/],
  ["fake registry NFT", r => { r.registry = { ...r.registry, assets: [{ policy_id: "33".repeat(28), asset_name: scripts.bootstrap.assetName, quantity: "1" }] }; }, /singleton NFT/],
  ["two registry NFTs", r => { r.registry = { ...r.registry, assets: [...r.registry.assets, ...r.registry.assets] }; }, /singleton NFT/],
  ["edited document key at the same outref", r => {
    r.registry.inlineDatum = encodeRegistryDatum({ ...datum, documentPublicKey: "44".repeat(32) }).toString("hex");
  }, /confirmed bootstrap bytes/],
  ["wrong deployment datum", r => registryMutation(r, { deploymentId: "22".repeat(32) }), /does not authorize/],
  ["suspended registry", r => registryMutation(r, { status: "suspended" }), /does not authorize/],
  ["compromised epoch", r => registryMutation(r, { unsafeThroughEpoch: 0n }), /does not authorize/],
  ["revised registry", r => registryMutation(r, { registryRevision: 1n }), /does not authorize/],
  ["bootstrap seed reuse", r => { r.seed = { ...r.seed, ref: root.bootstrapSeed }; }, /must be distinct/],
  ["wrong signer", r => { r.seed = { ...r.seed, address: payment(root.governancePaymentKeyHash) }; }, /approved signer/],
  ["non-lovelace collateral", r => { r.collateral = { ...r.collateral, assets: [{}] }; }, /plain lovelace/],
];
for (const [name, change, error] of bad) {
  test(`issue rejects ${name}`, () => { const input = request(); change(input); assert.throws(() => prepareIssueHeader(input), error); });
}

test("issue builder rejects the existing enrollment proof and a placeholder as document signatures", async () => {
  await assert.rejects(buildUnsignedIssue(request(), vectors.enrollment.signature), /Invalid detached issue header signature/);
  await assert.rejects(buildUnsignedIssue(request(), "00".repeat(64)), /Invalid detached issue header signature/);
});

test("issue builder rejects unsupported validity windows and still requires the detached signature in review mode", async () => {
  const input = request();
  for (const validitySlots of [0, 601, 3599, 3601, Number.NaN]) {
    await assert.rejects(buildUnsignedIssue(input, vectors.enrollment.signature, { validitySlots }), /validity window/);
  }
  await assert.rejects(buildUnsignedIssue(input, vectors.enrollment.signature, { validitySlots: 3600 }),
    /Invalid detached issue header signature/);
});

test("the compiled document mint rejects a wrong detached signature with the registry reference resolved", async () => {
  const input = request();
  const plan = prepareIssueHeader(input);
  const unit = plan.scripts.mint.hash + plan.scripts.name;
  const minimum = getUtxoMinLovelace({ address: plan.scripts.state.address,
    amount: [{ unit: "lovelace", quantity: "0" }, { unit, quantity: "1" }], plutusData: plan.datum },
  input.chain.parameters.coinsPerByte);
  const redeemer = encodeRedeemer("document_mint", { action: "issue", signature: vectors.enrollment.signature }).toString("hex");
  // Exercise the actual mint script beyond the early off-chain signature check with a local-only negative fixture.
  await assert.rejects(buildUnsignedMint({ input, mint: plan.scripts.mint, state: plan.scripts.state,
    datum: plan.datum, redeemer, unit, minimum, requiredSigners: plan.requiredSigners,
    reference: { output: input.registry, datum: input.registry.inlineDatum, unit: plan.registryUnit },
    validity: { startSlot: input.chain.tip.slot, expirySlotExclusive: input.chain.tip.slot + 600 },
  }), { message: /^Error evaluated\n.*\nspent budget: \{ mem: [\d.]+, cpu: [\d.]+ \}/ });
});
