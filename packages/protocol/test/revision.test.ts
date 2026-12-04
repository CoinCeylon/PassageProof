import { strict as assert } from "node:assert";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { AssetId, CredentialType, deserializeTx, Ed25519KeyHashHex, EnterpriseAddress } from "@meshsdk/core-cst";
import { verifyDigest } from "../src/signature.js";
import { constr } from "../src/plutus-data.js";
import { decodeDocumentDatum, encodeDocumentDatum, encodeRedeemer, encodeRegistryDatum, type DocumentDatum } from "../src/state-codec.js";
import { replaySpend } from "../src/cardano/aiken-replay.js";
import { buildUnsignedRevisionSpend, pinnedPilotScripts } from "../src/cardano/bootstrap.js";
import { parseProtocolParameters, type ChainOutput } from "../src/cardano/preprod.js";
import { prepareSuccessor } from "../src/cardano/revision-state.js";

const vectors = Object.fromEntries(Array.from(readFileSync("contracts/cardano/lib/pilot_vectors.ak", "utf8")
  .matchAll(/pub const (\w+) =\s*#"([0-9a-f]+)"/g), row => [row[1]!, row[2]!]));
const v = (key: string) => {
  const value = vectors[key];
  assert(value);
  return value;
};
const blueprint = readFileSync("evidence/p2.1/plutus-templates.json");
const gov = "41".repeat(28), registryHash = "54".repeat(28);
const policy = v("document_policy"), name = v("document_name"), unit = policy + name;
const registryPolicy = v("registry_policy"), registryName = v("registry_name"), registryUnit = registryPolicy + registryName;
function address(hash: string, type = CredentialType.KeyHash) {
  return EnterpriseAddress.fromCredentials(0, { type, hash: Ed25519KeyHashHex(hash) }).toAddress().toBech32();
}
const prior: DocumentDatum = {
  schemaVersion: 1n, deploymentId: v("deployment"), registryPolicy, registryName, documentPolicy: policy,
  documentName: name, revision: 1n, commitment: v("commitment_1"), previousHeaderDigest: "00".repeat(32),
  headerDigest: v("header_1"), keyEpoch: 0n, status: "active",
};
const next = prepareSuccessor(prior, v("commitment_2"), 0n);
const signature = v("signature_2"), pub = v("issuer_public_key");
const script = pinnedPilotScripts(blueprint)("document_state.document_state.spend", [
  constr(0, Buffer.from(registryPolicy, "hex"), Buffer.from(registryName, "hex")),
  Buffer.from(registryHash, "hex"), Buffer.from(prior.deploymentId, "hex"), 1n, Buffer.from(gov, "hex"),
]);
const stateValue = 2_500_000n;
const issuer = v("issuer_wallet");
const state = (id: string, at: string, lovelace: bigint, asset?: string): ChainOutput => ({
  ref: { txHash: id.repeat(32), outputIndex: 0 }, address: at, lovelace, height: 970, spent: false,
  assets: asset ? [{ policy_id: asset.slice(0, 56), asset_name: asset.slice(56), quantity: "1" }] : [],
  hasDatum: !!asset, hasReferenceScript: false,
});
const context = () => ({
  input: { chain: { tip: { hash: "55".repeat(32), height: 1000, slot: 139288278, epoch: 326, time: 1794971478 },
    parameters: parseProtocolParameters(JSON.parse(readFileSync("evidence/p2.2/preprod-protocol-parameters.json", "utf8"))),
    parametersSha256: "11".repeat(32) },
  seed: state("22", address(issuer), 15_000_000n), collateral: state("33", address(gov), 10_000_000n) },
  spend: { output: state("77", script.address, stateValue, unit), datum: encodeDocumentDatum(prior).toString("hex") },
  reference: { output: state("88", address(registryHash, CredentialType.ScriptHash), 2_500_000n, registryUnit), unit: registryUnit,
    datum: encodeRegistryDatum({ schemaVersion: 1n, deploymentId: prior.deploymentId, registryPolicy, registryName,
      registryRevision: 0n, keyEpoch: 0n, documentPublicKey: pub, transactionKeyHash: issuer, status: "active",
      unsafeThroughEpoch: null }).toString("hex") },
  state: script, unit, minimum: stateValue, datum: next.datum, requiredSigners: [gov, issuer].sort(),
  redeemer: encodeRedeemer("document_state", { action: "revise", signature }).toString("hex"),
  validity: { startSlot: 139288278, expirySlotExclusive: 139288878 },
});

test("revision-2 bytes reproduce the frozen Aiken vector without creating a signature", () => {
  assert.equal(next.headerDigest, v("header_2"));
  assert.equal(next.fields.previousHeaderDigest, v("header_1"));
  assert.equal(verifyDigest(Buffer.from(next.headerDigest, "hex"), Buffer.from(signature, "hex"), Buffer.from(pub, "hex")), "valid");
  assert.equal(verifyDigest(Buffer.from(next.headerDigest, "hex"), Buffer.from(signature, "hex"), Buffer.alloc(32, 23)), "invalid");
  assert.throws(() => prepareSuccessor(prior, prior.commitment, 0n), /changed commitment/);
});

test("synthetic revision spend preserves the NFT and deposit, balances ADA and agrees across Scalus and Aiken when requested", async () => {
  const c = context();
  const result = await buildUnsignedRevisionSpend(c);
  const decoded = deserializeTx(result.cbor);
  assert.equal(decoded.body().mint(), undefined);
  assert.equal(decoded.body().outputs()[0]!.amount().coin(), stateValue);
  assert.equal(decoded.body().outputs()[0]!.amount().multiasset()!.get(AssetId(unit)), 1n);
  assert.equal(decoded.body().outputs()[1]!.amount().coin() + decoded.body().fee(), c.input.seed.lovelace);
  assert.equal(result.redeemerIndex, 1);
  const aiken = process.env.PASSAGEPROOF_REPLAY_AIKEN;
  if (aiken) {
    const independentlyUsed = replaySpend(result.cbor, [
      { output: c.input.seed }, { output: c.input.collateral },
      { output: c.spend.output, inline: c.spend.datum, unit: c.unit },
      { output: c.reference.output, inline: c.reference.datum, unit: c.reference.unit },
    ], aiken);
    assert.deepEqual(independentlyUsed, result.localExecution);
    const report = process.env.PASSAGEPROOF_REPLAY_REPORT;
    if (report) writeFileSync(report, JSON.stringify({ syntheticOnly: true, bodyHash: result.bodyHash,
      executions: { aiken: independentlyUsed, scalus: result.localExecution }, fee: result.fee,
      unsignedBytes: result.unsignedBytes, redeemerIndex: result.redeemerIndex }, null, 2) + "\n", { mode: 0o600 });
  }
});

test("the spend pointer selects output #0 when state and fee inputs share a transaction ID", async () => {
  const c = context();
  c.input.seed = { ...c.input.seed, ref: { ...c.spend.output.ref, outputIndex: 1 } };
  const result = await buildUnsignedRevisionSpend(c);
  assert.equal(result.redeemerIndex, 0);
  assert.equal(deserializeTx(result.cbor).body().inputs().values()[0]?.index(), 0n);
});

test("two-hour revision review stays bounded and funds both complete payment witnesses", async () => {
  const c = context();
  c.validity.expirySlotExclusive = c.validity.startSlot + 7200;
  const result = await buildUnsignedRevisionSpend(c);
  assert.equal(deserializeTx(result.cbor).body().ttl(), c.validity.expirySlotExclusive);
  assert.equal(result.estimatedSignedBytes, result.unsignedBytes + 320);
  const p = c.input.chain.parameters;
  const taggedSignedBytes = result.unsignedBytes + 207;
  const executionFee = Math.ceil(p.memoryPrice * result.budget.mem + p.stepsPrice * result.budget.steps);
  const taggedMinimum = p.feeFixed + p.feePerByte * taggedSignedBytes + executionFee;
  assert(BigInt(result.fee) - BigInt(taggedMinimum) >= 4_000n);
  c.validity.expirySlotExclusive += 1;
  await assert.rejects(buildUnsignedRevisionSpend(c), /validity interval/);
});

const changeDatum = (c: ReturnType<typeof context>, change: Partial<DocumentDatum>) => {
  c.datum = encodeDocumentDatum({ ...decodeDocumentDatum(Buffer.from(c.datum, "hex")), ...change }).toString("hex");
};
const attacks: [string, (c: ReturnType<typeof context>) => void][] = [
  ["wrong detached issuer signature", c => { c.redeemer = encodeRedeemer("document_state", { action: "revise", signature: v("signature_1") }).toString("hex"); }],
  ["wrong predecessor", c => changeDatum(c, { previousHeaderDigest: "44".repeat(32) })],
  ["skipped revision", c => changeDatum(c, { revision: 3n })],
  ["repeated revision", c => changeDatum(c, { revision: 1n })],
  ["unchanged commitment", c => changeDatum(c, { commitment: prior.commitment })],
  ["wrong registry NFT", c => { c.reference.unit = "44".repeat(28) + registryName; }],
  ["counterfeit document NFT", c => { c.unit = "44".repeat(28) + name; }],
  ["incorrect document policy in datum", c => changeDatum(c, { documentPolicy: "44".repeat(28) })],
  ["decreased deposit", c => { c.minimum -= 1n; }],
  ["spent predecessor", c => { c.spend.output = { ...c.spend.output, spent: true }; }],
  ["unauthorized revision signer", c => { c.requiredSigners = [gov]; }],
  ["malformed datum", c => { c.datum = "d87980"; }],
  ["reversed interval", c => { c.validity.expirySlotExclusive = c.validity.startSlot - 1; }],
];
for (const [label, mutate] of attacks) test(`synthetic revision builder rejects ${label}`, async () => {
  const c = context();
  mutate(c);
  await assert.rejects(buildUnsignedRevisionSpend(c));
});
