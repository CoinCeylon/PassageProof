import { strict as assert } from "node:assert";
import { createHash, createPrivateKey } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { CborWriter, toTxUnspentOutput, CredentialType, Ed25519KeyHashHex, EnterpriseAddress, deserializeTx } from "@meshsdk/core-cst";
import { applyBootstrapScripts, buildUnsignedBootstrap, enrollmentDigest, type BootstrapRequest } from "../src/cardano/bootstrap.js";
import { parseProtocolParameters, PreprodProvider, type ChainOutput } from "../src/cardano/preprod.js";
import { decodeRegistryDatum } from "../src/state-codec.js";
import { signDigest } from "../src/signature.js";

const blueprint = readFileSync("evidence/p2.1/plutus-templates.json");
const parameterBytes = readFileSync("evidence/p2.2/preprod-protocol-parameters.json");
const parameters = parseProtocolParameters(JSON.parse(parameterBytes.toString("utf8")));
const v = JSON.parse(readFileSync("packages/protocol/test/fixtures/protocol-v1.json", "utf8"));
const artifacts = JSON.parse(readFileSync("evidence/p2.1/pilot-artifacts.json", "utf8"));
const seed = { txHash: "22".repeat(32), outputIndex: 0 };
const collateral = { txHash: "82".repeat(32), outputIndex: 1 };
const settings = {
  deploymentId: "12".repeat(32), governancePaymentKeyHash: "41".repeat(28),
  issuerPaymentKeyHash: v.enrollment.input.newTransactionKeyHash as string,
  issuerPublicKey: v.enrollment.input.newDocumentPublicKey as string,
};
// Public RFC 8032 test seed. This signs detached fixture digests only.
const seedBytes = "9d61b19deffd5a60ba844af492ec2cc4" + "4449c5697b326919703bac031cae7f60";
const key = createPrivateKey({ key: Buffer.from("302e020100300506032b657004220420" + seedBytes, "hex"), format: "der", type: "pkcs8" });
const address = (network: 0 | 1 = 0, hash = settings.issuerPaymentKeyHash) => EnterpriseAddress.fromCredentials(network, {
  hash: Ed25519KeyHashHex(hash), type: CredentialType.KeyHash,
}).toAddress().toBech32().toString();
const syntheticOutput = (ref: typeof seed, value: bigint): ChainOutput => ({
  ref, address: address(), lovelace: value, height: 970, spent: false, assets: [], hasDatum: false, hasReferenceScript: false,
});
const scripts = applyBootstrapScripts(blueprint, seed, settings.deploymentId, settings.governancePaymentKeyHash);
const proof = signDigest(enrollmentDigest(scripts, settings), key).toString("hex");
const request = (): BootstrapRequest => ({
  chain: { tip: { hash: "71".repeat(32), epoch: 326, height: 1000, slot: 139288278, time: 1794971478 },
    parameters, parametersSha256: createHash("sha256").update(parameterBytes).digest("hex") },
  blueprint, seed: syntheticOutput(seed, 25_000_000n), collateral: syntheticOutput(collateral, 10_000_000n),
  settings: { ...settings, enrollmentProof: proof },
});

test("Mesh applies exact bootstrap ABI and matches P2.1 Aiken artifacts byte for byte", () => {
  assert.equal(scripts.registry.hash, artifacts.instances[0].scriptHash);
  assert.equal(scripts.registry.address, artifacts.instances[0].address);
  assert.equal(scripts.registry.single, artifacts.instances[0].appliedScriptCborHex);
  assert.equal(scripts.mint.hash, artifacts.instances[1].policyId);
  assert.equal(scripts.mint.single, artifacts.instances[1].appliedScriptCborHex);
  assert.equal(scripts.assetName, artifacts.instances[1].assetName);
  assert.notEqual(applyBootstrapScripts(blueprint, { ...seed, outputIndex: 1 },
    settings.deploymentId, settings.governancePaymentKeyHash).mint.hash, scripts.mint.hash);
});

test("synthetic unsigned CBOR executes compiled Plutus V3 locally and reproduces deterministically", async () => {
  const result = await buildUnsignedBootstrap(request());
  assert.deepEqual(await buildUnsignedBootstrap(request()), result);
  assert.equal(result.unsignedCborSha256, "72646c730644d5a521dbbbebcadac4c5499ad6a1585531eff950f8a0f4288176");
  assert.equal(result.bodyHash, "5e5f3efc02f1d6cbd2cfe30a8daf960c8527450f23a40dc52d578609976712c2");
  const tx = deserializeTx(result.cbor);
  assert.equal(tx.witnessSet().vkeys()?.values().length ?? 0, 0);
  assert.equal(tx.body().outputs().length, 2);
  assert.equal(tx.body().mint()?.size, 1);
  assert.deepEqual(result.requiredSigners, [settings.governancePaymentKeyHash, settings.issuerPaymentKeyHash]);
  assert.equal(decodeRegistryDatum(Buffer.from(result.datumCbor, "hex")).keyEpoch, 0n);
  assert(Number(result.registryLovelace) > 0);
  assert(result.localExecution.mem <= result.budget.mem);
  assert(result.localExecution.steps <= result.budget.steps);
  assert(result.estimatedSignedBytes <= parameters.maxTxSize);
  const outputDir = process.env.PASSAGEPROOF_SYNTHETIC_EXPORT_DIR;
  if (outputDir) {
    const input = request();
    const resolved = [input.seed, input.collateral].map(u => toTxUnspentOutput({
      input: u.ref, output: { address: u.address, amount: [{ unit: "lovelace", quantity: String(u.lovelace) }] },
    }));
    const serialize = (items: string[]) => {
      const writer = new CborWriter();
      writer.writeStartArray(items.length);
      for (const item of items) writer.writeEncodedValue(Buffer.from(item, "hex"));
      return writer.encodeAsHex();
    };
    mkdirSync(outputDir, { recursive: true });
    writeFileSync(outputDir + "/synthetic-unsigned.hex", result.cbor);
    writeFileSync(outputDir + "/synthetic-inputs.hex", serialize(resolved.map(u => u.input().toCbor())));
    writeFileSync(outputDir + "/synthetic-outputs.hex", serialize(resolved.map(u => u.output().toCbor())));
  }
  if (process.env.PASSAGEPROOF_PRINT_SYNTHETIC_METRICS === "1") {
    const { cbor: _, ...metrics } = result;
    console.log(JSON.stringify({ scope: "synthetic-local-only", ...metrics }));
  }
});

test("one-hour owner review extends the exact unsigned validity interval", async () => {
  const input = request();
  const result = await buildUnsignedBootstrap({ ...input, validitySlots: 3600 });
  const tx = deserializeTx(result.cbor);
  assert.equal(tx.body().validityStartInterval(), input.chain.tip.slot);
  assert.equal(tx.body().ttl(), input.chain.tip.slot + 3600);
  assert.deepEqual(result.validity, {
    startSlot: input.chain.tip.slot, expirySlotExclusive: input.chain.tip.slot + 3600,
  });
  assert.equal(tx.witnessSet().vkeys(), undefined);
});

const malformed: [string, (r: BootstrapRequest) => void, RegExp][] = [
  ["unbounded review window", r => { r.validitySlots = 3601; }, /validity window/],
  ["spent seed", r => { r.seed = { ...r.seed, spent: true }; }, /spent/],
  ["too shallow", r => { r.seed = { ...r.seed, height: 999 }; }, /depth/],
  ["reused collateral", r => { r.collateral = r.seed; }, /distinct/],
  ["unexpected network", r => { r.seed = { ...r.seed, address: address(1) }; }, /testnet/],
  ["unknown funding owner", r => { r.seed = { ...r.seed, address: address(0, "61".repeat(28)) }; }, /approved signer/],
  ["seed with datum", r => { r.seed = { ...r.seed, hasDatum: true }; }, /plain lovelace/],
  ["collateral with token", r => { r.collateral = { ...r.collateral, assets: [{}] }; }, /plain lovelace/],
  ["one signer", r => { r.settings.issuerPaymentKeyHash = r.settings.governancePaymentKeyHash; }, /different/],
  ["wrong deployment binding", r => { r.settings.deploymentId = "89".repeat(32); }, /possession proof/],
  ["wrong seed binding", r => { r.seed = { ...r.seed, ref: { ...r.seed.ref, outputIndex: 1 } }; }, /possession proof/],
  ["bad proof", r => { r.settings.enrollmentProof = "00".repeat(64); }, /possession proof/],
  ["tampered blueprint", r => { r.blueprint = Buffer.concat([blueprint, Buffer.of(0)]); }, /Unpinned/],
  ["insufficient funding", r => { r.seed = { ...r.seed, lovelace: 1_000_000n }; }, /insufficient/],
  ["transaction exceeds limit", r => { r.chain = { ...r.chain, parameters: { ...parameters, maxTxSize: 1000 } }; }, /size limit/],
  ["execution exceeds cap", r => { r.chain = { ...r.chain, parameters: { ...parameters, maxMemory: 10 } }; }, /maximum execution budget/],
  ["insufficient collateral", r => { r.collateral = { ...r.collateral, lovelace: 250_000n }; }, /Collateral/],
];
for (const [name, change, error] of malformed) test(`bootstrap rejects ${name}`, async () => {
  const r = request();
  change(r);
  await assert.rejects(buildUnsignedBootstrap(r), error);
});

test("evaluation request is unsigned, pinned to Preprod, and limited to the mint result", async () => {
  const { cbor } = await buildUnsignedBootstrap(request());
  const client = new PreprodProvider(async (url, init) => {
    assert.equal(String(url), "https://preprod.koios.rest/api/v1/ogmios");
    const body = JSON.parse(init?.body as string);
    assert.equal(body.method, "evaluateTransaction");
    assert.equal(body.params.transaction.cbor, cbor);
    return new Response(JSON.stringify({ id: body.id,
      result: [{ validator: { purpose: "mint", index: 0 }, budget: { memory: 343509, cpu: 179088648 } }] }));
  });
  assert.deepEqual(await client.evaluateUnsignedBootstrap(cbor), { mem: 343509, steps: 179088648 });
  const changed = deserializeTx(cbor);
  const body = changed.body();
  body.setNetworkId(1);
  changed.setBody(body);
  await assert.rejects(client.evaluateUnsignedBootstrap(changed.toCbor()), /unsigned testnet/i);
  await assert.rejects(client.evaluateUnsignedBootstrap("f"), /evaluation request/i);
});
