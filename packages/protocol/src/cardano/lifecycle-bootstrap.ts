import {
  applyParamsToScript, blake2b, HexBlob, normalizePlutusScript, PlutusV3Script,
  resolvePlutusScriptAddress, resolvePlutusScriptHash,
} from "@meshsdk/core-cst";
import { getUtxoMinLovelace } from "@meshsdk/transaction";
import { assetName, hex, sha256 } from "../encoding.js";
import { constr, encodeData, type PlutusData } from "../plutus-data.js";
import { encodeRedeemer, encodeRegistryDatum } from "../state-codec.js";
import { verifyDigest } from "../signature.js";
import { buildUnsignedMint, enrollmentDigest, validateFundingInputs,
  type BootstrapRequest, type BootstrapScripts } from "./bootstrap.js";
import { parseRef, type TxRef } from "./preprod.js";

// This is a candidate blueprint pin, not a live deployment trust root.
// The existing P2 blueprint and transaction code remain untouched.
export const LIFECYCLE_BLUEPRINT_SHA256 = "529d38ac71ec56f29f271d4a816a5943bdf1e366fe0f27136b78fe29004615df";
function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function pin(blueprint: Uint8Array) {
  check(sha256(blueprint).toString("hex") === LIFECYCLE_BLUEPRINT_SHA256, "Unpinned lifecycle blueprint");
  const parsed = JSON.parse(Buffer.from(blueprint).toString("utf8")) as {
    preamble: { plutusVersion: string }; validators: { title: string; compiledCode: string }[];
  };
  check(parsed.preamble.plutusVersion === "v3", "Wrong Plutus version");
  return (title: string, parameters: PlutusData[]) => {
    const matches = parsed.validators.filter(x => x.title === title);
    check(matches.length === 1, "Missing or duplicate lifecycle script");
    const mesh = applyParamsToScript(matches[0]!.compiledCode, parameters.map(x => encodeData(x).toString("hex")), "CBOR");
    const single = normalizePlutusScript(mesh, "SingleCBOR");
    const hash = new PlutusV3Script(HexBlob(single)).hash().toString();
    const address = resolvePlutusScriptAddress({ code: mesh, version: "V3" }, 0);
    check(hash === blake2b.hash(HexBlob("03" + single), 28) && hash === resolvePlutusScriptHash(address), "Script hash mismatch");
    return { single, mesh, hash, address };
  };
}
export function applyLifecycleBootstrap(blueprint: Uint8Array, seed: TxRef, deploymentId: string, governance: string): BootstrapScripts {
  parseRef(`${seed.txHash}#${seed.outputIndex}`);
  const apply = pin(blueprint);
  const common = [hex(deploymentId, 32), 1n, hex(governance, 28)];
  const registry = apply("lifecycle_registry_state.lifecycle_registry_state.spend", common);
  const mint = apply("registry_bootstrap.registry_bootstrap.mint", [
    constr(0, hex(seed.txHash, 32), BigInt(seed.outputIndex)), hex(registry.hash, 28), ...common,
  ]);
  return { registry, mint, assetName: assetName("registry", seed.txHash, String(seed.outputIndex)).digest.toString("hex") };
}
export function applyLifecycleDocument(blueprint: Uint8Array, registrySeed: TxRef, documentSeed: TxRef, deploymentId: string, governance: string) {
  parseRef(`${documentSeed.txHash}#${documentSeed.outputIndex}`);
  check(`${registrySeed.txHash}#${registrySeed.outputIndex}` !== `${documentSeed.txHash}#${documentSeed.outputIndex}`, "Registry and document seeds must differ");
  const bootstrap = applyLifecycleBootstrap(blueprint, registrySeed, deploymentId, governance);
  const apply = pin(blueprint);
  const asset = constr(0, hex(bootstrap.mint.hash, 28), hex(bootstrap.assetName, 32));
  const common = [asset, hex(bootstrap.registry.hash, 28), hex(deploymentId, 32), 1n];
  const state = apply("lifecycle_document_state.lifecycle_document_state.spend", [...common, hex(governance, 28)]);
  const mint = apply("document_mint.document_mint.mint", [constr(0, hex(documentSeed.txHash, 32), BigInt(documentSeed.outputIndex)), hex(state.hash, 28), ...common]);
  return { bootstrap, state, mint, name: assetName("document", documentSeed.txHash, String(documentSeed.outputIndex)).digest.toString("hex") };
}

// Only unsigned assembly. The caller must independently approve live funding and fresh keys;
// there is no signing or broadcasting function here.
export async function buildUnsignedLifecycleBootstrap(input: BootstrapRequest) {
  const { chain, seed, collateral, settings } = input;
  const slots = input.validitySlots ?? 600;
  check(slots === 600 || slots === 3600, "Unsupported bootstrap validity window");
  const requiredSigners = validateFundingInputs(settings, chain, seed, collateral);
  const scripts = applyLifecycleBootstrap(input.blueprint, seed.ref, settings.deploymentId, settings.governancePaymentKeyHash);
  const digest = enrollmentDigest(scripts, settings);
  check(verifyDigest(digest, hex(settings.enrollmentProof, 64), hex(settings.issuerPublicKey, 32)) === "valid", "Invalid detached enrollment proof");
  const datum = encodeRegistryDatum({
    schemaVersion: 1n, deploymentId: settings.deploymentId, registryPolicy: scripts.mint.hash,
    registryName: scripts.assetName, registryRevision: 0n, keyEpoch: 0n, status: "active", unsafeThroughEpoch: null,
    documentPublicKey: settings.issuerPublicKey, transactionKeyHash: settings.issuerPaymentKeyHash,
  }).toString("hex");
  const redeemer = encodeRedeemer("registry_bootstrap", { action: "bootstrap", newKeyProof: settings.enrollmentProof }).toString("hex");
  const unit = scripts.mint.hash + scripts.assetName;
  const minimum = getUtxoMinLovelace({ address: scripts.registry.address,
    amount: [{ unit: "lovelace", quantity: "0" }, { unit, quantity: "1" }], plutusData: datum }, chain.parameters.coinsPerByte);
  const result = await buildUnsignedMint({ input, mint: scripts.mint, state: scripts.registry,
    requiredSigners, datum, redeemer, unit, minimum,
    validity: { startSlot: chain.tip.slot, expirySlotExclusive: chain.tip.slot + slots } });
  return { ...result, registryAddress: scripts.registry.address, registryScriptHash: scripts.registry.hash,
    policyId: scripts.mint.hash, assetName: scripts.assetName, datumCbor: datum, requiredSigners,
    enrollmentDigest: digest.toString("hex"), parametersSha256: chain.parametersSha256 };
}
