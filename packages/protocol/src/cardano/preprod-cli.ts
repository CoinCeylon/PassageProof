import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { blake2b, HexBlob } from "@meshsdk/core-cst";
import { hex, parseWire, sha256 } from "../encoding.js";
import {
  applyBootstrapScripts, buildUnsignedBootstrap, enrollmentDigest, OWNER_REVIEW_VALIDITY_SLOTS,
  validateFundingInputs, type BootstrapParameters,
  type BootstrapScripts,
} from "./bootstrap.js";
import { parseRef, PreprodProvider, type TxRef } from "./preprod.js";

const blueprintPath = "evidence/p2.1/plutus-templates.json";
const configFields = ["deploymentId", "governancePaymentKeyHash", "issuerPaymentKeyHash", "issuerPublicKey", "seed", "collateral"] as const;
function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function sameRef(a: TxRef, b: TxRef): boolean {
  return a.txHash === b.txHash && a.outputIndex === b.outputIndex;
}
const refText = (u: TxRef) => `${u.txHash}#${u.outputIndex}`;

function readApprovedConfig(config: string, prepare: boolean) {
  const input = parseWire(readFileSync(config));
  const expected = prepare ? [...configFields, "enrollmentProof"] : configFields;
  check(Object.keys(input).length === expected.length &&
    expected.every(k => typeof input[k] === "string"), "Incorrect public bootstrap configuration fields");
  return {
    seed: parseRef(input.seed!),
    collateral: parseRef(input.collateral!),
    settings: {
      deploymentId: hex(input.deploymentId, 32).toString("hex"),
      governancePaymentKeyHash: hex(input.governancePaymentKeyHash, 28).toString("hex"),
      issuerPaymentKeyHash: hex(input.issuerPaymentKeyHash, 28).toString("hex"),
      issuerPublicKey: hex(input.issuerPublicKey, 32).toString("hex"),
      enrollmentProof: prepare ? hex(input.enrollmentProof, 64).toString("hex") : "",
    } satisfies BootstrapParameters,
  };
}

function compareAiken(scripts: BootstrapScripts, seed: TxRef, settings: BootstrapParameters) {
  const result = JSON.parse(execFileSync("python3", [
    "tools/cardano/derive_bootstrap.py", "--deployment", settings.deploymentId,
    "--governance", settings.governancePaymentKeyHash, "--seed", refText(seed),
  ], { encoding: "utf8", timeout: 30_000, stdio: ["ignore", "pipe", "pipe"] })) as {
    registry: { scriptHash: string; address: string; appliedScriptCborHex: string };
    mint: { policyId: string; appliedScriptCborHex: string }; assetName: string;
  };
  check(result.registry.scriptHash === scripts.registry.hash && result.registry.address === scripts.registry.address &&
    result.registry.appliedScriptCborHex === scripts.registry.single && result.mint.policyId === scripts.mint.hash &&
    result.mint.appliedScriptCborHex === scripts.mint.single && result.assetName === scripts.assetName,
  "Aiken/Python and Mesh script application disagree");
}

async function run(args: string[]) {
  const [mode, ...values] = args;
  const provider = new PreprodProvider();
  if (mode === "probe") {
    const [tx, output, datum] = values;
    check(values.length === 3 && tx && output && datum, "Use probe <historical-tx-id> <txid#index> <datum-hash>");
    const snapshot = await provider.snapshot();
    const [history, utxo, datumBytes] = await Promise.all([
      provider.history(tx), provider.utxo(parseRef(output)), provider.datum(datum),
    ]);
    check(history.references.length > 0 && history.references.length <= 20, "Reference sample is empty or oversized");
    const resolved = await Promise.all(history.references.map(ref => provider.utxo(ref)));
    check(blake2b.hash(HexBlob(datumBytes), 32) === datum, "Provider datum hash mismatch");
    console.log(JSON.stringify({
      scope: "preprod-public-read-only", observedAt: new Date().toISOString(), tip: snapshot.tip,
      parametersSha256: snapshot.parametersSha256,
      protocol: { ...snapshot.parameters, costModels: snapshot.parameters.costModels.map(model => model.length) },
      history: { tx, ...history, resolvedReferences: resolved.map(r =>
        ({ ref: r.ref, height: r.height, spent: r.spent, hasDatum: r.hasDatum })) },
      output: { ref: utxo.ref, height: utxo.height, spent: utxo.spent, hasDatum: utxo.hasDatum },
      datum: { hash: datum, byteLength: datumBytes.length / 2, independentHashVerified: true },
    }, null, 2));
    return;
  }
  const preparing = mode === "prepare";
  const extendedReview = preparing && values.length === 3 && values[2] === "--one-hour-review";
  check((mode === "enrollment" && values.length === 1) ||
    (preparing && (values.length === 2 || extendedReview)),
  "Use enrollment <approved-config> or prepare <approved-config> <new-output-file> [--one-hour-review]");
  check(!preparing || values[1]!.endsWith(".bootstrap-review.json"), "Use a .bootstrap-review.json destination");
  const { seed, collateral, settings } = readApprovedConfig(values[0]!, preparing);
  check(!sameRef(seed, collateral), "Use distinct approved funding and collateral outputs");
  const chain = await provider.snapshot();
  const [funds, security] = await Promise.all([provider.utxo(seed), provider.utxo(collateral)]);
  validateFundingInputs(settings, chain, funds, security);
  const blueprint = readFileSync(blueprintPath);
  const scripts = applyBootstrapScripts(blueprint, seed, settings.deploymentId, settings.governancePaymentKeyHash);
  compareAiken(scripts, seed, settings);
  if (!preparing) {
    console.log(JSON.stringify({
      scope: "preprod-detached-enrollment", seed, collateral, registryAddress: scripts.registry.address,
      policyId: scripts.mint.hash, assetName: scripts.assetName,
      digest: enrollmentDigest(scripts, settings).toString("hex"),
    }, null, 2));
    return;
  }
  const artifact = await buildUnsignedBootstrap({ chain, blueprint, seed: funds, collateral: security, settings,
    ...(extendedReview ? { validitySlots: OWNER_REVIEW_VALIDITY_SLOTS } : {}) });
  const nodeExecution = await provider.evaluateUnsignedBootstrap(artifact.cbor);
  check(nodeExecution.mem <= artifact.budget.mem && nodeExecution.steps <= artifact.budget.steps,
    "Live execution exceeds allocated units");
  const fresh = await provider.snapshot();
  const [fundsAgain, securityAgain] = await Promise.all([provider.utxo(seed), provider.utxo(collateral)]);
  validateFundingInputs(settings, fresh, fundsAgain, securityAgain);
  check(fundsAgain.address === funds.address && fundsAgain.lovelace === funds.lovelace &&
    securityAgain.address === security.address && securityAgain.lovelace === security.lovelace &&
    Math.max(fundsAgain.height, securityAgain.height) <= fresh.tip.height - 3 &&
    fresh.tip.slot >= artifact.validity.startSlot && fresh.tip.slot < artifact.validity.expirySlotExclusive &&
    fresh.parametersSha256 === chain.parametersSha256, "Preprod inputs, validity or protocol parameters changed");
  check(sha256(Buffer.from(artifact.cbor, "hex")).toString("hex") === artifact.unsignedCborSha256, "CBOR changed");
  writeFileSync(values[1]!, JSON.stringify({
    scope: "preprod-unsigned-bootstrap-owner-review", tip: chain.tip, checkedAt: fresh.tip,
    seed, collateral, nodeExecution, ...artifact,
  }, null, 2) + "\n", { flag: "wx", mode: 0o600 });
  console.log(JSON.stringify({ scope: "preprod-unsigned-bootstrap-owner-review", cborSha256: artifact.unsignedCborSha256 }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run(process.argv.slice(2)).catch(error => {
    // Never print provider response bodies or an unsigned transaction from a failed request.
    console.error(error instanceof Error && !("stdout" in error) ? error.message : "Independent artifact check failed");
    process.exitCode = 1;
  });
}
