// Public-only configuration for the two dedicated funded addresses.
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { blake2b, buildEnterpriseAddress, deserializeAddress, CredentialType, Hash28ByteBase16, HexBlob } from "@meshsdk/core-cst";
import { hex } from "../encoding.js";
import { importPublicKey } from "../signature.js";
import { PreprodProvider, type ChainOutput, type Snapshot } from "./preprod.js";

export function publicProfile(value: unknown, deployment: unknown) {
  if (!value || typeof value !== "object" ||
      Object.keys(value).sort().join(",") !== "governance-payment,issuer-document,issuer-payment") {
    throw new Error("Expected exactly three public Preprod role keys");
  }
  const roles = value as Record<string, unknown>;
  const key = (role: string) => {
    const bytes = hex(roles[role], 32);
    importPublicKey(bytes);
    return bytes.toString("hex");
  };
  const governancePublicKey = key("governance-payment");
  const issuerPaymentPublicKey = key("issuer-payment");
  const issuerPublicKey = key("issuer-document");
  if (new Set([governancePublicKey, issuerPaymentPublicKey, issuerPublicKey]).size !== 3) {
    throw new Error("Preprod role keys must be distinct");
  }
  const wallet = (publicKey: string) => {
    const hash = blake2b.hash(HexBlob(publicKey), 28).toString();
    const address = buildEnterpriseAddress(0, Hash28ByteBase16(hash), CredentialType.KeyHash).toAddress().toBech32();
    const decoded = deserializeAddress(address);
    const credential = decoded.asEnterprise()?.getPaymentCredential();
    if (decoded.getNetworkId() !== 0 || credential?.type !== CredentialType.KeyHash ||
        credential.hash.toString() !== hash || !address.startsWith("addr_test1")) {
      throw new Error("Expected a Preprod-compatible enterprise payment address");
    }
    return { hash, address };
  };
  const governance = wallet(governancePublicKey);
  const issuer = wallet(issuerPaymentPublicKey);
  if (governance.hash === issuer.hash) throw new Error("Payment key hashes must be distinct");
  return {
    network: "preprod", networkMagic: 1, deploymentId: hex(deployment, 32).toString("hex"),
    governancePaymentKeyHash: governance.hash, issuerPaymentKeyHash: issuer.hash, issuerPublicKey,
    governanceAddress: governance.address, issuerAddress: issuer.address,
  };
}

export function eligibleOutputs(address: string, chain: Snapshot, outputs: ChainOutput[]) {
  return outputs.filter(u => u.address === address && !u.spent && u.height > 0 &&
    u.height <= chain.tip.height - 3 && u.lovelace > 0n && u.assets.length === 0 &&
    !u.hasDatum && !u.hasReferenceScript);
}

async function main() {
  const [, , operation, rolesPath, profilePath, configPath] = process.argv;
  if (!rolesPath || !profilePath || (operation !== "init" && operation !== "discover") ||
      (operation === "init" && configPath) || process.argv.length > 6) {
    throw new Error("Usage: preprod-wallet init|discover <public-roles.json> <public-profile.json> [new-bootstrap-config.json]");
  }
  const roles: unknown = JSON.parse(readFileSync(rolesPath, "utf8"));
  const provider = new PreprodProvider();
  const chain = await provider.snapshot();
  if (operation === "init") {
    const profile = publicProfile(roles, randomBytes(32).toString("hex"));
    writeFileSync(profilePath, JSON.stringify(profile, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    console.log(JSON.stringify(profile));
    return;
  }
  const stored = JSON.parse(readFileSync(profilePath, "utf8"));
  const profile = publicProfile(roles, stored?.deploymentId);
  if (Object.keys(stored).length !== Object.keys(profile).length ||
      Object.entries(profile).some(([key, value]) => stored[key] !== value)) {
    throw new Error("Stored profile disagrees with public role keys");
  }
  const addresses = [profile.issuerAddress, profile.governanceAddress];
  const refs = await provider.addressOutputRefs(addresses);
  const outputs = await Promise.all(refs.map(ref => provider.utxo(ref)));
  const describe = (output: ChainOutput) => ({ ref: `${output.ref.txHash}#${output.ref.outputIndex}`, lovelace: output.lovelace.toString() });
  const seeds = eligibleOutputs(profile.issuerAddress, chain, outputs).map(describe);
  const collateral = eligibleOutputs(profile.governanceAddress, chain, outputs).map(describe);
  console.log(JSON.stringify({ checkedAt: new Date().toISOString(), tip: chain.tip,
    parametersSha256: chain.parametersSha256, observed: outputs.length, seeds, collateral }, null, 2));
  if (configPath) {
    if (seeds.length !== 1 || collateral.length !== 1 || seeds[0]!.ref === collateral[0]!.ref) {
      throw new Error("Expected one distinct eligible output per funded address. Select explicit references via the bootstrap runbook if multiple are available.");
    }
    const { deploymentId, governancePaymentKeyHash, issuerPaymentKeyHash, issuerPublicKey } = profile;
    const config = { deploymentId, governancePaymentKeyHash, issuerPaymentKeyHash, issuerPublicKey,
      seed: seeds[0]!.ref, collateral: collateral[0]!.ref };
    writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n", { flag: "wx", mode: 0o600 });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : "Preprod wallet operation failed");
    process.exitCode = 1;
  });
}
