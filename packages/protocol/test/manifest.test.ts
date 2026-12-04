import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { decodeManifest, encodeManifest } from "../src/manifest.js";

type Artifact = { path: string; bytesHex: string; sha256: string };
const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const artifact = (path: string, bytesHex: string): Artifact =>
  ({ path, bytesHex, sha256: sha256(Buffer.from(bytesHex, "hex")) });
const ascii = (text: string) => Buffer.from(text).toString("hex");

const ids = ["registry_state", "registry_bootstrap", "document_state", "document_mint"] as const;
const root = "11".repeat(32);
const governor = "a3".repeat(28);
const registryValidator = "3a".repeat(28);
const documentValidator = "4b".repeat(28);
const policy = "5c".repeat(28);
const registrySeed = { transactionId: "62".repeat(32), outputIndex: "0" };
const mintSeed = { transactionId: "71".repeat(32), outputIndex: "4294967295" };

function assetName(domain: string, input: typeof registrySeed): string {
  const index = Buffer.alloc(4);
  index.writeUInt32BE(Number(input.outputIndex)); // The test oracle covers only u32.
  return sha256(Buffer.concat([Buffer.from(domain + "\0"), Buffer.from(input.transactionId, "hex"), index]));
}
const name = assetName("PassageProof:registry-id:v1", registrySeed);
const asset = { policyId: policy, assetName: name };

// Aiken uplc encode on (program 1.1.0 (lam arg arg)). Schema fixture only.
const flat = "010100200101";
const cbor = "46" + flat;
type Param = { name: string; type: string; value: string | typeof registrySeed | typeof asset; dataCbor: string };
const param = (name: string, type: string, value: Param["value"], dataCbor: string): Param =>
  ({ name, type, value, dataCbor });
const deploy = param("deploymentId", "bytes32", root, "5820" + root);
const magic = param("networkMagic", "u32", "1", "01");
const gov = param("governancePaymentKeyHash", "bytes28", governor, "581c" + governor);
const reg = param("registryValidatorHash", "bytes28", registryValidator, "581c" + registryValidator);
const doc = param("documentValidatorHash", "bytes28", documentValidator, "581c" + documentValidator);
const regAsset = param("registryAsset", "assetId", asset, "d8799f581c" + policy + "5820" + name + "ff");
const regInput = param("seed", "outputReference", registrySeed, "d8799f5820" + registrySeed.transactionId + "00ff");
const mintInput = param("seed", "outputReference", mintSeed, "d8799f5820" + mintSeed.transactionId + "1affffffffff");
const params = [
  [deploy, magic, gov],
  [regInput, reg, deploy, magic, gov],
  [regAsset, reg, deploy, magic, gov],
  [mintInput, doc, regAsset, reg, deploy, magic],
];
const hashes = [registryValidator, policy, documentValidator, "8c".repeat(28)];
const title = (index: number) => `${ids[index]}.${ids[index]!.endsWith("state") ? "spend" : "mint"}`;
const parameterTitle = (name: string) => name.replace(/[A-Z]/g, c => "_" + c.toLowerCase());

function blueprint() {
  const reference = (name: string) => ({ $ref: "#/definitions/" + name });
  const composite = (first: string, second: string, secondType: string) => ({
    anyOf: [{ dataType: "constructor", index: 0, fields: [
      { title: first, ...reference("ByteArray") },
      { title: second, ...reference(secondType) },
    ] }],
  });
  const types: Record<string, string> = { bytes28: "ByteArray", bytes32: "ByteArray", u32: "Int",
    outputReference: "state_codec~1SeedReference", assetId: "state_codec~1RegistryAsset" };
  return {
    preamble: { title: "Synthetic schema fixture", version: "0.0.0", plutusVersion: "v3",
      compiler: { name: "Aiken", version: "v1.1.24+bacbeb3" } },
    validators: ids.map((_, i) => ({
      title: title(i), compiledCode: cbor,
      parameters: params[i]!.map(p => ({ title: parameterTitle(p.name), schema: reference(types[p.type]!) })),
    })),
    definitions: {
      ByteArray: { dataType: "bytes" }, Int: { dataType: "integer" },
      "state_codec/SeedReference": composite("transaction_id", "output_index", "Int"),
      "state_codec/RegistryAsset": composite("policy_id", "asset_name", "ByteArray"),
    },
  };
}
function artifactBlueprint(value = blueprint()) {
  return artifact("contracts/cardano/plutus.json", ascii(JSON.stringify(value, null, 2)));
}
function fixture() {
  return structuredClone({
    schemaVersion: "1",
    protocolVersion: "1",
    plutusVersion: "v3",
    network: { name: "preprod", magic: "1", addressTag: "0" },
    deploymentId: root,
    governancePaymentKeyHash: governor,
    registrySeed,
    bootstrapTransactionId: "33".repeat(32),
    source: { revision: "21".repeat(20), treeSha256: "22".repeat(32) },
    toolchain: {
      compiler: { executable: "aiken", version: "v1.1.24+bacbeb3", sha256: "55".repeat(32) },
      stdlibVersion: "v4.0.0",
      locks: [artifact("contracts/cardano/aiken.lock", ascii('version = "v4.0.0"\n'))],
    },
    build: { workingDirectory: "contracts/cardano", argv: ["aiken", "build", "--trace-level", "silent"], flags: ["--trace-level", "silent"] },
    blueprint: artifactBlueprint(),
    templates: ids.map((id, i) => ({
      id, handler: id.endsWith("state") ? "spend" : "mint", sourcePath: `contracts/cardano/validators/${id}.ak`,
      blueprintTitle: title(i), parameterAbi: params[i]!.map(({ name, type }) => ({ name, type })),
      unappliedScript: { ...artifact(`fixtures/${id}.flat`, flat), serialization: "flat" },
    })),
    instances: ids.map((id, i) => ({
      template: id, parameters: params[i]!,
      appliedScript: { ...artifact(`fixtures/${id}.cbor`, cbor), serialization: "cbor" },
      scriptHash: hashes[i]!,
      ...(i === 0 || i === 2
        ? { address: "addr_test1" + "qpzry9".repeat(9) }
        : { policyId: hashes[i]!, assetName: i === 1 ? name : assetName("PassageProof:doc-id:v1", mintSeed) }),
    })),
  });
}

test("complete synthetic deployment manifest round trips with canonical JSON", () => {
  const input = fixture();
  const encoded = encodeManifest(input);
  assert.deepEqual(decodeManifest(encoded), input);
  assert.deepEqual(encodeManifest(Object.fromEntries(Object.entries(input).reverse())), encoded);
  assert.deepEqual(encodeManifest(decodeManifest(encoded)), encoded);
});

const invalid: [string, (m: ReturnType<typeof fixture>) => void][] = [
  ["missing blueprint", m => { Reflect.deleteProperty(m, "blueprint"); }],
  ["missing compiler checksum", m => { Reflect.deleteProperty(m.toolchain.compiler, "sha256"); }],
  ["missing source tree SHA", m => { Reflect.deleteProperty(m.source, "treeSha256"); }],
  ["nonimmutable source revision", m => { m.source.revision = "main"; }],
  ["missing bootstrap receipt", m => { Reflect.deleteProperty(m, "bootstrapTransactionId"); }],
  ["unsupported manifest version", m => { m.schemaVersion = "2"; }],
  ["unsupported protocol version", m => { m.protocolVersion = "2"; }],
  ["unsupported Plutus version", m => { m.plutusVersion = "v2"; }],
  ["wrong network", m => { m.network.magic = "2"; }],
  ["wrong address tag", m => { m.network.addressTag = "1"; }],
  ["missing build flags", m => { Reflect.deleteProperty(m.build, "flags"); }],
  ["build inconsistency", m => { m.build.flags.reverse(); }],
  ["missing lock", m => { m.toolchain.locks.length = 0; }],
  ["wrong lock checksum", m => { m.toolchain.locks[0]!.sha256 = "ff".repeat(32); }],
  ["unpinned stdlib", m => { m.toolchain.stdlibVersion = "latest"; }],
  ["missing template", m => { m.templates.pop(); }],
  ["template order", m => { m.templates.reverse(); }],
  ["missing unapplied bytes", m => { Reflect.deleteProperty(m.templates[0]!.unappliedScript, "bytesHex"); }],
  ["missing applied bytes", m => { Reflect.deleteProperty(m.instances[0]!.appliedScript, "bytesHex"); }],
  ["missing parameter encoding", m => { Reflect.deleteProperty(m.instances[0]!.parameters[0]!, "dataCbor"); }],
  ["template handler mismatch", m => { m.templates[0]!.handler = "mint"; }],
  ["template ABI reordering", m => { m.templates[0]!.parameterAbi.reverse(); }],
  ["template parameter type mismatch", m => { m.templates[0]!.parameterAbi[0]!.type = "bytes28"; }],
  ["blueprint parameter reorder", m => { const v = blueprint(); v.validators[3]!.parameters.reverse(); m.blueprint = artifactBlueprint(v); }],
  ["blueprint duplicate property", m => {
    const source = Buffer.from(m.blueprint.bytesHex, "hex").toString().replace('"preamble": {', '"preamble":{},"preamble": {');
    m.blueprint = artifact("contracts/cardano/plutus.json", ascii(source));
  }],
  ["wrong blueprint parameter type", m => {
    const v = blueprint(); v.definitions.Int.dataType = "bytes"; m.blueprint = artifactBlueprint(v);
  }],
  ["wrong blueprint constructor tag", m => {
    const v = blueprint(); v.definitions["state_codec/RegistryAsset"].anyOf[0]!.index = 1; m.blueprint = artifactBlueprint(v);
  }],
  ["wrong blueprint compiler pin", m => {
    const v = blueprint(); v.preamble.compiler.version = "v1.1.23"; m.blueprint = artifactBlueprint(v);
  }],
  ["blueprint Plutus version", m => { const v = blueprint(); v.preamble.plutusVersion = "v2"; m.blueprint = artifactBlueprint(v); }],
  ["missing blueprint handler", m => { m.templates[0]!.blueprintTitle = "missing"; }],
  ["unapplied code mismatch", m => { Object.assign(m.templates[0]!.unappliedScript, artifact("fixtures/other.flat", flat + "00")); }],
  ["unsafe artifact path", m => { m.blueprint.path = "../plutus.json"; }],
  ["artifact byte tampering", m => { m.blueprint.bytesHex += "00"; }],
  ["wrong script wrapping", m => { m.instances[0]!.appliedScript.serialization = "flat"; }],
  ["double CBOR wrapper", m => { Object.assign(m.instances[0]!.appliedScript, artifact("fixtures/double.cbor", "47" + cbor)); }],
  ["nonminimal script wrapper", m => { Object.assign(m.instances[0]!.appliedScript, artifact("fixtures/wide.cbor", "5806" + flat)); }],
  ["trailing wrapped bytes", m => { Object.assign(m.instances[0]!.appliedScript, artifact("fixtures/extra.cbor", cbor + "00")); }],
  ["wrong instance application order", m => { m.instances[0]!.parameters.reverse(); }],
  ["wrong parameter CBOR", m => { m.instances[0]!.parameters[1]!.dataCbor = "1801"; }],
  ["registry seed mismatch", m => { m.registrySeed = { ...m.registrySeed, outputIndex: "1" }; }],
  ["cross-deployment parameter substitution", m => { m.deploymentId = "77".repeat(32); }],
  ["registry validator mismatch", m => { m.instances[0]!.scriptHash = "88".repeat(28); }],
  ["duplicate document policy and seed", m => { m.instances.push(m.instances[3]!); }],
  ["policy identifier mismatch", m => { Object.assign(m.instances[3]!, { policyId: "11".repeat(28) }); }],
  ["asset name mismatch", m => { Object.assign(m.instances[3]!, { assetName: "11".repeat(32) }); }],
  ["mainnet address", m => { Object.assign(m.instances[0]!, { address: "addr1" + "qpzry9".repeat(9) }); }],
  ["unexpected property", m => { Object.assign(m, { extra: "untrusted" }); }],
];

for (const [name, mutate] of invalid) {
  test(`manifest rejects ${name}`, () => {
    const value = fixture();
    mutate(value);
    assert.throws(() => encodeManifest(value));
  });
}

test("manifest decoder requires one canonical UTF-8 JSON object", () => {
  const good = encodeManifest(fixture());
  for (const bad of [
    Buffer.concat([good, Buffer.from("\n")]),
    Buffer.concat([good, Buffer.from("{}")]),
    Buffer.concat([Buffer.from("efbbbf", "hex"), good]),
    Buffer.from(good.toString().replace('"schemaVersion":"1"', '"schemaVersion":"1","schemaVersion":"1"')),
    Buffer.from(good.toString().replace('"schemaVersion":"1"', '"schemaVersion":1')),
    Buffer.alloc(4 * 1024 * 1024 + 1, 32),
  ]) assert.throws(() => decodeManifest(bad));
});
