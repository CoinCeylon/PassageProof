import { assetName, decimal, hex, sha256 } from "./encoding.js";
import { constr, encodeData, type PlutusData } from "./plutus-data.js";

const MAX_MANIFEST = 4 * 1024 * 1024;
const MAX_ARTIFACT = 1024 * 1024;
const U32 = 0xffffffffn;
type JsonObject = Record<string, unknown>;
type Artifact = { path: string; bytesHex: string; sha256: string };
type ScriptArtifact = Artifact & { serialization: "flat" | "cbor" };
type Seed = { transactionId: string; outputIndex: string };
type RegistryAsset = { policyId: string; assetName: string };
const templateOrder = ["registry_state", "registry_bootstrap", "document_state", "document_mint"] as const;
type TemplateId = typeof templateOrder[number];
const ABI = {
  registry_state: [["deploymentId", "bytes32"], ["networkMagic", "u32"], ["governancePaymentKeyHash", "bytes28"]],
  registry_bootstrap: [["seed", "outputReference"], ["registryValidatorHash", "bytes28"], ["deploymentId", "bytes32"],
    ["networkMagic", "u32"], ["governancePaymentKeyHash", "bytes28"]],
  document_state: [["registryAsset", "assetId"], ["registryValidatorHash", "bytes28"], ["deploymentId", "bytes32"],
    ["networkMagic", "u32"], ["governancePaymentKeyHash", "bytes28"]],
  document_mint: [["seed", "outputReference"], ["documentValidatorHash", "bytes28"], ["registryAsset", "assetId"],
    ["registryValidatorHash", "bytes28"], ["deploymentId", "bytes32"], ["networkMagic", "u32"]],
} as const;
type ParameterType = typeof ABI[TemplateId][number][1];
type Parameter = { name: string; type: ParameterType; value: string | Seed | RegistryAsset; dataCbor: string };
type Template = {
  id: TemplateId; handler: "spend" | "mint"; sourcePath: string; blueprintTitle: string;
  parameterAbi: { name: string; type: ParameterType }[]; unappliedScript: ScriptArtifact;
};
type Instance = {
  template: TemplateId; parameters: Parameter[]; appliedScript: ScriptArtifact; scriptHash: string;
  address?: string; policyId?: string; assetName?: string;
};
export type DeploymentManifestV1 = {
  schemaVersion: "1"; protocolVersion: "1"; plutusVersion: "v3";
  network: { name: "preprod"; magic: "1"; addressTag: "0" };
  deploymentId: string; governancePaymentKeyHash: string;
  registrySeed: Seed; bootstrapTransactionId: string;
  source: { revision: string; treeSha256: string };
  toolchain: { compiler: { executable: string; version: string; sha256: string }; stdlibVersion: string; locks: Artifact[] };
  build: { workingDirectory: string; argv: string[]; flags: string[] };
  blueprint: Artifact;
  templates: Template[];
  instances: Instance[];
};

function object(value: unknown): JsonObject {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected a manifest object");
  return value as JsonObject;
}
function record(value: unknown, fields: readonly string[]): JsonObject {
  const result = object(value);
  if (Object.keys(result).length !== fields.length || !fields.every(k => Object.hasOwn(result, k))) {
    throw new Error("Unexpected manifest object fields");
  }
  return result;
}
function str(value: unknown, max = 256): string {
  if (typeof value !== "string" || !value.length || value.length > max ||
      !value.isWellFormed() || /[\x00-\x1f\x7f]/u.test(value)) throw new Error("Invalid manifest string");
  return value;
}
function literal(value: unknown, expected: string): void {
  if (value !== expected) throw new Error("Unsupported or inconsistent manifest value");
}
function array(value: unknown, min: number, max: number): unknown[] {
  if (!Array.isArray(value) || value.length < min || value.length > max) throw new Error("Invalid manifest array");
  return value;
}
function path(value: unknown): string {
  const file = str(value);
  if (!file.split("/").every(part => /^[A-Za-z0-9_.-]+$/.test(part) && part !== "." && part !== "..")) {
    throw new Error("Expected a portable repository-relative path");
  }
  return file;
}
function bytes(value: unknown, max = MAX_ARTIFACT): Buffer {
  if (typeof value !== "string" || value.length < 2 || value.length % 2 || value.length > max * 2) {
    throw new Error("Invalid artifact size");
  }
  return hex(value, value.length / 2);
}
function artifact(value: JsonObject): Buffer {
  path(value.path);
  const raw = bytes(value.bytesHex);
  if (!sha256(raw).equals(hex(value.sha256, 32))) throw new Error("Artifact digest mismatch");
  return raw;
}

function cborScriptPayload(raw: Buffer): Buffer {
  const initial = raw[0]!;
  const info = initial & 31;
  if (initial >> 5 !== 2 || info > 26) throw new Error("Expected one definite CBOR byte string");
  const width = info < 24 ? 0 : [1, 2, 4][info - 24]!;
  if (raw.length <= width) throw new Error("Truncated script wrapper");
  const size = width === 0 ? info : raw.readUIntBE(1, width);
  const min = [0, 24, 256, 0, 65536][width]!;
  if (size < min || size === 0 || size + width + 1 !== raw.length) throw new Error("Wrong script wrapping");
  return raw.subarray(width + 1);
}
function script(value: unknown): Buffer {
  const a = record(value, ["path", "bytesHex", "sha256", "serialization"]);
  const raw = artifact(a);
  if (a.serialization !== "flat" && a.serialization !== "cbor") throw new Error("Unknown script serialization layer");
  const payload = a.serialization === "flat" ? raw : cborScriptPayload(raw);
  // Validate the supported Flat program-version header. Full decoding/application belongs to P2.
  if (payload.length < 4 || payload[0] !== 1 || (payload[1] !== 0 && payload[1] !== 1) || payload[2] !== 0) {
    throw new Error("Unsupported Flat program header or double wrapping");
  }
  return payload;
}
function seed(value: unknown): Seed {
  const s = record(value, ["transactionId", "outputIndex"]);
  hex(s.transactionId, 32);
  decimal(s.outputIndex, U32);
  return s as Seed;
}
function asset(value: unknown): RegistryAsset {
  const a = record(value, ["policyId", "assetName"]);
  hex(a.policyId, 28);
  hex(a.assetName, 32);
  return a as RegistryAsset;
}
function parameterData(type: ParameterType, value: unknown): PlutusData {
  switch (type) {
    case "bytes28": return hex(value, 28);
    case "bytes32": return hex(value, 32);
    case "u32": return decimal(value, U32);
    case "outputReference": {
      const s = seed(value);
      return constr(0, hex(s.transactionId, 32), decimal(s.outputIndex, U32));
    }
    case "assetId": {
      const a = asset(value);
      return constr(0, hex(a.policyId, 28), hex(a.assetName, 32));
    }
  }
}

function parseBlueprint(raw: Buffer): JsonObject {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const parsed = object(JSON.parse(text));
  // JSON.parse checks grammar. This token pass detects duplicate decoded property names.
  const scopes: (Set<string> | null)[] = [];
  const tokens = /"(?:[^"\\]|\\.)*"|[{}\[\]]/gs;
  const colon = /[ \t\r\n]*:/y;
  for (const token of text.matchAll(tokens)) {
    const spelling = token[0];
    if (spelling === "{" || spelling === "[") scopes.push(spelling === "{" ? new Set() : null);
    else if (spelling === "}" || spelling === "]") scopes.pop();
    else {
      colon.lastIndex = token.index + spelling.length;
      if (!colon.test(text)) continue;
      const keys = scopes.at(-1);
      const key = JSON.parse(spelling) as string;
      if (!keys || keys.has(key) || !key.isWellFormed()) throw new Error("Ambiguous blueprint property");
      keys.add(key);
    }
  }
  return parsed;
}

function schemaNode(value: unknown, definitions: JsonObject, depth = 0): JsonObject {
  if (depth > 8) throw new Error("Blueprint reference depth exceeded");
  const schema = object(value);
  if (!Object.hasOwn(schema, "$ref")) return schema;
  const ref = str(schema.$ref);
  const prefix = "#/definitions/";
  if (!ref.startsWith(prefix)) throw new Error("Expected a local blueprint reference");
  const target = ref.slice(prefix.length).replace(/~1/g, "/").replace(/~0/g, "~");
  if (!Object.hasOwn(definitions, target)) throw new Error("Unresolved blueprint reference");
  return schemaNode(definitions[target], definitions, depth + 1);
}

function checkParameterSchema(type: ParameterType, node: unknown, definitions: JsonObject): void {
  const schema = schemaNode(node, definitions);
  if (type === "bytes28" || type === "bytes32" || type === "u32") {
    literal(schema.dataType, type === "u32" ? "integer" : "bytes");
    return;
  }
  const constructor = object(array(schema.anyOf, 1, 1)[0]);
  literal(constructor.dataType, "constructor");
  if (constructor.index !== 0) throw new Error("Wrong blueprint parameter constructor tag");
  const fields = array(constructor.fields, 2, 2).map(object);
  const names = type === "outputReference" ? ["transaction_id", "output_index"] : ["policy_id", "asset_name"];
  fields.forEach((field, index) => {
    literal(field.title, names[index]!);
    const expected = type === "outputReference" && index === 1 ? "integer" : "bytes";
    literal(schemaNode(field, definitions).dataType, expected);
  });
}

/** Canonical JCS subset. The validated manifest transports integers as strings. */
function canonical(value: unknown, depth = 0): string {
  if (depth > 16) throw new Error("Manifest nesting limit exceeded");
  if (typeof value === "string" && value.isWellFormed()) return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(v => canonical(v, depth + 1)).join(",") + "]";
  if (value && typeof value === "object") {
    const object = value as JsonObject;
    return "{" + Object.keys(object).sort().map(k => canonical(k, depth + 1) + ":" + canonical(object[k], depth + 1)).join(",") + "}";
  }
  throw new Error("Unsupported manifest JSON type");
}

function validate(value: unknown): asserts value is DeploymentManifestV1 {
  const m = record(value, ["schemaVersion", "protocolVersion", "plutusVersion", "network", "deploymentId",
    "governancePaymentKeyHash", "registrySeed", "bootstrapTransactionId", "source", "toolchain", "build",
    "blueprint", "templates", "instances"]);
  literal(m.schemaVersion, "1");
  literal(m.protocolVersion, "1");
  literal(m.plutusVersion, "v3");
  const network = record(m.network, ["name", "magic", "addressTag"]);
  literal(network.name, "preprod");
  literal(network.magic, "1");
  literal(network.addressTag, "0");
  hex(m.deploymentId, 32);
  hex(m.governancePaymentKeyHash, 28);
  hex(m.bootstrapTransactionId, 32);
  const registrySeed = seed(m.registrySeed);
  const src = record(m.source, ["revision", "treeSha256"]);
  hex(src.revision, 20);
  hex(src.treeSha256, 32);
  const tools = record(m.toolchain, ["compiler", "stdlibVersion", "locks"]);
  const compiler = record(tools.compiler, ["executable", "version", "sha256"]);
  literal(compiler.executable, "aiken");
  if (!/^v[0-9]+\.[0-9]+\.[0-9]+(?:\+[a-z0-9]+)?$/.test(str(compiler.version)) ||
      !/^v[0-9]+\.[0-9]+\.[0-9]+$/.test(str(tools.stdlibVersion))) throw new Error("Expected pinned tool versions");
  hex(compiler.sha256, 32);
  const locks = array(tools.locks, 1, 8).map(value => {
    const lock = record(value, ["path", "bytesHex", "sha256"]);
    artifact(lock);
    return lock.path;
  });
  if (new Set(locks).size !== locks.length || !locks.includes("contracts/cardano/aiken.lock")) {
    throw new Error("Missing Aiken lock or duplicate dependency locks");
  }
  const build = record(m.build, ["workingDirectory", "argv", "flags"]);
  path(build.workingDirectory);
  const argv = array(build.argv, 2, 32);
  argv.forEach(v => str(v));
  literal(argv[0], "aiken");
  literal(argv[1], "build");
  const flags = array(build.flags, 0, 30);
  flags.forEach(v => str(v));
  if (JSON.stringify(argv.slice(2)) !== JSON.stringify(flags)) throw new Error("Build flags do not match argv");
  const blueprintRaw = artifact(record(m.blueprint, ["path", "bytesHex", "sha256"]));
  const blueprint = parseBlueprint(blueprintRaw);
  const preamble = object(blueprint.preamble);
  literal(preamble.plutusVersion, "v3");
  const compilerInfo = object(preamble.compiler);
  literal(compilerInfo.name, "Aiken");
  literal(compilerInfo.version, String(compiler.version));
  const definitions = object(blueprint.definitions);
  const entries = new Map<string, JsonObject>();
  for (const entry of array(blueprint.validators, 4, 64)) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) throw new Error("Invalid blueprint validator");
    const item = entry as JsonObject;
    const title = str(item.title);
    if (entries.has(title)) throw new Error("Duplicate blueprint title");
    entries.set(title, item);
  }

  const seen = new Set<string>();
  array(m.templates, 4, 4).forEach((value, i) => {
    const t = record(value, ["id", "handler", "sourcePath", "blueprintTitle", "parameterAbi", "unappliedScript"]);
    const id = templateOrder[i]!;
    literal(t.id, id);
    literal(t.handler, id.endsWith("state") ? "spend" : "mint");
    path(t.sourcePath);
    const title = str(t.blueprintTitle);
    if (seen.has(title) || !title.endsWith("." + String(t.handler))) throw new Error("Invalid linked handler");
    seen.add(title);
    const linked = entries.get(title);
    if (!linked) throw new Error("Blueprint handler missing");
    const unapplied = script(t.unappliedScript);
    if (!unapplied.equals(cborScriptPayload(bytes(linked.compiledCode)))) throw new Error("Blueprint script mismatch");
    const abi = ABI[id];
    array(t.parameterAbi, abi.length, abi.length).forEach((value, j) => {
      const field = record(value, ["name", "type"]);
      literal(field.name, abi[j]![0]);
      literal(field.type, abi[j]![1]);
    });
    array(linked.parameters, abi.length, abi.length).forEach((value, j) => {
      if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid blueprint parameter");
      const parameter = value as JsonObject;
      literal(parameter.title, abi[j]![0].replace(/[A-Z]/g, c => "_" + c.toLowerCase()));
      checkParameterSchema(abi[j]![1], parameter.schema, definitions);
    });
  });

  const base = { deploymentId: m.deploymentId, networkMagic: network.magic, governancePaymentKeyHash: m.governancePaymentKeyHash };
  let registryValidatorHash: unknown;
  let documentValidatorHash: unknown;
  let registryAsset: RegistryAsset | undefined;
  const seeds = new Set<string>([registrySeed.transactionId + "#" + registrySeed.outputIndex]);
  const documentPolicies = new Set<string>();
  array(m.instances, 4, 256).forEach((value, index) => {
    const id = templateOrder[Math.min(index, 3)]!;
    const spend = id.endsWith("state");
    const i = record(value, ["template", "parameters", "appliedScript", "scriptHash",
      ...(spend ? ["address"] : ["policyId", "assetName"])]);
    literal(i.template, id);
    script(i.appliedScript);
    hex(i.scriptHash, 28);
    const abi = ABI[id];
    const params = array(i.parameters, abi.length, abi.length);
    const mintSeed = id === "document_mint"
      ? seed(record(params[0], ["name", "type", "value", "dataCbor"]).value) : registrySeed;
    const expected: JsonObject = { ...base, registryValidatorHash, documentValidatorHash, registryAsset, seed: mintSeed };
    params.forEach((value, j) => {
      const p = record(value, ["name", "type", "value", "dataCbor"]);
      const [name, type] = abi[j]!;
      literal(p.name, name);
      literal(p.type, type);
      const data = encodeData(parameterData(type, p.value));
      if (!data.equals(encodeData(parameterData(type, expected[name]))) || !data.equals(bytes(p.dataCbor, 1024))) {
        throw new Error("Parameter value or CBOR mismatch");
      }
    });
    if (spend) {
      if (!/^addr_test1[02-9ac-hj-np-z]{20,150}$/.test(str(i.address))) throw new Error("Expected Preprod address format");
      if (id === "registry_state") registryValidatorHash = i.scriptHash;
      else documentValidatorHash = i.scriptHash;
    } else {
      literal(i.policyId, String(i.scriptHash));
      const kind = id === "registry_bootstrap" ? "registry" : "document";
      literal(i.assetName, assetName(kind, mintSeed.transactionId, mintSeed.outputIndex).digest.toString("hex"));
      const issued = asset({ policyId: i.policyId, assetName: i.assetName });
      if (kind === "registry") registryAsset = issued;
      else {
        const seedId = mintSeed.transactionId + "#" + mintSeed.outputIndex;
        if (seeds.has(seedId) || documentPolicies.has(issued.policyId)) throw new Error("Duplicate document seed or policy");
        seeds.add(seedId);
        documentPolicies.add(issued.policyId);
      }
    }
  });
}

export function encodeManifest(value: unknown): Buffer {
  const data = Buffer.from(canonical(value), "utf8");
  decodeManifest(data);
  return data;
}

export function decodeManifest(input: Uint8Array): DeploymentManifestV1 {
  if (input.length > MAX_MANIFEST) throw new Error("Manifest exceeds size limit");
  const data = Buffer.from(input);
  const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data));
  // Re-encoding compares the original bytes, so duplicate decoded keys, whitespace and alternate escapes fail.
  if (!data.equals(Buffer.from(canonical(value), "utf8"))) throw new Error("Noncanonical manifest JSON");
  validate(value);
  return value;
}
