import { MAX_COUNTER, hex } from "./encoding.js";
import { constr, decodeData, encodeData, fieldsOf, type PlutusData } from "./plutus-data.js";

export type RegistryStatus = "active" | "suspended" | "revoked";
export type DocumentStatus = "active" | "revoked";
const REGISTRY = ["active", "suspended", "revoked"] as const;
const DOCUMENT = ["active", "revoked"] as const;

type Identity = {
  schemaVersion: 1n;
  deploymentId: string;
  registryPolicy: string;
  registryName: string;
};
export type RegistryDatum = Identity & {
  registryRevision: bigint;
  keyEpoch: bigint;
  documentPublicKey: string;
  transactionKeyHash: string;
  status: RegistryStatus;
  unsafeThroughEpoch: bigint | null;
};
export type DocumentDatum = Identity & {
  documentPolicy: string;
  documentName: string;
  revision: bigint;
  commitment: string;
  previousHeaderDigest: string;
  headerDigest: string;
  keyEpoch: bigint;
  status: DocumentStatus;
};

function uint(value: unknown, min = 0n): bigint {
  if (typeof value !== "bigint" || value < min || value > MAX_COUNTER) throw new Error("Datum integer out of range");
  return value;
}
function bytes(value: PlutusData, width: number): string {
  if (!(value instanceof Uint8Array) || value.length !== width) throw new Error("Wrong Data byte width");
  return Buffer.from(value).toString("hex");
}
function statusOf<T extends string>(value: PlutusData, statuses: readonly T[]): T {
  const tag = constructorTag(value);
  fieldsOf(value, tag, 0);
  const status = statuses[tag];
  if (status === undefined) throw new Error("Unknown status");
  return status;
}
function statusData<T extends string>(value: T, statuses: readonly T[]) {
  const tag = statuses.indexOf(value);
  if (tag < 0) throw new Error("Unknown status");
  return constr(tag);
}
function constructorTag(value: PlutusData): number {
  if (typeof value === "bigint" || value instanceof Uint8Array) throw new Error("Expected a constructor");
  return value.tag;
}
function identityData(value: Identity): PlutusData[] {
  if (value.schemaVersion !== 1n) throw new Error("Unsupported datum schema");
  return [1n, hex(value.deploymentId, 32), hex(value.registryPolicy, 28), hex(value.registryName, 32)];
}
function identityOf(f: readonly PlutusData[]): Identity {
  if (f[0] !== 1n) throw new Error("Unsupported datum schema");
  return { schemaVersion: 1n, deploymentId: bytes(f[1]!, 32), registryPolicy: bytes(f[2]!, 28), registryName: bytes(f[3]!, 32) };
}
function unsafeEpoch(value: bigint | null, current: bigint): bigint | null {
  if (value === null) return null;
  const epoch = uint(value);
  if (epoch > current) throw new Error("Unsafe epoch exceeds current epoch");
  return epoch;
}
export function encodeRegistryDatum(value: RegistryDatum): Buffer {
  const marker = unsafeEpoch(value.unsafeThroughEpoch, value.keyEpoch);
  return encodeData(constr(0, ...identityData(value), uint(value.registryRevision), uint(value.keyEpoch),
    hex(value.documentPublicKey, 32), hex(value.transactionKeyHash, 28), statusData(value.status, REGISTRY),
    marker === null ? constr(0) : constr(1, marker)));
}
export function decodeRegistryDatum(input: Uint8Array): RegistryDatum {
  const f = fieldsOf(decodeData(input), 0, 10);
  const keyEpoch = uint(f[5]);
  const marker = f[9]!;
  let through: bigint | null = null;
  if (constructorTag(marker) === 0) fieldsOf(marker, 0, 0);
  else through = uint(fieldsOf(marker, 1, 1)[0]);
  return { ...identityOf(f), registryRevision: uint(f[4]), keyEpoch, documentPublicKey: bytes(f[6]!, 32),
    transactionKeyHash: bytes(f[7]!, 28), status: statusOf(f[8]!, REGISTRY), unsafeThroughEpoch: unsafeEpoch(through, keyEpoch) };
}
export function encodeDocumentDatum(value: DocumentDatum): Buffer {
  return encodeData(constr(0, ...identityData(value), hex(value.documentPolicy, 28), hex(value.documentName, 32),
    uint(value.revision, 1n), hex(value.commitment, 32), hex(value.previousHeaderDigest, 32), hex(value.headerDigest, 32),
    uint(value.keyEpoch), statusData(value.status, DOCUMENT)));
}
export function decodeDocumentDatum(input: Uint8Array): DocumentDatum {
  const f = fieldsOf(decodeData(input), 0, 12);
  return { ...identityOf(f), documentPolicy: bytes(f[4]!, 28), documentName: bytes(f[5]!, 32), revision: uint(f[6], 1n),
    commitment: bytes(f[7]!, 32), previousHeaderDigest: bytes(f[8]!, 32), headerDigest: bytes(f[9]!, 32),
    keyEpoch: uint(f[10]), status: statusOf(f[11]!, DOCUMENT) };
}

export type RedeemerByPurpose = {
  registry_state: { action: "rotate"; newKeyProof: string } | { action: "suspend" | "resume" | "revoke" }
    | { action: "markCompromised"; throughEpoch: bigint };
  registry_bootstrap: { action: "bootstrap"; newKeyProof: string };
  document_state: { action: "revise"; signature: string } | { action: "revoke" };
  document_mint: { action: "issue"; signature: string };
};
export type ScriptPurpose = keyof RedeemerByPurpose;

const ABI = {
  registry_state: [["rotate", "newKeyProof"], ["suspend"], ["resume"], ["markCompromised", "throughEpoch"], ["revoke"]],
  registry_bootstrap: [["bootstrap", "newKeyProof"]],
  document_state: [["revise", "signature"], ["revoke"]],
  document_mint: [["issue", "signature"]],
} as const;
function actions(purpose: ScriptPurpose) {
  if (!Object.hasOwn(ABI, purpose)) throw new Error("Unsupported script purpose");
  return ABI[purpose];
}
export function encodeRedeemer<P extends ScriptPurpose>(purpose: P, value: RedeemerByPurpose[NoInfer<P>]): Buffer {
  const entries = actions(purpose);
  const tag = entries.findIndex(([action]) => action === value.action);
  const entry = entries[tag];
  if (!entry) throw new Error("Unsupported redeemer action for purpose");
  const field = entry[1];
  if (Object.keys(value).length !== (field ? 2 : 1)) throw new Error("Unexpected redeemer fields");
  if (!field) return encodeData(constr(tag));
  const payload: unknown = (value as Record<string, unknown>)[field];
  return encodeData(constr(tag, field === "throughEpoch" ? uint(payload) : hex(payload, 64)));
}
export function decodeRedeemer<P extends ScriptPurpose>(purpose: P, input: Uint8Array): RedeemerByPurpose[P] {
  const data = decodeData(input);
  const tag = constructorTag(data);
  const entry = actions(purpose)[tag];
  if (!entry) throw new Error("Unsupported redeemer tag for purpose");
  const [action, field] = entry;
  const f = fieldsOf(data, tag, field ? 1 : 0);
  // Each purpose indexes its own discriminants and payload meanings in ABI.
  return (field ? { action, [field]: field === "throughEpoch" ? uint(f[0]) : bytes(f[0]!, 64) }
    : { action }) as RedeemerByPurpose[P];
}
