import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { MAX_COUNTER } from "../src/encoding.js";
import { constr, decodeData, encodeData } from "../src/plutus-data.js";
import {
  decodeDocumentDatum, decodeRedeemer, decodeRegistryDatum, encodeDocumentDatum,
  encodeRedeemer, encodeRegistryDatum,
  type DocumentDatum, type RegistryDatum, type RedeemerByPurpose, type ScriptPurpose,
} from "../src/state-codec.js";

type Family = "registry" | "document" | ScriptPurpose;
type Vector = { name: string; family: Family; cbor: string; value?: Record<string, string | null> };
const fixtures: { positive: Vector[]; malformedData: Vector[]; malformedCbor: Vector[];
  parameters: { name: string; values: [string, string]; cbor: string }[] } =
  JSON.parse(readFileSync("packages/protocol/test/fixtures/state-v1.json", "utf8"));
const counters = ["schemaVersion", "registryRevision", "revision", "keyEpoch", "unsafeThroughEpoch", "throughEpoch"];
const decode = (family: Family, cbor: Uint8Array) =>
  family === "registry" ? decodeRegistryDatum(cbor) :
  family === "document" ? decodeDocumentDatum(cbor) : decodeRedeemer(family, cbor);

for (const v of fixtures.positive) {
  test(`canonical Plutus Data: ${v.name}`, () => {
    const expected = Buffer.from(v.cbor, "hex");
    const input = Object.fromEntries(Object.entries(v.value!).map(([k, value]) =>
      [k, value !== null && counters.includes(k) ? BigInt(value) : value]));
    const decoded = decode(v.family, expected);
    assert.deepEqual(decoded, input);
    const encoded = v.family === "registry" ? encodeRegistryDatum(decoded as RegistryDatum) :
      v.family === "document" ? encodeDocumentDatum(decoded as DocumentDatum) :
      encodeRedeemer(v.family, decoded as RedeemerByPurpose[ScriptPurpose]);
    assert.deepEqual(encoded, expected);
    assert.deepEqual(encodeData(decodeData(expected)), expected);
  });
}
for (const v of [...fixtures.malformedData, ...fixtures.malformedCbor]) {
  test(`reject malformed Plutus Data: ${v.name}`, () =>
    assert.throws(() => decode(v.family, Buffer.from(v.cbor, "hex"))));
}

test("producer enforces numeric bounds and purpose-specific actions", () => {
  const state = decodeRegistryDatum(Buffer.from(fixtures.positive[0]!.cbor, "hex"));
  assert.throws(() => encodeRegistryDatum({ ...state, keyEpoch: MAX_COUNTER + 1n }));
  assert.throws(() => encodeRegistryDatum({ ...state, unsafeThroughEpoch: 1n }));
  assert.throws(() => encodeRegistryDatum({ ...state, documentPublicKey: "11" }));
  assert.throws(() => encodeRedeemer("registry_state", { action: "markCompromised", throughEpoch: -1n }));
  assert.throws(() => encodeRedeemer("document_mint", { action: "issue", signature: "abcd" }));
  assert.throws(() => encodeRedeemer("registry_bootstrap", { action: "issue", signature: "11".repeat(64) } as never));
  assert.throws(() => encodeRedeemer("document_state", { action: "revoke", signature: "11".repeat(64) } as never));
  assert.throws(() => decodeRedeemer("toString" as never, Buffer.from("d87980", "hex")));
  assert.throws(() => encodeData(constr(0, constr(0, constr(0, constr(0, constr(0, 0n)))))));
});

test("CBOR canonical integer and byte-string thresholds", () => {
  const values: [bigint, string][] = [
    [23n, "17"], [24n, "1818"], [255n, "18ff"], [256n, "190100"], [65535n, "19ffff"],
    [65536n, "1a00010000"], [4294967295n, "1affffffff"], [4294967296n, "1b0000000100000000"],
    [9007199254740993n, "1b0020000000000001"], [MAX_COUNTER, "1b7fffffffffffffff"],
  ];
  for (const [value, encoded] of values) {
    assert.equal(encodeData(value).toString("hex"), encoded);
    assert.equal(decodeData(Buffer.from(encoded, "hex")), value);
  }
  assert.equal(encodeData(Buffer.alloc(23))[0], 0x57);
  assert.deepEqual(encodeData(Buffer.alloc(24)).subarray(0, 2), Buffer.of(0x58, 24));
  assert.throws(() => encodeData(Buffer.alloc(65)));
  assert.throws(() => decodeData(Buffer.from("5f4101ff", "hex")));
});

test("composite manifest parameters match independent Aiken vectors", () => {
  for (const parameter of fixtures.parameters) {
    const [first, second] = parameter.values;
    const value = constr(0, Buffer.from(first, "hex"),
      parameter.name === "seed_reference" ? BigInt(second) : Buffer.from(second, "hex"));
    const expected = Buffer.from(parameter.cbor, "hex");
    assert.deepEqual(encodeData(value), expected);
    assert.deepEqual(encodeData(decodeData(expected)), expected);
  }
});
