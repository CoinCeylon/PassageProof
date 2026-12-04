import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { parseProtocolParameters, parseRef, PreprodProvider } from "../src/cardano/preprod.js";

const params = JSON.parse(readFileSync("evidence/p2.2/preprod-protocol-parameters.json", "utf8"));
const tx = "19".repeat(32), datum = "75".repeat(32), slot = 139288933;
const stamp = 1794972133;
const observed = [
  { hash: "12".repeat(32), abs_slot: slot, block_height: 100, block_time: stamp, epoch_no: 326 },
];
const utxo = {
  tx_hash: tx, tx_index: 0, is_spent: false, address: "fixture-address", value: "20000000",
  block_height: 97, asset_list: [], datum_hash: null, inline_datum: null, reference_script: null,
};

function provider(extra: Record<string, unknown> = {}) {
  const calls: { endpoint: string; body?: unknown }[] = [];
  const fixtures: Record<string, unknown> = {
    "genesis?select=networkmagic,networkid": [{ networkid: "Testnet", networkmagic: "1" }],
    tip: observed, cli_protocol_params: params, utxo_info: [utxo], datum_info: [{ datum_hash: datum, bytes: "d87980" }],
    tx_info: [{ tx_hash: tx, block_height: 80, reference_inputs: [{ tx_hash: tx, tx_index: 0 }] }],
    ...extra,
  };
  const fetcher: typeof fetch = async (request, init) => {
    const url = String(request);
    const prefix = "https://preprod.koios.rest/api/v1/";
    assert(url.startsWith(prefix));
    assert.equal(init?.redirect, "error");
    const endpoint = url.slice(prefix.length);
    assert(Object.hasOwn(fixtures, endpoint));
    if (init?.body) {
      assert.equal(init.method, "POST");
      calls.push({ endpoint, body: JSON.parse(init.body as string) });
    } else {
      calls.push({ endpoint });
    }
    return new Response(JSON.stringify(fixtures[endpoint]));
  };
  return { client: new PreprodProvider(fetcher), calls };
}

test("Preprod adapter ties current parameters to a fresh magic-1 testnet tip", async () => {
  const { client } = provider();
  const result = await client.snapshot(stamp * 1000 + 1000);
  assert.equal(result.tip.slot, slot);
  assert.equal(result.parameters.maxCollateralInputs, 3);
  assert.deepEqual(result.parameters.costModels.map(x => x.length), [332, 332, 350]);
  assert.match(result.parametersSha256, /^[0-9a-f]{64}$/);
});

test("Preprod adapter rejects Preview, ambiguous, future and stale tips", async () => {
  await assert.rejects(provider({
    "genesis?select=networkmagic,networkid": [{ networkid: "Testnet", networkmagic: "2" }],
  }).client.snapshot(stamp * 1000), /does not identify/);
  await assert.rejects(provider({ tip: [...observed, ...observed] }).client.snapshot(stamp * 1000), /Ambiguous/);
  await assert.rejects(provider().client.snapshot(stamp * 1000 + 121_000), /stale/);
  await assert.rejects(provider().client.snapshot(stamp * 1000 - 16_000), /future-dated/);
});

test("historical read requests reference inputs and datum bytes with extended output identity", async () => {
  const { client, calls } = provider();
  assert.deepEqual(await client.history(tx), { height: 80, references: [parseRef(`${tx}#0`)] });
  assert.equal((await client.utxo(parseRef(`${tx}#0`))).lovelace, 20_000_000n);
  assert.equal(await client.datum(datum), "d87980");
  assert.deepEqual(calls, [
    { endpoint: "tx_info", body: { _tx_hashes: [tx], _inputs: true, _scripts: true } },
    { endpoint: "utxo_info", body: { _utxo_refs: [`${tx}#0`], _extended: true } },
    { endpoint: "datum_info", body: { _datum_hashes: [datum] } },
  ]);
});

test("reject missing, mismatched and incomplete historical/provider data", async () => {
  const ref = parseRef(`${tx}#0`);
  await assert.rejects(provider({ utxo_info: [] }).client.utxo(ref), /unavailable/);
  await assert.rejects(provider({ utxo_info: [{ ...utxo, tx_index: 1 }] }).client.utxo(ref), /requested UTxO/);
  await assert.rejects(provider({ utxo_info: [{ ...utxo, is_spent: null }] }).client.utxo(ref), /spent status/);
  await assert.rejects(provider({ utxo_info: [{ ...utxo, value: 2e7 }] }).client.utxo(ref), /decimal/);
  await assert.rejects(provider({ tx_info: [{ tx_hash: tx, block_height: 80 }] }).client.history(tx), /unavailable/);
  await assert.rejects(provider({ datum_info: [{ datum_hash: "44".repeat(32), bytes: "00" }] }).client.datum(datum), /unavailable/);
});

test("malformed real protocol parameters and unsupported u32 references fail closed", () => {
  const broken = structuredClone(params);
  broken.costModels.PlutusV3[0] = 2 ** 53;
  assert.throws(() => parseProtocolParameters(broken), /inexact/);
  assert.throws(() => parseProtocolParameters({ ...params, maxTxSize: "16384" }), /integer/);
  assert.throws(() => parseRef(`${tx}#4294967296`));
  assert.throws(() => parseRef(`${tx}#01`));
  assert.throws(() => parseRef(`${tx.toUpperCase()}#0#0`));
});

test("read errors never fall back to a different network", async () => {
  let requests = 0;
  const fail: typeof fetch = async () => { requests++; return new Response("", { status: 429 }); };
  await assert.rejects(new PreprodProvider(fail).utxo(parseRef(`${tx}#0`)), /HTTP 429/);
  assert.equal(requests, 1);
});
