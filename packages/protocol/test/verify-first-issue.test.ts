import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { deserializeTx } from "@meshsdk/core-cst";
import { commitment } from "../src/encoding.js";
import { PreprodProvider, type MintHistory } from "../src/cardano/preprod.js";
import { checkLocalDocument, firstIssue, verifyFirstIssue, verifyPublicPilot } from "../src/cardano/verify-first-issue.js";

type AssetRow = {
  tx_hash: string; tx_index: number; address: string; inline_datum: { bytes: string };
  is_spent: boolean;
  asset_list: { policy_id: string; asset_name: string; quantity: string }[];
};
type Fixture = {
  bootstrap: MintHistory; issue: MintHistory; registry: AssetRow; document: AssetRow;
  tip: { block_time: number; abs_slot: number; block_height: number; hash: string };
};
const original: Fixture = JSON.parse(readFileSync("packages/protocol/test/fixtures/preprod-first-issue-public.json", "utf8"));
const blueprint = readFileSync("evidence/p2.1/plutus-templates.json");
const expectedDigest = "26be98e67452376adcd7ce29ee945de2016216cb8d8958d90c1597850d4f4573";

function provider(f: Fixture, override: Record<string, unknown> = {}) {
  const request: typeof fetch = async (url, init) => {
    const normalized = new URL(String(url));
    assert.equal(normalized.origin, "https://preprod.koios.rest");
    assert.equal(init?.redirect, "error");
    const query = JSON.parse(String(init?.body ?? "{}"));
    const anchor = query._tx_hashes?.[0] === firstIssue.bootstrapTransactionId ? f.bootstrap : f.issue;
    const details = { tx_hash: anchor.hash, block_hash: anchor.block, block_height: anchor.height, absolute_slot: anchor.slot };
    const routes: Record<string, unknown> = {
      "genesis?select=networkmagic,networkid": [{ networkmagic: "1", networkid: "Testnet" }],
      tip: [f.tip],
      tx_info: [{ ...details, plutus_contracts: [{ script_hash: anchor.policy, valid_contract: anchor.validContract }] }],
      tx_cbor: [{ ...details, cbor: anchor.cbor }],
      tx_status: [{ tx_hash: anchor.hash, num_confirmations: anchor.depth }],
      "asset_utxos?limit=2": query._asset_list?.[0]?.[0] === original.bootstrap.policy ? [f.registry] : [f.document],
      ...override,
    };
    const key = normalized.pathname.slice("/api/v1/".length) + normalized.search;
    assert(Object.hasOwn(routes, key));
    return new Response(JSON.stringify(routes[key]));
  };
  return new PreprodProvider(request);
}

test("confirmed public bootstrap and issuance reach local verification with the independently audited header", async () => {
  let digest: string | undefined;
  const result = await verifyFirstIssue(provider(original), blueprint, header => {
    digest = header;
    throw new Error("This regression fixture deliberately contains no private opening");
  }, () => original.tip.block_time * 1000);
  assert.equal(digest, expectedDigest);
  assert.equal(result.result, "UNKNOWN");
});

function replaceBytes(cbor: string, old: string, replacement: string) {
  assert.equal(old.length, replacement.length);
  assert.equal(cbor.split(old).length, 2);
  return cbor.replace(old, replacement);
}
const mutate = [
  ["forged registry NFT", (f: Fixture) => { f.registry.asset_list[0]!.policy_id = "00".repeat(28); }, "INVALID", /expected singleton NFT/],
  ["incorrect document mint policy", (f: Fixture) => { f.document.asset_list[0]!.policy_id = "11".repeat(28); }, "INVALID", /expected singleton NFT/],
  ["incorrect document NFT name", (f: Fixture) => { f.document.asset_list[0]!.asset_name = "11".repeat(32); }, "INVALID", /expected singleton NFT/],
  ["substituted issuer-document key", (f: Fixture) => {
    const registered = "769e72b8b665f1f9ab16b8f9fd5246472f8432634e040f37d3c904bc27daa23f";
    f.bootstrap.cbor = replaceBytes(f.bootstrap.cbor, registered, "12".repeat(32));
  }, "UNKNOWN", /transaction bytes/],
  ["wrong-key signature in the mint redeemer", (f: Fixture) => {
    const witnesses = deserializeTx(f.issue.cbor).witnessSet();
    const old = witnesses.redeemers()!.values()[0]!.data().toCbor().slice(-130, -2);
    const wrong = witnesses.vkeys()!.values()[0]!.signature();
    f.issue.cbor = replaceBytes(f.issue.cbor, old, wrong);
  }, "INVALID", /Issuer document signature/],
  ["modified anchored commitment", (f: Fixture) => {
    f.issue.cbor = replaceBytes(f.issue.cbor, "53dd85bfe694079a770f64f981c2bbcd69d5ce4d15bab3b0a9c9dc33c9e71e35", "13".repeat(32));
  }, "UNKNOWN", /transaction bytes/],
  ["contradictory chain outcome", (f: Fixture) => { f.issue.validContract = false; }, "UNKNOWN", /mint outcome conflicts/],
  ["insufficient confirmation depth", (f: Fixture) => { f.issue.depth = 2; }, "UNKNOWN", /insufficiently confirmed/],
  ["inconsistent current document datum", (f: Fixture) => { f.document.inline_datum.bytes = f.registry.inline_datum.bytes; }, "UNKNOWN", /state conflicts/],
  ["spent document output returned as current", (f: Fixture) => { f.document.is_spent = true; }, "UNKNOWN", /missing, spent or ambiguous/],
  ["malformed issuance CBOR", (f: Fixture) => { f.issue.cbor = "84"; }, "UNKNOWN", /unavailable or malformed/],
  ["unsupported successor outref", (f: Fixture) => { f.document.tx_index = 2; }, "UNKNOWN", /successor verification/],
  ["stale Preprod tip", (f: Fixture) => { f.tip.block_time -= 121; f.tip.abs_slot -= 121; }, "UNKNOWN", /tip is stale/],
] as const;
for (const [name, change, verdict, reason] of mutate) {
  test(`independent verifier rejects ${name}`, async () => {
    const fixture = structuredClone(original);
    change(fixture);
    let opened = false;
    const result = await verifyFirstIssue(provider(fixture), blueprint, () => { opened = true; throw new Error("No local fixture"); },
      () => original.tip.block_time * 1000);
    assert.equal(opened, false);
    assert.equal(result.result, verdict);
    assert.match(result.reason, reason);
  });
}

test("missing, ambiguous, malformed and wrong-network evidence never verifies", async () => {
  for (const failure of [
    { tx_cbor: [] }, { tx_status: [] }, { "asset_utxos?limit=2": [] },
    { "asset_utxos?limit=2": [original.document, original.document] },
    { "genesis?select=networkmagic,networkid": [{ networkmagic: "2", networkid: "Testnet" }] },
  ]) {
    let opened = false;
    const result = await verifyFirstIssue(provider(original, failure), blueprint, () => { opened = true; throw new Error("No local fixture"); },
      () => original.tip.block_time * 1000);
    assert.equal(result.result, "UNKNOWN");
    assert.equal(opened, false);
  }
});

test("tip rollback observed during provider reads yields unknown", async () => {
  const reader = provider(original);
  let reads = 0;
  const result = await verifyFirstIssue({
    verificationTip: async () => {
      const tip = await reader.verificationTip();
      return reads++ === 0 ? tip : { ...tip, hash: "44".repeat(32) };
    },
    mintHistory: reader.mintHistory.bind(reader),
    assetOutputs: reader.assetOutputs.bind(reader),
  }, blueprint, () => { throw new Error("No local fixture"); }, () => original.tip.block_time * 1000);
  assert.deepEqual(result, { result: "UNKNOWN", reason: "Preprod tip changed inconsistently during verification" });
});

test("reject a modified PDF, altered opening or confidential commitment opening in wire bytes", () => {
  const pdf = Buffer.from("%PDF-1.4 synthetic fixture");
  const canonicalMetadata = Buffer.from(JSON.stringify({ byteLength: String(pdf.length), claimedIssuedAt: null,
    documentType: "offer", mediaType: "application/pdf", schemaVersion: "1" }));
  const opening = Buffer.alloc(32, 15);
  const local = { pdf, canonicalMetadata, opening };
  const digest = commitment(pdf, canonicalMetadata, opening).digest.toString("hex");
  checkLocalDocument(local, digest, [digest]);
  const changed = Buffer.from(pdf);
  changed[10] = changed.readUInt8(10) ^ 1;
  assert.throws(() => checkLocalDocument({ ...local, pdf: changed }, digest, []), /does not match/);
  assert.throws(() => checkLocalDocument({ ...local, pdf: pdf.subarray(1) }, digest, []), /length differs/);
  assert.throws(() => checkLocalDocument({ ...local, opening: Buffer.alloc(32, 16) }, digest, []), /does not match/);
  assert.throws(() => checkLocalDocument(local, digest, [opening.toString("hex")]), /Private document material/);
});


test("public pilot verification is separately typed and never claims a private file match",async()=>{
  const now=()=>original.tip.block_time*1000;
  const r=await verifyPublicPilot(provider(original),blueprint,1,now);
  assert.equal(r.status,"CONFIRMED");assert.equal(r.fileMatch,"unavailable");
  assert.equal(r.scope,"P2_PINNED_PILOT_PUBLIC_ONLY");
  assert(!JSON.stringify(r).includes("local PDF commitment"));
  assert.equal((await verifyPublicPilot(provider(original,{tx_cbor:[]}),blueprint,1,now)).status,"UNKNOWN");
  assert.equal((await verifyPublicPilot(provider(original),blueprint,1,()=>now()+121000)).status,"UNKNOWN");
});
