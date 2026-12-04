import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { eligibleOutputs, publicProfile } from "../src/cardano/preprod-wallet.js";
import { parseProtocolParameters, parseRef, PreprodProvider, type ChainOutput } from "../src/cardano/preprod.js";

// Public Ed25519 verification keys from RFC 8032 §7.1.
const roles = {
  "governance-payment": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  "issuer-payment": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
  "issuer-document": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
};
const deployment = "ab".repeat(32);
const profile = publicProfile(roles, deployment);
const ref = parseRef(`${"af".repeat(32)}#0`);
const seed: ChainOutput = { ref, address: profile.issuerAddress, lovelace: 10_000_000n,
  height: 97, spent: false, assets: [], hasDatum: false, hasReferenceScript: false };
const chain = {
  tip: { hash: "ef".repeat(32), epoch: 1, height: 100, slot: 100, time: 1 },
  parameters: parseProtocolParameters(JSON.parse(readFileSync("evidence/p2.2/preprod-protocol-parameters.json", "utf8"))),
  parametersSha256: "fd".repeat(32),
};

test("public Preprod profile separates both payment identities from the document key", () => {
  assert.equal(profile.networkMagic, 1);
  assert.equal(profile.deploymentId, deployment);
  assert.equal(profile.issuerPublicKey, roles["issuer-document"]);
  assert.notEqual(profile.governancePaymentKeyHash, profile.issuerPaymentKeyHash);
  assert.match(profile.governanceAddress, /^addr_test1v/);
  assert.match(profile.issuerAddress, /^addr_test1v/);
  assert.deepEqual(publicProfile(roles, deployment), profile);
});

test("public profile rejects duplicated roles, invalid encoding and unexpected fields", () => {
  assert.throws(() => publicProfile({ ...roles, "issuer-payment": roles["governance-payment"] }, deployment), /distinct/);
  assert.throws(() => publicProfile({ ...roles, "issuer-document": "00".repeat(32) }, deployment), /Ed25519/);
  assert.throws(() => publicProfile({ ...roles, unexpected: "value" }, deployment), /exactly three/);
  assert.throws(() => publicProfile(roles, deployment.toUpperCase()), /hex/);
});

test("funding prefilter selects only confirmed, owned, plain unspent ADA", () => {
  const ineligible: ChainOutput[] = [
    { ...seed, address: profile.governanceAddress }, { ...seed, spent: true }, { ...seed, height: 98 },
    { ...seed, lovelace: 0n }, { ...seed, assets: ["foreign token"] },
    { ...seed, hasDatum: true }, { ...seed, hasReferenceScript: true },
  ];
  assert.deepEqual(eligibleOutputs(profile.issuerAddress, chain, [...ineligible, seed]), [seed]);
});

test("Preprod discovery scope is fixed to the two requested addresses", async () => {
  const addresses = [profile.issuerAddress, profile.governanceAddress];
  const row = { tx_hash: ref.txHash, tx_index: ref.outputIndex, address: profile.issuerAddress, is_spent: false };
  const provider = (response: object[]) => new PreprodProvider(async (request, init) => {
    assert.equal(request, "https://preprod.koios.rest/api/v1/address_utxos?limit=33");
    assert.equal(init?.method, "POST");
    assert.deepEqual(JSON.parse(String(init?.body)), { _addresses: addresses, _extended: true });
    return Response.json(response);
  });
  assert.deepEqual(await provider([row]).addressOutputRefs(addresses), [ref]);
  assert.deepEqual(await provider([]).addressOutputRefs(addresses), []);
  await assert.rejects(provider([row]).addressOutputRefs([addresses[0]!, addresses[0]!]), /two dedicated/);
  await assert.rejects(provider([{ ...row, address: "other" }]).addressOutputRefs(addresses), /unrequested/);
  await assert.rejects(provider([{ ...row, is_spent: true }]).addressOutputRefs(addresses), /spent/);
  await assert.rejects(provider([row, row]).addressOutputRefs(addresses), /Duplicate/);
  await assert.rejects(provider(Array(33).fill(row)).addressOutputRefs(addresses), /Too many/);
});
