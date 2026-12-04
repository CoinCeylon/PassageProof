import { strict as assert } from "node:assert";
import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { test } from "node:test";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PublicIntentJournal } from "../src/cardano/public-journal.js";
import { reconcilePublicIntent } from "../src/cardano/journal-reconciliation.js";
import { CredentialType, Ed25519KeyHashHex, EnterpriseAddress, deserializeTx, blake2b, HexBlob } from "@meshsdk/core-cst";
import { applyLifecycleBootstrap, applyLifecycleDocument, buildUnsignedLifecycleBootstrap } from "../src/cardano/lifecycle-bootstrap.js";
import { enrollmentDigest, buildUnsignedRegistrySpend, buildUnsignedMint, buildUnsignedRevisionSpend, type BootstrapRequest } from "../src/cardano/bootstrap.js";
import { parseProtocolParameters, type ChainOutput } from "../src/cardano/preprod.js";
import { decodeRegistryDatum, decodeDocumentDatum, encodeRegistryDatum, encodeDocumentDatum, encodeRedeemer, type RegistryDatum, type DocumentDatum } from "../src/state-codec.js";
import { getUtxoMinLovelace } from "@meshsdk/transaction";
import { buildSyntheticFixture } from "../src/cardano/phase3-demo.js";
import { computeEnrollmentDigest, computeHeaderDigest } from "../src/cardano/lifecycle.js";
import { prepareSuccessor } from "../src/cardano/revision-state.js";
import { commitment, sha256 } from "../src/encoding.js";
import { verifyConfirmedLifecycleDocument } from "../src/cardano/document-history.js";
import { authenticateRegistryHistory } from "../src/cardano/registry-history.js";
import { attachReviewedPaymentWitnesses, rawTransactionParts, reviewSignedPaymentEnvelope } from "../src/cardano/payment-witnesses.js";
import { signDigest, rawPublicKey } from "../src/signature.js";

const bp = readFileSync("evidence/p3.1/plutus-templates.json");
const evidence = JSON.parse(readFileSync("evidence/p3.1/lifecycle-artifacts.json", "utf8"));
const paramsBytes = readFileSync("evidence/p2.2/preprod-protocol-parameters.json");
const params = parseProtocolParameters(JSON.parse(paramsBytes.toString("utf8")));
const fixture = JSON.parse(readFileSync("packages/protocol/test/fixtures/protocol-v1.json","utf8"));
const deployment = "42".repeat(32);
const governance = "41".repeat(28);
const seed = { txHash: "52".repeat(32), outputIndex: 0 };
const documentSeed = { txHash: "53".repeat(32), outputIndex: 0 };
const collateral = { txHash: "54".repeat(32), outputIndex: 1 };
const settings = { deploymentId: deployment, governancePaymentKeyHash: governance,
  issuerPaymentKeyHash: fixture.enrollment.input.newTransactionKeyHash as string,
  issuerPublicKey: fixture.enrollment.input.newDocumentPublicKey as string };
// Public RFC 8032 fixture only; not a live or funded key.
const pubFixtureSeed = "9d61b19deffd5a60ba844af492ec2cc4" + "4449c5697b326919703bac031cae7f60";
const key = createPrivateKey({ key: Buffer.from("302e020100300506032b657004220420" + pubFixtureSeed, "hex"), format: "der", type: "pkcs8" });
const s = applyLifecycleBootstrap(bp, seed, deployment, governance);
function output(ref: typeof seed, amount: bigint, signer: string): ChainOutput {
  return { ref, address: EnterpriseAddress.fromCredentials(0, { hash: Ed25519KeyHashHex(signer), type: CredentialType.KeyHash }).toAddress().toBech32().toString(),
    lovelace: amount, height: 970, spent: false, assets: [], hasDatum: false, hasReferenceScript: false };
}
const request = (): BootstrapRequest => ({
  chain: { tip: { hash: "71".repeat(32), epoch: 326, height: 1000, slot: 139288278, time: 1794971478 },
    parameters: params, parametersSha256: sha256(paramsBytes).toString("hex") },
  blueprint: bp, seed: output(seed, 25000000n, settings.issuerPaymentKeyHash),
  collateral: output(collateral, 10000000n, governance),
  settings: { ...settings, enrollmentProof: signDigest(enrollmentDigest(s, settings), key).toString("hex") },
});
test("P3 Mesh application reproduces all four independent Aiken/Python artifacts", () => {
  const d = applyLifecycleDocument(bp, seed, documentSeed, deployment, governance);
  for (const [i, a] of [s.registry, s.mint, d.state, d.mint].entries()) {
    assert.equal(a.hash, evidence.instances[i].scriptHash);
    assert.equal(a.single, evidence.instances[i].appliedScriptCborHex);
  }
  assert.equal(s.assetName, evidence.instances[1].assetName);
  assert.equal(d.name, evidence.instances[3].assetName);
  assert.notEqual(s.registry.hash, evidence.pilotRegistryHashForSameParameters);
  assert.notEqual(d.state.hash, evidence.pilotDocumentHashForSameParameters);
  assert.throws(() => applyLifecycleDocument(bp, seed, seed, deployment, governance), /seeds must differ/);
  assert.throws(() => applyLifecycleBootstrap(Buffer.concat([bp, Buffer.of(0)]), seed, deployment, governance), /Unpinned/);
});
test("P3 synthetic unsigned bootstrap executes with new registry address, exact output and no payment witnesses", async () => {
  const r = await buildUnsignedLifecycleBootstrap(request());
  const tx = deserializeTx(r.cbor);
  assert.equal(r.registryScriptHash, s.registry.hash);
  assert.equal(r.policyId, s.mint.hash);
  assert.equal(decodeRegistryDatum(Buffer.from(r.datumCbor, "hex")).keyEpoch, 0n);
  assert.equal(tx.witnessSet().vkeys()?.values().length ?? 0, 0);
  assert.equal(tx.body().outputs()[0]?.address().toBech32(), s.registry.address);
  assert(r.localExecution.mem <= r.budget.mem && r.localExecution.steps <= r.budget.steps);
  assert(r.estimatedSignedBytes <= params.maxTxSize);
  assert.deepEqual(r, await buildUnsignedLifecycleBootstrap(request()));
  console.log(JSON.stringify({ scope: "SYNTHETIC_LOCAL_NOT_DEPLOYED", bodyHash: r.bodyHash, unsignedBytes: r.unsignedBytes,
    estimatedSignedBytes: r.estimatedSignedBytes, fee: r.fee, localExecution: r.localExecution, budget: r.budget }));
});
test("P3 unsigned bootstrap rejects reused P2 blueprint, bad proof, and invalid funding", async () => {
  const r = request();
  await assert.rejects(buildUnsignedLifecycleBootstrap({ ...r, blueprint: readFileSync("evidence/p2.1/plutus-templates.json") }), /Unpinned/);
  await assert.rejects(buildUnsignedLifecycleBootstrap({ ...r, settings: { ...r.settings, enrollmentProof: "00".repeat(64) } }), /enrollment proof/);
  await assert.rejects(buildUnsignedLifecycleBootstrap({ ...r, seed: { ...r.seed, spent: true } }), /spent/);
});

test("P3 compiled lifecycle scripts execute full synthetic unsigned issue, revision, recovery and withdrawals", async () => {
  const req = request();
  const root = await buildUnsignedLifecycleBootstrap(req);
  const docScripts = applyLifecycleDocument(bp, seed, documentSeed, deployment, governance);
  const registryUnit = s.mint.hash + s.assetName;
  const documentUnit = docScripts.mint.hash + docScripts.name;
  const validity = { startSlot: req.chain.tip.slot, expirySlotExclusive: req.chain.tip.slot + 600 };
  const minState = (address: string, unit: string, datum: string, floor = 0n) => {
    const minimum = getUtxoMinLovelace({ address, amount: [{unit:"lovelace",quantity:"0"},{unit,quantity:"1"}], plutusData: datum }, params.coinsPerByte);
    return minimum > floor ? minimum : floor;
  };
  const state = (refHash: string, address: string, unit: string, lovelace: bigint): ChainOutput => ({
    ref: { txHash: refHash.repeat(32), outputIndex: 0 }, address, lovelace, height: 970, spent: false,
    assets: [{policy_id:unit.slice(0,56),asset_name:unit.slice(56),quantity:"1"}],hasDatum:true,hasReferenceScript:false,
  });
  const inputFor = (signer: string, other: string) => ({ chain:req.chain,
    seed:output({txHash:"61".repeat(32),outputIndex:0},25000000n,signer),
    collateral:output({txHash:"62".repeat(32),outputIndex:0},10000000n,other) });
  const results: Record<string, unknown> = {};
  const save = (label: string, x: {unsignedBytes:number;fee:string;localExecution:unknown}) => {
    results[label] = {unsignedBytes:x.unsignedBytes,fee:x.fee,execution:x.localExecution};
  };
  const initial = decodeRegistryDatum(Buffer.from(root.datumCbor,"hex"));
  const regOut = state("63",s.registry.address,registryUnit,BigInt(root.stateLovelace));
  const oldRegistry = {output:regOut,datum:root.datumCbor,unit:registryUnit};
  const registrySpend = async (label:string, prior:RegistryDatum, next:RegistryDatum, redeemer:string, signers:string[]) => {
    const priorCbor = encodeRegistryDatum(prior).toString("hex");
    const datum = encodeRegistryDatum(next).toString("hex");
    const minimum = minState(s.registry.address,registryUnit,datum,regOut.lovelace);
    const old = {...regOut,lovelace:minState(s.registry.address,registryUnit,priorCbor,regOut.lovelace)};
    const actualMin = minimum > old.lovelace ? minimum : old.lovelace;
    const tx = await buildUnsignedRegistrySpend({input:inputFor(governance,governance),state:s.registry,
      spend:{output:old,datum:priorCbor},datum,redeemer,unit:registryUnit,minimum:actualMin,requiredSigners:signers.sort(),validity});
    save(label,tx); return tx;
  };
  const suspended:RegistryDatum = {...initial,registryRevision:1n,status:"suspended"};
  await registrySpend("suspend",initial,suspended,encodeRedeemer("registry_state",{action:"suspend"}).toString("hex"),[governance]);
  const compromised:RegistryDatum = {...suspended,registryRevision:2n,unsafeThroughEpoch:0n};
  await registrySpend("compromise",suspended,compromised,encodeRedeemer("registry_state",{action:"markCompromised",throughEpoch:0n}).toString("hex"),[governance]);
  const newKey = buildSyntheticFixture().k1;
  const rotated:RegistryDatum = {...compromised,registryRevision:3n,keyEpoch:1n,documentPublicKey:newKey.pubHex,transactionKeyHash:newKey.walletHash};
  const proof = signDigest(computeEnrollmentDigest(1,deployment,s.mint.hash,s.assetName,1n,newKey.walletHash,newKey.pubHex),newKey.priv).toString("hex");
  await registrySpend("rotate",compromised,rotated,encodeRedeemer("registry_state",{action:"rotate",newKeyProof:proof}).toString("hex"),[governance,newKey.walletHash]);
  const resumed:RegistryDatum = {...rotated,registryRevision:4n,status:"active"};
  await registrySpend("resume",rotated,resumed,encodeRedeemer("registry_state",{action:"resume"}).toString("hex"),[governance]);
  const tombstone:RegistryDatum = {...resumed,registryRevision:5n,status:"revoked"};
  await registrySpend("revokeRegistry",resumed,tombstone,encodeRedeemer("registry_state",{action:"revoke"}).toString("hex"),[governance]);

  const issued:DocumentDatum = {schemaVersion:1n,deploymentId:deployment,registryPolicy:s.mint.hash,registryName:s.assetName,
    documentPolicy:docScripts.mint.hash,documentName:docScripts.name,revision:1n,commitment:"a1".repeat(32),
    previousHeaderDigest:"00".repeat(32),headerDigest:"00".repeat(32),keyEpoch:0n,status:"active"};
  issued.headerDigest = computeHeaderDigest(1,deployment,issued,"issue").toString("hex");
  const issueDatum = encodeDocumentDatum(issued).toString("hex");
  const issuer = settings.issuerPaymentKeyHash;
  const issueInput = {...inputFor(issuer,governance),seed:output(documentSeed,25000000n,issuer)};
  const mint = await buildUnsignedMint({input:issueInput,mint:docScripts.mint,state:docScripts.state,
    datum:issueDatum,unit:documentUnit,minimum:minState(docScripts.state.address,documentUnit,issueDatum),
    redeemer:encodeRedeemer("document_mint",{action:"issue",signature:signDigest(Buffer.from(issued.headerDigest,"hex"),key).toString("hex")}).toString("hex"),
    requiredSigners:[issuer,governance].sort(),reference:oldRegistry,validity});
  save("issue",mint);
  const docOut = state("64",docScripts.state.address,documentUnit,BigInt(mint.stateLovelace));
  const revised = prepareSuccessor(issued,"a2".repeat(32),0n);
  const revisedDatum = decodeDocumentDatum(Buffer.from(revised.datum,"hex"));
  const rev = await buildUnsignedRevisionSpend({input:inputFor(issuer,governance),state:docScripts.state,
    spend:{output:docOut,datum:issueDatum},reference:oldRegistry,datum:revised.datum,unit:documentUnit,
    minimum:minState(docScripts.state.address,documentUnit,revised.datum,docOut.lovelace),requiredSigners:[issuer,governance].sort(),
    redeemer:encodeRedeemer("document_state",{action:"revise",signature:signDigest(Buffer.from(revised.headerDigest,"hex"),key).toString("hex")}).toString("hex"),validity});
  save("revise",rev);
  const withdrawal = async (label:string,registry:RegistryDatum,by:string,prior:DocumentDatum,priorCbor:string,deposit:bigint) => {
    const next=encodeDocumentDatum({...prior,status:"revoked"}).toString("hex");
    const regCbor=encodeRegistryDatum(registry).toString("hex");
    const refState={output:state("65",s.registry.address,registryUnit,minState(s.registry.address,registryUnit,regCbor,regOut.lovelace)),datum:regCbor,unit:registryUnit};
    const r = await buildUnsignedRevisionSpend({input:inputFor(by,by),state:docScripts.state,
      spend:{output:{...docOut,lovelace:deposit},datum:priorCbor},reference:refState,datum:next,unit:documentUnit,
      minimum:minState(docScripts.state.address,documentUnit,next,deposit),requiredSigners:[by],
      redeemer:encodeRedeemer("document_state",{action:"revoke"}).toString("hex"),validity});
    save(label,r);
  };
  await withdrawal("issuerWithdrawal",initial,issuer,revisedDatum,revised.datum,BigInt(rev.stateLovelace));
  await withdrawal("governanceWithdrawalWhileSuspended",suspended,governance,issued,issueDatum,docOut.lovelace);
  console.log(JSON.stringify({scope:"SYNTHETIC_LOCAL_NOT_DEPLOYED",lifecycleExecution:results}));
});

test("payment witness assembly preserves exact tagged script and redeemer CBOR; rejects altered signatures", async () => {
  const gov = generateKeyPairSync("ed25519"), issuer = generateKeyPairSync("ed25519");
  const pub = [gov, issuer].map(k => rawPublicKey(k.publicKey).toString("hex"));
  const hashes = pub.map(k => blake2b.hash(HexBlob(k), 28));
  const req = request();
  const next = {...settings, governancePaymentKeyHash: hashes[0]!, issuerPaymentKeyHash: hashes[1]!};
  const scripts = applyLifecycleBootstrap(bp, seed, deployment, next.governancePaymentKeyHash);
  const candidate = await buildUnsignedLifecycleBootstrap({...req, settings: {...next, enrollmentProof: signDigest(enrollmentDigest(scripts,next),key).toString("hex")}, seed:output(seed,25000000n,next.issuerPaymentKeyHash),collateral:output(collateral,10000000n,next.governancePaymentKeyHash)});
  const ws = [gov,issuer].map((k,i)=>({publicKey:pub[i]!,signature:signDigest(Buffer.from(candidate.bodyHash,"hex"),k.privateKey).toString("hex")}));
  const signed=attachReviewedPaymentWitnesses(candidate.cbor,candidate.bodyHash,ws);
  const before=rawTransactionParts(candidate.cbor),after=rawTransactionParts(signed);
  assert.equal(after.body,before.body);
  assert(after.fields.get(0)?.startsWith("d90102"));
  after.fields.delete(0);assert.deepEqual(after.fields,before.fields);
  assert(signed.length/2<=candidate.estimatedSignedBytes);
  const observedSlot=candidate.validity.startSlot;
  const reviewed=reviewSignedPaymentEnvelope(candidate.cbor,signed,candidate.bodyHash,observedSlot);
  assert.deepEqual(reviewed,{bodyHash:candidate.bodyHash,observedSlot,expirySlotExclusive:candidate.validity.expirySlotExclusive,paymentSignatures:2});
  assert.throws(()=>reviewSignedPaymentEnvelope(candidate.cbor,signed,candidate.bodyHash,candidate.validity.expirySlotExclusive),/outside reviewed validity/);
  assert.throws(()=>reviewSignedPaymentEnvelope(candidate.cbor,candidate.cbor,candidate.bodyHash,observedSlot),/payment witnesses/);
  assert.throws(()=>attachReviewedPaymentWitnesses(candidate.cbor,candidate.bodyHash,[{...ws[0]!,signature:"00".repeat(64)},ws[1]!]));
  assert.throws(()=>attachReviewedPaymentWitnesses(candidate.cbor,candidate.bodyHash,[ws[0]!,ws[0]!]));
  assert.throws(()=>attachReviewedPaymentWitnesses(signed,candidate.bodyHash,ws));
  assert(before.fields.get(5)?.startsWith("a1"));
  assert(before.fields.get(7)?.startsWith("d90102"));
});

test("registry history authenticates signed bootstrap and suspension; fails closed on missing or changing evidence", async () => {
  const gov=generateKeyPairSync("ed25519"),issuer=generateKeyPairSync("ed25519");
  const pub=[gov,issuer].map(k=>rawPublicKey(k.publicKey).toString("hex"));
  const hashes=pub.map(k=>blake2b.hash(HexBlob(k),28));
  const req=request(), next={...settings,governancePaymentKeyHash:hashes[0]!,issuerPaymentKeyHash:hashes[1]!};
  const scripts=applyLifecycleBootstrap(bp,seed,deployment,next.governancePaymentKeyHash);
  const bootstrap=await buildUnsignedLifecycleBootstrap({...req,settings:{...next,enrollmentProof:signDigest(enrollmentDigest(scripts,next),key).toString("hex")},seed:output(seed,25000000n,next.issuerPaymentKeyHash),collateral:output(collateral,10000000n,next.governancePaymentKeyHash)});
  const sign=(hash:string,keys:typeof gov[])=>keys.map(k=>({publicKey:rawPublicKey(k.publicKey).toString("hex"),signature:signDigest(Buffer.from(hash,"hex"),k.privateKey).toString("hex")}));
  const bootSigned=attachReviewedPaymentWitnesses(bootstrap.cbor,bootstrap.bodyHash,sign(bootstrap.bodyHash,[gov,issuer]));
  const bootDatum=decodeRegistryDatum(Buffer.from(bootstrap.datumCbor,"hex"));
  const assets=[{policy_id:scripts.mint.hash,asset_name:scripts.assetName,quantity:"1"}];
  const bootOut={ref:{txHash:bootstrap.bodyHash,outputIndex:0},address:scripts.registry.address,lovelace:BigInt(bootstrap.stateLovelace),height:1000,spent:true,assets,hasDatum:true,hasReferenceScript:false};
  const nextDatum=encodeRegistryDatum({...bootDatum,registryRevision:1n,status:"suspended"}).toString("hex");
  const suspended=await buildUnsignedRegistrySpend({input:{chain:req.chain,seed:output({txHash:"67".repeat(32),outputIndex:0},25000000n,next.governancePaymentKeyHash),collateral:output(collateral,10000000n,next.governancePaymentKeyHash)},state:scripts.registry,spend:{output:{...bootOut,spent:false,height:970},datum:bootstrap.datumCbor},datum:nextDatum,redeemer:encodeRedeemer("registry_state",{action:"suspend"}).toString("hex"),unit:scripts.mint.hash+scripts.assetName,minimum:BigInt(bootstrap.stateLovelace),requiredSigners:[next.governancePaymentKeyHash],validity:{startSlot:req.chain.tip.slot,expirySlotExclusive:req.chain.tip.slot+600}});
  const suspendedSigned=attachReviewedPaymentWitnesses(suspended.cbor,suspended.bodyHash,sign(suspended.bodyHash,[gov]));
  const slot=req.chain.tip.slot+10,tip={hash:"7a".repeat(32),height:1008,slot,time:1655683200+slot};
  const root={deploymentId:deployment,governanceKeyHash:next.governancePaymentKeyHash,seed};
  const current={...bootOut,ref:{txHash:suspended.bodyHash,outputIndex:0},height:1001,spent:false,lovelace:BigInt(suspended.stateLovelace),inlineDatum:nextDatum,datumHash:blake2b.hash(HexBlob(nextDatum),32)};
  const history=new Map([[bootstrap.bodyHash,{hash:bootstrap.bodyHash,block:"7b".repeat(32),height:1000,slot:slot-8,depth:8,cbor:bootSigned,validContract:true,policy:scripts.mint.hash}],[suspended.bodyHash,{hash:suspended.bodyHash,block:"7c".repeat(32),height:1001,slot:slot-6,depth:7,cbor:suspendedSigned,validContract:true,policy:scripts.registry.hash}]]);
  const reader={verificationTip:async()=>tip,assetOutputs:async()=>[current],scriptHistory:async(h:string)=>{const item=history.get(h);if(!item)throw Error("missing");return item;},utxo:async()=>bootOut};
  const clock=()=>tip.time*1000;
  const result=await authenticateRegistryHistory(reader,bp,root,clock);
  assert.equal(result.result,"AUTHENTICATED",JSON.stringify(result.result==="AUTHENTICATED"?{}:result));
  if(result.result==="AUTHENTICATED"){assert.equal(result.analysis.current.status,"suspended");assert.equal(result.lineage.length,2);}
  assert.equal((await authenticateRegistryHistory({...reader,assetOutputs:async()=>[]},bp,root,clock)).result,"UNKNOWN");
  assert.equal((await authenticateRegistryHistory({...reader,scriptHistory:async()=>{throw Error("missing");}},bp,root,clock)).result,"UNKNOWN");
  assert.equal((await authenticateRegistryHistory({...reader,utxo:async()=>({...bootOut,lovelace:1n})},bp,root,clock)).result,"UNKNOWN");
  let reads=0;
  assert.equal((await authenticateRegistryHistory({...reader,verificationTip:async()=>({...tip,hash:++reads===1?tip.hash:"7d".repeat(32)})},bp,root,clock)).result,"UNKNOWN");
  assert.equal((await authenticateRegistryHistory(reader,bp,root,()=>clock()+121000)).result,"UNKNOWN");

  const ds=applyLifecycleDocument(bp,seed,documentSeed,deployment,root.governanceKeyHash);
  const fx=buildSyntheticFixture(),local={pdf:fx.pdf1,canonicalMetadata:fx.meta1,opening:fx.open1};
  const d:DocumentDatum={schemaVersion:1n,deploymentId:deployment,registryPolicy:scripts.mint.hash,registryName:scripts.assetName,documentPolicy:ds.mint.hash,documentName:ds.name,revision:1n,commitment:commitment(local.pdf,local.canonicalMetadata,local.opening).digest.toString("hex"),previousHeaderDigest:"00".repeat(32),headerDigest:"00".repeat(32),keyEpoch:0n,status:"active"};
  d.headerDigest=computeHeaderDigest(1,deployment,d,"issue").toString("hex");
  const inline=encodeDocumentDatum(d).toString("hex"),unit=ds.mint.hash+ds.name;
  const min=(datum:string)=>getUtxoMinLovelace({address:ds.state.address,amount:[{unit:"lovelace",quantity:"0"},{unit,quantity:"1"}],plutusData:datum},params.coinsPerByte);
  const input={chain:req.chain,seed:output(documentSeed,25000000n,next.issuerPaymentKeyHash),collateral:output(collateral,10000000n,next.governancePaymentKeyHash)};
  const validity={startSlot:req.chain.tip.slot,expirySlotExclusive:req.chain.tip.slot+600};
  const regRef={output:{...bootOut,spent:false,height:970},datum:bootstrap.datumCbor,unit:scripts.mint.hash+scripts.assetName};
  const mint=await buildUnsignedMint({input,mint:ds.mint,state:ds.state,datum:inline,unit,minimum:min(inline),redeemer:encodeRedeemer("document_mint",{action:"issue",signature:signDigest(Buffer.from(d.headerDigest,"hex"),key).toString("hex")}).toString("hex"),requiredSigners:hashes.slice().sort(),reference:regRef,validity});
  const docAssets=[{policy_id:ds.mint.hash,asset_name:ds.name,quantity:"1"}];
  const issued={ref:{txHash:mint.bodyHash,outputIndex:0},address:ds.state.address,lovelace:BigInt(mint.stateLovelace),height:1000,spent:false,assets:docAssets,hasDatum:true,hasReferenceScript:false,inlineDatum:inline,datumHash:blake2b.hash(HexBlob(inline),32)};
  history.set(mint.bodyHash,{hash:mint.bodyHash,block:"7b".repeat(32),height:1000,slot:slot-8,depth:8,cbor:attachReviewedPaymentWitnesses(mint.cbor,mint.bodyHash,sign(mint.bodyHash,[gov,issuer])),validContract:true,policy:ds.mint.hash});
  const revised=prepareSuccessor(d,commitment(fx.pdf2,fx.meta2,fx.open2).digest.toString("hex"),0n);
  const revision=await buildUnsignedRevisionSpend({input:{...input,seed:output({txHash:"69".repeat(32),outputIndex:0},25000000n,next.issuerPaymentKeyHash)},state:ds.state,spend:{output:{...issued,height:970},datum:inline},reference:regRef,datum:revised.datum,unit,minimum:min(revised.datum)>issued.lovelace?min(revised.datum):issued.lovelace,requiredSigners:hashes.slice().sort(),redeemer:encodeRedeemer("document_state",{action:"revise",signature:signDigest(Buffer.from(revised.headerDigest,"hex"),key).toString("hex")}).toString("hex"),validity});
  history.set(revision.bodyHash,{hash:revision.bodyHash,block:"7b".repeat(32),height:1000,slot:slot-8,depth:8,cbor:attachReviewedPaymentWitnesses(revision.cbor,revision.bodyHash,sign(revision.bodyHash,[gov,issuer])),validContract:true,policy:ds.state.hash});
  const revisedOut={...issued,ref:{txHash:revision.bodyHash,outputIndex:0},lovelace:BigInt(revision.stateLovelace),inlineDatum:revised.datum,datumHash:blake2b.hash(HexBlob(revised.datum),32)};
  const revoked=encodeDocumentDatum({...decodeDocumentDatum(Buffer.from(revised.datum,"hex")),status:"revoked"}).toString("hex");
  const withdrawal=await buildUnsignedRevisionSpend({input:{...input,seed:output({txHash:"70".repeat(32),outputIndex:0},25000000n,root.governanceKeyHash)},state:ds.state,spend:{output:{...revisedOut,height:970},datum:revised.datum},reference:{output:{...current,height:970},datum:nextDatum,unit:scripts.mint.hash+scripts.assetName},datum:revoked,unit,minimum:min(revoked)>revisedOut.lovelace?min(revoked):revisedOut.lovelace,requiredSigners:[root.governanceKeyHash],redeemer:encodeRedeemer("document_state",{action:"revoke"}).toString("hex"),validity});
  history.set(withdrawal.bodyHash,{hash:withdrawal.bodyHash,block:"7e".repeat(32),height:1002,slot:slot-4,depth:6,cbor:attachReviewedPaymentWitnesses(withdrawal.cbor,withdrawal.bodyHash,sign(withdrawal.bodyHash,[gov])),validContract:true,policy:ds.state.hash});
  const withdrawn={...revisedOut,ref:{txHash:withdrawal.bodyHash,outputIndex:0},height:1002,lovelace:BigInt(withdrawal.stateLovelace),inlineDatum:revoked,datumHash:blake2b.hash(HexBlob(revoked),32)};
  const docReader={...reader,assetOutputs:async(p:string)=>p===scripts.mint.hash?[current]:[revisedOut],utxo:async(r:typeof seed)=>r.txHash===bootstrap.bodyHash?bootOut:r.txHash===suspended.bodyHash?current:r.txHash===mint.bodyHash?{...issued,spent:true}:r.txHash===revision.bodyHash?{...revisedOut,spent:true}:(()=>{throw Error("missing UTxO")})()};
  const verdict=await verifyConfirmedLifecycleDocument(docReader,bp,root,documentSeed,1n,local,clock);
  assert.equal(verdict.result,"VALID",JSON.stringify(verdict));assert.equal(verdict.revisionStatus,"superseded");
  assert.equal((await verifyConfirmedLifecycleDocument(docReader,bp,root,documentSeed,1n,{...local,pdf:fx.pdf2},clock)).result,"INVALID");
  const ended=await verifyConfirmedLifecycleDocument({...docReader,assetOutputs:async(p:string)=>p===scripts.mint.hash?[current]:[withdrawn]},bp,root,documentSeed,1n,local,clock);
  assert.equal(ended.result,"REVOKED",JSON.stringify(ended));assert.equal(ended.revokedBy,"governance");
  assert.equal((await verifyConfirmedLifecycleDocument({...docReader,assetOutputs:async(p:string)=>p===scripts.mint.hash?[current]:[]},bp,root,documentSeed,1n,local,clock)).result,"UNKNOWN");
  const journalDir=mkdtempSync(join(tmpdir(),"pp-recovery-reader-"));
  try{
    const journal=new PublicIntentJournal(journalDir);
    const signed=history.get(withdrawal.bodyHash)!;
    const body=deserializeTx(signed.cbor).body();
    const inputs=body.inputs().values().map(x=>x.transactionId()+"#"+x.index());
    journal.prepare({bodyHash:withdrawal.bodyHash,envelopeHash:sha256(Buffer.from(signed.cbor,"hex")).toString("hex"),operation:"document-withdrawal",inputs,expirySlotExclusive:Number(body.ttl())});
    journal.markAttempt(withdrawal.bodyHash,sha256(Buffer.from(signed.cbor,"hex")).toString("hex"));
    const confirmedReader={...docReader,transactionPresent:async()=>true,assetOutputs:async()=>[withdrawn]};
    assert.equal(await reconcilePublicIntent(confirmedReader,journal,withdrawal.bodyHash,clock),"confirmed");
    assert.equal(await reconcilePublicIntent({...confirmedReader,scriptHistory:async()=>{throw Error("provider unavailable");}},journal,withdrawal.bodyHash,clock),"unknown");
    assert.equal(await reconcilePublicIntent(confirmedReader,journal,withdrawal.bodyHash,clock),"confirmed");
    assert.equal(await reconcilePublicIntent({...confirmedReader,transactionPresent:async()=>false,utxo:async(r)=>({...issued,ref:r,spent:false})},journal,withdrawal.bodyHash,clock),"unknown");
    assert.equal(await reconcilePublicIntent({...confirmedReader,transactionPresent:async()=>false,utxo:async(r)=>({...issued,ref:r,spent:true})},journal,withdrawal.bodyHash,clock),"conflict");
  }finally{rmSync(journalDir,{recursive:true,force:true});}
});
