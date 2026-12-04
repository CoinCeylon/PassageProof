import { AssetId, blake2b, deserializeTx, HexBlob, RedeemerTag } from "@meshsdk/core-cst";
import { verifyDigest } from "../signature.js";
import { decodeRedeemer, decodeRegistryDatum } from "../state-codec.js";
import { applyLifecycleBootstrap } from "./lifecycle-bootstrap.js";
import { analyzeRegistryLineage, MAX_LIFECYCLE_TRANSITIONS, type RegistryTransition } from "./lifecycle.js";
import { parseRef, type PreprodProvider, type ChainOutput, type TxRef, type VerificationTip } from "./preprod.js";

export type RegistryRoot = { deploymentId: string; governanceKeyHash: string; seed: TxRef };
type Reader = Pick<PreprodProvider,"verificationTip"|"scriptHistory"|"assetOutputs"|"utxo">;
type Result = { result: "AUTHENTICATED"; lineage: RegistryTransition[]; tip: VerificationTip; analysis: Extract<ReturnType<typeof analyzeRegistryLineage>,{status:"ok"}> } | { result: "UNKNOWN"|"INVALID"; reason: string };
class Invalid extends Error {}
function requireEvidence(ok:unknown, message:string): asserts ok { if(!ok)throw Error(message); }
function valid(ok:unknown,message:string): asserts ok { if(!ok)throw new Invalid(message); }
const ref=(r:TxRef)=>r.txHash+"#"+r.outputIndex;
const singleton=(assets:unknown[],policy:string,name:string)=>{
 const a=assets[0] as {policy_id?:string;asset_name?:string;quantity?:string}|undefined;
 return assets.length===1&&a?.policy_id===policy&&a.asset_name===name&&a.quantity==="1";
};
function fresh(t:VerificationTip,now:number) {
 requireEvidence(/^[a-f0-9]{64}$/.test(t.hash)&&Number.isSafeInteger(t.height)&&Number.isSafeInteger(t.slot)&&t.time===1655683200+t.slot&&now/1000-t.time>=-15&&now/1000-t.time<=120,"Stale or inconsistent Preprod tip");
}
// Trust root must be independently configured, never taken from a portable bundle.
// This authenticates registry history against the hosted provider's confirmed ledger view,
// not against a locally synchronized full node. No keys or submission methods.
export async function authenticateRegistryHistory(reader:Reader,blueprint:Uint8Array,root:RegistryRoot,clock=Date.now):Promise<Result> {
 try {
  const scripts=applyLifecycleBootstrap(blueprint,root.seed,root.deploymentId,root.governanceKeyHash);
  const policy=scripts.mint.hash,name=scripts.assetName,unit=AssetId(policy+name);
  const tip=await reader.verificationTip();fresh(tip,clock());
  const [current,...extra]=await reader.assetOutputs(policy,name);
  requireEvidence(current&&!extra.length&&!current.spent&&current.ref.outputIndex===0,"Registry singleton absent or ambiguous");
  valid(singleton(current.assets,policy,name)&&current.address===scripts.registry.address&&!current.hasReferenceScript,"Wrong registry singleton");
  let cursor=current.ref;
  const descending:{step:RegistryTransition;inline:string;lovelace:bigint;height:number;slot:number;block:string}[]=[];
  const seen=new Set<string>();
  const spentOutputs=new Map<string,ChainOutput>();
  for(;;) {
   requireEvidence(cursor.outputIndex===0&&!seen.has(ref(cursor))&&seen.size<MAX_LIFECYCLE_TRANSITIONS,"Missing, cyclic or over-limit history");
   seen.add(ref(cursor));
   const h=await reader.scriptHistory(cursor.txHash),tx=deserializeTx(h.cbor),b=tx.body(),w=tx.witnessSet();
   requireEvidence(h.hash===cursor.txHash&&b.hash().toString()===cursor.txHash&&tx.toCbor()===h.cbor&&h.depth>=3&&tip.height-h.height>=3&&h.slot<=tip.slot&&tx.isValid()===h.validContract,"Unconfirmed or contradictory registry transaction");
   valid(tx.isValid()&&b.networkId()===0&&!tx.auxiliaryData()&&!b.auxiliaryDataHash()&&!b.certs()&&!b.withdrawals()&&!b.votingProcedures()&&!b.proposalProcedures()&&!b.donation()&&!b.update()&&!b.referenceInputs(),"Unexpected registry transaction actions");
   requireEvidence(b.validityStartInterval()!==undefined&&b.ttl()!==undefined&&b.validityStartInterval()!<=h.slot&&h.slot<b.ttl()!,"Inconsistent registry validity");
   const [out,change,...others]=b.outputs(),inline=out?.datum()?.asInlineData()?.toCbor();
   valid(out&&inline&&change&&!others.length&&out.address().toBech32()===scripts.registry.address&&!out.scriptRef()&&out.amount().coin()>0n&&out.amount().multiasset()?.size===1&&out.amount().multiasset()?.get(unit)===1n&&!change.datum()&&!change.scriptRef()&&!change.amount().multiasset()?.size,"Invalid registry state output");
   const datum=decodeRegistryDatum(Buffer.from(inline,"hex"));
   valid(datum.deploymentId===root.deploymentId&&datum.registryPolicy===policy&&datum.registryName===name,"Registry identity mismatch");
   const witnesses=w.vkeys()?.values()??[];
   const signers=witnesses.map(x=>blake2b.hash(HexBlob(x.vkey()),28).toString()).sort();
   valid(signers.length>0&&new Set(signers).size===signers.length&&JSON.stringify(signers)===JSON.stringify(b.requiredSigners()?.values().map(x=>x.toCore()).sort()),"Unexpected payment witness set");
   for(const x of witnesses)valid(verifyDigest(Buffer.from(cursor.txHash,"hex"),Buffer.from(x.signature(),"hex"),Buffer.from(x.vkey(),"hex"))==="valid","Invalid payment signature");
   const [script,...otherScripts]=w.plutusV3Scripts()?.values()??[],[redeemer,...otherRedeemers]=w.redeemers()?.values()??[];
   valid(script&&redeemer&&!otherScripts.length&&!otherRedeemers.length&&!w.nativeScripts()&&!w.plutusV1Scripts()&&!w.plutusV2Scripts()&&!w.bootstraps()&&!w.plutusData(),"Unexpected registry witnesses");
   const inputs=b.inputs().values().slice().sort((a,z)=>a.transactionId().localeCompare(z.transactionId())||Number(a.index())-Number(z.index())).map(x=>x.transactionId()+"#"+x.index());
   const bootstrap=redeemer.tag()===RedeemerTag.Mint;
   const expected=bootstrap?scripts.mint:scripts.registry;
   valid(h.policy===expected.hash&&script.hash()===expected.hash&&script.rawBytes()===expected.single,"Incorrect registry validator");
   let action:RegistryTransition["action"],previousRef:string|undefined;
   if(bootstrap){
    valid(inputs.length===1&&inputs[0]===ref(root.seed)&&redeemer.index()===0n&&b.mint()?.size===1&&b.mint()?.get(unit)===1n,"Invalid registry mint provenance");
    const a=decodeRedeemer("registry_bootstrap",Buffer.from(redeemer.data().toCbor(),"hex"));
    action={action:"bootstrap",proof:a.newKeyProof};
   }else{
    valid(redeemer.tag()===RedeemerTag.Spend&&!b.mint()&&inputs.length===2,"Invalid registry spend");
    previousRef=inputs[Number(redeemer.index())];valid(previousRef,"Missing registry predecessor");
    const a=decodeRedeemer("registry_state",Buffer.from(redeemer.data().toCbor(),"hex"));
    action=a.action==="rotate"?{action:"rotate",proof:a.newKeyProof}:a.action==="markCompromised"?{action:"mark_compromised",epoch:a.throughEpoch}:{action:a.action};
   }
   const expectedSigners=[root.governanceKeyHash,...(bootstrap||action.action==="rotate"?[datum.transactionKeyHash]:[])].sort();
   valid(JSON.stringify(signers)===JSON.stringify(expectedSigners),"Wrong registry action signers");
   descending.push({step:{ref:ref(cursor),...(previousRef?{previousRef}:{}),action,datum,signers},inline,lovelace:out.amount().coin(),height:h.height,slot:h.slot,block:h.block});
   if(!previousRef)break;
   cursor=parseRef(previousRef);
   const prior=await reader.utxo(cursor);
   requireEvidence(prior.spent&&ref(prior.ref)===previousRef,"Predecessor spend unavailable");
   valid(singleton(prior.assets,policy,name)&&prior.address===scripts.registry.address&&prior.hasDatum&&!prior.hasReferenceScript,"Incorrect registry predecessor");
   requireEvidence(prior.height<=h.height&&prior.lovelace<=out.amount().coin(),"Registry predecessor value or height conflict");
   spentOutputs.set(previousRef,prior);
  }
  const ascending=descending.reverse(),last=ascending.at(-1)!;
  for(let i=1;i<ascending.length;i++){
   const a=ascending[i-1]!,b=ascending[i]!;
   requireEvidence((b.height>a.height&&b.slot>a.slot)||(b.height===a.height&&b.slot===a.slot&&b.block===a.block),"Registry history ordering conflict");
   valid(b.lovelace>=a.lovelace,"Registry deposit decreased");
   const resolved=spentOutputs.get(a.step.ref);
   requireEvidence(resolved&&resolved.height===a.height&&resolved.lovelace===a.lovelace,"Historical output differs from predecessor transaction");
  }
  requireEvidence(last.step.ref===ref(current.ref)&&last.inline===current.inlineDatum&&blake2b.hash(HexBlob(last.inline),32)===current.datumHash&&last.lovelace===current.lovelace&&last.height===current.height,"Registry singleton differs from history");
  const lineage=ascending.map(x=>x.step),analysis=analyzeRegistryLineage(lineage,1,root.deploymentId,root.governanceKeyHash);
  if(analysis.status!=="ok")return {result:analysis.status==="invalid"?"INVALID":"UNKNOWN",reason:analysis.reason};
  const finalTip=await reader.verificationTip();fresh(finalTip,clock());
  requireEvidence(finalTip.hash===tip.hash&&finalTip.height===tip.height&&finalTip.slot===tip.slot,"Tip changed during verification; retry read-only inspection");
  return {result:"AUTHENTICATED",lineage,tip:finalTip,analysis};
 }catch(e){return {result:e instanceof Invalid?"INVALID":"UNKNOWN",reason:e instanceof Error?e.message:"Registry verification failed"};}
}
