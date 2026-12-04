import { AssetId, blake2b, deserializeTx, HexBlob, RedeemerTag } from "@meshsdk/core-cst";
import { verifyDigest } from "../signature.js";
import { decodeDocumentDatum, decodeRedeemer } from "../state-codec.js";
import { applyLifecycleDocument } from "./lifecycle-bootstrap.js";
import { authenticateRegistryHistory, type RegistryRoot } from "./registry-history.js";
import { verifyLifecycleDocument, MAX_LIFECYCLE_TRANSITIONS, type DocumentTransition, type LifecycleResult } from "./lifecycle.js";
import { parseRef, type PreprodProvider, type ChainOutput, type TxRef } from "./preprod.js";
import type { LocalDocument } from "./verify-first-issue.js";

type Reader=Pick<PreprodProvider,"verificationTip"|"scriptHistory"|"assetOutputs"|"utxo">;
const scope="Demo issuer — no official identity verification." as const;
class Invalid extends Error {}
function need(ok:unknown,msg:string):asserts ok {if(!ok)throw Error(msg);}
function valid(ok:unknown,msg:string):asserts ok {if(!ok)throw new Invalid(msg);}
const ref=(x:TxRef)=>x.txHash+"#"+x.outputIndex;
function singleton(xs:unknown[],policy:string,name:string){
 const a=xs[0] as {policy_id?:string;asset_name?:string;quantity?:string}|undefined;
 return xs.length===1&&a?.policy_id===policy&&a.asset_name===name&&a.quantity==="1";
}
export async function verifyConfirmedLifecycleDocument(reader:Reader,blueprint:Uint8Array,root:RegistryRoot,documentSeed:TxRef,targetRevision:bigint,localDocument?:LocalDocument,clock=Date.now):Promise<LifecycleResult>{
 try{
  const reg=await authenticateRegistryHistory(reader,blueprint,root,clock);
  if(reg.result!=="AUTHENTICATED")return {...reg,scope};
  const tip=reg.tip,scripts=applyLifecycleDocument(blueprint,root.seed,documentSeed,root.deploymentId,root.governanceKeyHash);
  const policy=scripts.mint.hash,name=scripts.name,unit=AssetId(policy+name);
  const [current,...extras]=await reader.assetOutputs(policy,name);
  need(current&&!extras.length&&!current.spent&&current.ref.outputIndex===0,"Document singleton missing or ambiguous");
  valid(singleton(current.assets,policy,name)&&current.address===scripts.state.address&&!current.hasReferenceScript,"Wrong document singleton");
  let cursor=current.ref;
  const descending:{step:DocumentTransition;inline:string;lovelace:bigint;slot:number;height:number;block:string}[]=[];
  const seen=new Set<string>(),spent=new Map<string,ChainOutput>();
  for(;;){
   need(cursor.outputIndex===0&&!seen.has(ref(cursor))&&seen.size<MAX_LIFECYCLE_TRANSITIONS,"Missing, cyclic or over-limit document history");
   seen.add(ref(cursor));
   const h=await reader.scriptHistory(cursor.txHash),tx=deserializeTx(h.cbor),b=tx.body(),w=tx.witnessSet();
   need(h.hash===cursor.txHash&&b.hash().toString()===cursor.txHash&&tx.toCbor()===h.cbor&&h.depth>=3&&tip.height-h.height>=3&&h.slot<=tip.slot&&h.validContract===tx.isValid(),"Unconfirmed or contradictory document history");
   valid(tx.isValid()&&b.networkId()===0&&!tx.auxiliaryData()&&!b.auxiliaryDataHash()&&!b.certs()&&!b.withdrawals()&&!b.votingProcedures()&&!b.proposalProcedures()&&!b.donation()&&!b.update(),"Unexpected transaction actions");
   need(b.validityStartInterval()!==undefined&&b.ttl()!==undefined&&b.validityStartInterval()!<=h.slot&&h.slot<b.ttl()!,"Invalid inclusion slot");
   const [out,change,...others]=b.outputs(),inline=out?.datum()?.asInlineData()?.toCbor();
   valid(out&&inline&&change&&!others.length&&out.address().toBech32()===scripts.state.address&&!out.scriptRef()&&out.amount().coin()>0n&&out.amount().multiasset()?.size===1&&out.amount().multiasset()?.get(unit)===1n&&!change.datum()&&!change.scriptRef()&&!change.amount().multiasset()?.size,"Unexpected document output");
   const datum=decodeDocumentDatum(Buffer.from(inline,"hex"));
   valid(datum.deploymentId===root.deploymentId&&datum.registryPolicy===scripts.bootstrap.mint.hash&&datum.registryName===scripts.bootstrap.assetName&&datum.documentPolicy===policy&&datum.documentName===name,"Document identity mismatch");
   const refs=b.referenceInputs()?.values().map(x=>x.transactionId()+"#"+x.index())??[];
   valid(refs.length===1,"Missing or extra registry reference");
   const registryRefAtAction=refs[0]!,snapshot=reg.analysis.byRef.get(registryRefAtAction);
   need(snapshot,"Registry reference is not part of authenticated lineage");
   // A valid confirmed spend proves that this reference existed at execution.
   const registryOutput=await reader.utxo(parseRef(registryRefAtAction));
   need(ref(registryOutput.ref)===registryRefAtAction&&registryOutput.height<=h.height&&registryOutput.hasDatum&&!registryOutput.hasReferenceScript,"Historical registry reference unavailable");
   valid(registryOutput.address===scripts.bootstrap.registry.address&&singleton(registryOutput.assets,scripts.bootstrap.mint.hash,scripts.bootstrap.assetName),"Incorrect referenced registry asset");
   const payment=w.vkeys()?.values()??[],signers=payment.map(x=>blake2b.hash(HexBlob(x.vkey()),28).toString()).sort();
   valid(signers.length>0&&new Set(signers).size===signers.length&&JSON.stringify(signers)===JSON.stringify(b.requiredSigners()?.values().map(x=>x.toCore()).sort()),"Incorrect payment witness set");
   for(const x of payment)valid(verifyDigest(Buffer.from(cursor.txHash,"hex"),Buffer.from(x.signature(),"hex"),Buffer.from(x.vkey(),"hex"))==="valid","Invalid payment witness");
   const [script,...ss]=w.plutusV3Scripts()?.values()??[],[redeemer,...rs]=w.redeemers()?.values()??[];
   valid(script&&redeemer&&!ss.length&&!rs.length&&!w.nativeScripts()&&!w.plutusV1Scripts()&&!w.plutusV2Scripts()&&!w.plutusData()&&!w.bootstraps(),"Unexpected script witnesses");
   const mint=redeemer.tag()===RedeemerTag.Mint,expected=mint?scripts.mint:scripts.state;
   valid(h.policy===expected.hash&&script.hash()===expected.hash&&script.rawBytes()===expected.single,"Wrong document validator");
   const inputs=b.inputs().values().slice().sort((a,z)=>a.transactionId().localeCompare(z.transactionId())||Number(a.index())-Number(z.index())).map(x=>x.transactionId()+"#"+x.index());
   let action:DocumentTransition["action"],previousRef:string|undefined;
   if(mint){
    valid(inputs.length===1&&inputs[0]===ref(documentSeed)&&redeemer.index()===0n&&b.mint()?.size===1&&b.mint()?.get(unit)===1n,"Invalid document mint seed or quantity");
    const a=decodeRedeemer("document_mint",Buffer.from(redeemer.data().toCbor(),"hex"));
    action={action:"issue",signature:a.signature};
   }else{
    valid(redeemer.tag()===RedeemerTag.Spend&&!b.mint()&&inputs.length===2,"Invalid document spend");
    previousRef=inputs[Number(redeemer.index())];valid(previousRef,"Missing predecessor");
    const a=decodeRedeemer("document_state",Buffer.from(redeemer.data().toCbor(),"hex"));
    action=a.action==="revise"?{action:"revise",signature:a.signature}:{action:"revoke",branch:signers.includes(root.governanceKeyHash)?"governance":"issuer"};
   }
   const expectedSigners=action.action==="revoke"?[action.branch==="governance"?root.governanceKeyHash:snapshot.transactionKeyHash]:[root.governanceKeyHash,snapshot.transactionKeyHash].sort();
   valid(JSON.stringify(signers)===JSON.stringify(expectedSigners),"Unexpected lifecycle action signers");
   descending.push({step:{ref:ref(cursor),...(previousRef?{previousRef}:{}),registryRefAtAction,action,datum,signers},inline,lovelace:out.amount().coin(),height:h.height,slot:h.slot,block:h.block});
   if(!previousRef)break;
   cursor=parseRef(previousRef);
   const prior=await reader.utxo(cursor);
   need(prior.spent&&ref(prior.ref)===previousRef,"Missing historical document spend");
   valid(singleton(prior.assets,policy,name)&&prior.address===scripts.state.address&&prior.hasDatum&&!prior.hasReferenceScript,"Wrong historical document output");
   spent.set(previousRef,prior);
  }
  const asc=descending.reverse(),last=asc.at(-1)!;
  for(let i=1;i<asc.length;i++){
   const a=asc[i-1]!,b=asc[i]!,prior=spent.get(a.step.ref);
   need((b.height>a.height&&b.slot>a.slot)||(b.height===a.height&&b.slot===a.slot&&b.block===a.block),"Conflicting document history order");
   need(prior&&prior.height===a.height&&prior.lovelace===a.lovelace,"Conflicting predecessor evidence");
   valid(b.lovelace>=a.lovelace,"Document deposit decreased");
  }
  need(last.step.ref===ref(current.ref)&&last.inline===current.inlineDatum&&blake2b.hash(HexBlob(last.inline),32)===current.datumHash&&last.lovelace===current.lovelace&&last.height===current.height,"Current document state differs from history");
  const end=await reader.verificationTip(),age=clock()/1000-end.time;
  need(end.hash===tip.hash&&end.height===tip.height&&end.slot===tip.slot&&end.time===1655683200+end.slot&&age>=-15&&age<=120,"Tip changed or expired");
  return verifyLifecycleDocument({networkMagic:1,deploymentId:root.deploymentId,governanceKeyHash:root.governanceKeyHash,registryLineage:reg.lineage,documentLineage:asc.map(x=>x.step),targetRevision,...(localDocument?{localDocument}:{})});
 }catch(e){return {result:e instanceof Invalid?"INVALID":"UNKNOWN",reason:e instanceof Error?e.message:"Document verification failed",scope};}
}
