import { AssetId, blake2b, deserializeTx, HexBlob } from "@meshsdk/core-cst";
import { sha256 } from "../encoding.js";
import { parseRef, type PreprodProvider, type VerificationTip } from "./preprod.js";
import { type PublicIntentJournal, type Observation } from "./public-journal.js";

type Reader=Pick<PreprodProvider,"verificationTip"|"transactionPresent"|"scriptHistory"|"utxo"|"assetOutputs">;
function fresh(t:VerificationTip,now:number):boolean {
  const age=now/1000-t.time;
  return /^[0-9a-f]{64}$/.test(t.hash)&&Number.isSafeInteger(t.height)&&t.height>0&&Number.isSafeInteger(t.slot)&&t.time===1655683200+t.slot&&age>=-15&&age<=120;
}
function same(a:VerificationTip,b:VerificationTip){return a.hash===b.hash&&a.slot===b.slot&&a.height===b.height;}
/** Read-only adapter: no signing, submission, or automatic retry.
 * Confirms exact envelope and current output 0 only; a spent output requires separate
 * authenticated successor-history reconciliation, not an optimistic confirmation. */
export async function reconcilePublicIntent(reader:Reader,journal:PublicIntentJournal,bodyHash:string,clock=Date.now){
  const entry=journal.list().find(x=>x.bodyHash===bodyHash);
  if(!entry)throw Error("Unknown public intent");
  let obs:Observation|null=null;
  try{
    const tip=await reader.verificationTip();
    if(!fresh(tip,clock()))throw Error("Stale tip");
    const present=await reader.transactionPresent(bodyHash);
    let inclusion:Observation["inclusion"]=null,currentStateMatches=false,inputSpentByOther=false;
    if(present){
      const h=await reader.scriptHistory(bodyHash),tx=deserializeTx(h.cbor),body=tx.body();
      if(h.hash!==bodyHash||body.hash().toString()!==bodyHash||tx.toCbor()!==h.cbor||
        sha256(Buffer.from(h.cbor,"hex")).toString("hex")!==entry.envelopeHash||
        !h.validContract||!tx.isValid()||body.networkId()!==0||h.height>tip.height||h.slot>tip.slot||
        body.ttl()===undefined||Number(body.ttl())!==entry.expirySlotExclusive||h.slot>=entry.expirySlotExclusive)throw Error("Conflicting inclusion");
      const inputs=body.inputs().values().map(x=>x.transactionId()+"#"+x.index()).sort();
      if(JSON.stringify(inputs)!==JSON.stringify([...entry.inputs].sort()))throw Error("Intent input mismatch");
      inclusion={blockHash:h.block,blockHeight:h.height};
      const out=body.outputs()[0],assets=out?.amount().multiasset(),inline=out?.datum()?.asInlineData()?.toCbor();
      if(out&&assets?.size===1&&inline){
        const [asset,qty]=[...assets][0]!,id=String(asset);
        if(qty===1n&&/^[0-9a-f]{120}$/.test(id)){
          const policy=id.slice(0,56),name=id.slice(56),[row,...extra]=await reader.assetOutputs(policy,name);
          const a=row?.assets[0] as {policy_id?:string;asset_name?:string;quantity?:string}|undefined;
          currentStateMatches=h.depth>=3&&!!row&&!extra.length&&!row.spent&&row.ref.txHash===bodyHash&&row.ref.outputIndex===0&&
            row.height===h.height&&row.address===out.address().toBech32()&&row.lovelace===out.amount().coin()&&
            row.inlineDatum===inline&&row.datumHash===blake2b.hash(HexBlob(inline),32)&&!row.hasReferenceScript&&row.assets.length===1&&
            a?.policy_id===policy&&a.asset_name===name&&a.quantity==="1"&&assets.get(AssetId(id))===1n;
        }
      }
    }else{
      for(const id of entry.inputs){
        const r=parseRef(id),out=await reader.utxo(r);
        if(out.ref.txHash!==r.txHash||out.ref.outputIndex!==r.outputIndex)throw Error("Wrong input evidence");
        inputSpentByOther ||= out.spent;
      }
    }
    const end=await reader.verificationTip();
    if(fresh(end,clock())&&same(tip,end))obs={tip:end,inclusion,currentStateMatches,inputSpentByOther};
  }catch{/* provider uncertainty fails closed */}
  return journal.reconcile(bodyHash,obs,clock());
}
