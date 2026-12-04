import {readFileSync} from "node:fs";
import {parseArgs} from "node:util";
import {PreprodProvider} from "./preprod.js";
import {verifyConfirmedLifecycleDocument} from "./document-history.js";
// Pinned from the independently observed fictional Preprod bootstrap and issuance;
// never accept a root supplied by an imported document or by a live API response.
const root={deploymentId:"c850b854c94651ebeb26bae88451490197ee7ef985215db4d41f8883c4d52f2a",governanceKeyHash:"7a970ebffc6b300b68087f1985a0fd0b8734b6dde1f2dade00b644d1",seed:{txHash:"69bb839c28da3f3c5c3a7da318926f6da9bd50fb5cea4f4c983d9ef7d1d5b532",outputIndex:2}};
const documentSeed={txHash:"ba9e3b52baff4d7b0ecf7ba9d0c967e50b6f7912c73d1eefc6eac219130a59bb",outputIndex:1};
const transient=new Set(["Stale or inconsistent Preprod tip","Tip changed during verification; retry read-only inspection","Tip changed or expired"]);
try{
 const {values}=parseArgs({options:{revision:{type:"string"}},strict:true});
 if(values.revision!=="1"&&values.revision!=="2")throw Error("Select revision 1 or 2");
 const blueprint=readFileSync("evidence/p3.1/plutus-templates.json");
 let result;let attempts=0;
 // Retry only read-only snapshot races. Never retry an invalid verdict or weaken freshness.
 for(let i=0;i<4;i++){
  attempts++;const deadline=AbortSignal.timeout(25000);
  const reader=new PreprodProvider((url,init)=>fetch(url,{...init,signal:init?.signal?AbortSignal.any([deadline,init.signal]):deadline}));
  result=await verifyConfirmedLifecycleDocument(reader,blueprint,root,documentSeed,BigInt(values.revision));
  if(result.result!=="UNKNOWN"||!transient.has(result.reason))break;
 }
 if(!result)throw Error("No result");
 const {result:verdict,...evidence}=result;
 console.log(JSON.stringify({status:verdict==="VALID"?"CONFIRMED_HISTORY":verdict,...evidence,network:"Cardano Preprod",provider:"Koios",scope:"P3 pinned fictional lifecycle; no official identity verification",fileMatch:"unavailable",currentlyAuthorized:verdict==="UNKNOWN"||verdict==="INVALID"?null:verdict==="VALID"&&evidence.registryStatus==="active"&&evidence.revisionStatus==="current",requestedRevision:values.revision,attempts,checkedAt:new Date().toISOString()},null,2));
 process.exitCode=["REVOKED","VALID","COMPROMISED"].includes(verdict)?0:verdict==="INVALID"?1:2;
}catch{console.log(JSON.stringify({status:"UNKNOWN",fileMatch:"unavailable",reason:"Missing or unavailable public evidence. Use --revision 1 or 2."}));process.exitCode=2;}
