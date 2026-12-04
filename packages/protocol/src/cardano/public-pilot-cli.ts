import {readFileSync} from "node:fs";
import {parseArgs} from "node:util";
import {PreprodProvider} from "./preprod.js";
import {verifyPublicPilot} from "./verify-first-issue.js";

try {
  const {values}=parseArgs({options:{revision:{type:"string"}},strict:true});
  if(values.revision!=="1"&&values.revision!=="2")throw Error("Select revision 1 or 2");
  const deadline=AbortSignal.timeout(25000);
  const reader=new PreprodProvider((url,init)=>fetch(url,{...init,signal:init?.signal?AbortSignal.any([deadline,init.signal]):deadline}));
  const result=await verifyPublicPilot(reader,readFileSync("evidence/p2.1/plutus-templates.json"),Number(values.revision) as 1|2);
  console.log(JSON.stringify(result,null,2));
  process.exitCode=result.status==="CONFIRMED"?0:result.status==="INVALID"?1:2;
} catch {
  console.log(JSON.stringify({status:"UNKNOWN",scope:"P2_PINNED_PILOT_PUBLIC_ONLY",fileMatch:"unavailable",reason:"Missing input or unavailable evidence. Use --revision 1 or 2."}));
  process.exitCode=2;
}
