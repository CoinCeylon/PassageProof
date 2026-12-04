import {createHash,randomUUID} from "node:crypto";
import type {ExtractedPdf} from "./pdf.js";
type Category="salary"|"fee"|"employer";
type Evidence={documentId:string;privateFileDigest:string;extractionId:string;pageNumber:number;blockId:string;startCodePoint:number;endCodePoint:number;exactQuote:string;sourceTextDigest:string};
type Term={value:string;adequate?:boolean;currency?:string;period?:string;kind?:string;amount?:bigint;evidence:Evidence};
export type Finding={id:string;category:Category;change:"changed"|"uncertain";reviewPriority:"high"|"medium";explanation:string;beforeEvidence:Evidence[];afterEvidence:Evidence[];method:"deterministic"|"model_assisted";ruleId:string;limitations:string[];reviewState:"unreviewed";reviewQuestion?:string};
const fields:Category[]=["salary","fee","employer"];
const hash=(s:string)=>createHash("sha256").update(s,"utf8").digest("hex");
const norm=(s:string)=>s.trim().replace(/\s+/g," ").toLowerCase();
function amount(s:string):bigint{
 const [whole,fraction=""]=s.replace(/,/g,"").split(".");
 return BigInt(whole!)*100n+BigInt(fraction.padEnd(2,"0"));
}
function terms(doc:ExtractedPdf,field:Category):Term[]{
 const found:Term[]=[];
 for(const [index,page] of doc.pages.entries()){
  let offset=0;
  for(const [i,line] of page.split("\n").entries()){
   const start=offset;offset+=Array.from(line).length+1;
   const evidence:Evidence={documentId:doc.documentId,privateFileDigest:doc.privateFileDigest,extractionId:doc.extractionId,pageNumber:index+1,blockId:"p"+(index+1)+"-l"+(i+1),startCodePoint:start,endCodePoint:start+Array.from(line).length,exactQuote:line,sourceTextDigest:hash(page)};
   const m=field==="employer"?/^\s*Employer(?:\s*:\s*|\s+)([^\n]{1,160})\s*$/i.exec(line):field==="salary"?/^\s*Salary(?:\s*:\s*|\s+)(USD|LKR|EUR|GBP|AED|SAR|QAR|KWD)\s+((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?)\s+per\s+(month|week|day|hour|year)\s*$/i.exec(line):/^\s*(Agreed|Received) fee(?:\s*:\s*|\s+)(USD|LKR|EUR|GBP|AED|SAR|QAR|KWD)\s+((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?)\s+(total|per month)\s*$/i.exec(line);
   if(!m){
    const label=field==="employer"?/^\s*Employer(?:\s*:|\s+)/i:field==="salary"?/^\s*Salary(?:\s*:|\s+)/i:/^\s*(?:Agreed|Received) fee(?:\s*:|\s+)/i;
    if(label.test(line))found.push({value:"",adequate:false,evidence});
    continue;
   }
   if(field==="employer"){
    if(!/^[A-Za-z0-9][A-Za-z0-9 .,&'()-]*$/.test(m[1]!)||/\b(?:unknown|not provided|none|not applicable)\b/i.test(m[1]!)){found.push({value:"",adequate:false,evidence});continue;}
    found.push({value:norm(m[1]!),evidence});
   }else if(field==="salary"){found.push({value:m[2]!,currency:m[1]!.toUpperCase(),amount:amount(m[2]!),period:norm(m[3]!),evidence});}
   else{found.push({value:m[3]!,currency:m[2]!.toUpperCase(),amount:amount(m[3]!),period:norm(m[4]!),kind:norm(m[1]!),evidence});}
  }
 }
 return found;
}
export function resolves(span:Evidence,doc:ExtractedPdf):boolean{
 if(!Number.isSafeInteger(span.pageNumber)||span.pageNumber<1||!Number.isSafeInteger(span.startCodePoint)||!Number.isSafeInteger(span.endCodePoint)||span.startCodePoint<0||span.endCodePoint<=span.startCodePoint)return false;
 const p=doc.pages[span.pageNumber-1];
 if(p===undefined||span.documentId!==doc.documentId||span.extractionId!==doc.extractionId||span.privateFileDigest!==doc.privateFileDigest||span.sourceTextDigest!==hash(p))return false;
 let offset=0;
 for(const [i,line] of p.split("\n").entries()){
  const end=offset+Array.from(line).length;
  if(span.blockId===`p${span.pageNumber}-l${i+1}`)return span.startCodePoint===offset&&span.endCodePoint===end&&span.exactQuote===line;
  offset=end+1;
 }
 return false;
}
export function compareDocuments(before:ExtractedPdf,after:ExtractedPdf){
 const findings:Finding[]=[],coverage:Record<string,string>={};
 for(const category of fields){
  const a=terms(before,category),b=terms(after,category);
  let change:Finding["change"]|undefined,explanation="",ruleId="",limitations:string[]=[];
  if(a.length!==1||b.length!==1||a[0]!.adequate===false||b[0]!.adequate===false){
   change="uncertain";ruleId="missing-or-ambiguous";explanation="A unique supported "+category+" value was not found on both sides. Review the originals; this does not establish removal.";limitations=["Missing, ambiguous or unsupported term."];
  }else if(category!=="employer"&&(a[0]!.currency!==b[0]!.currency||a[0]!.period!==b[0]!.period)){
   change="uncertain";ruleId="incompatible-unit";explanation="Currency or payment period differs. Amounts cannot be compared directly.";limitations=["No currency or period conversion."];
  }else if(category==="employer"?a[0]!.value!==b[0]!.value:a[0]!.amount!==b[0]!.amount){
   change="changed";ruleId=category+"-difference";
   explanation=category==="employer"?"Employer names differ; confirm the intended employer.":category==="fee"&&a[0]!.kind==="agreed"&&b[0]!.kind==="received"?(b[0]!.amount!>a[0]!.amount!?"The received fee exceeds the agreed fee in matching currency and unit. Confirm the amounts.":"The received fee is below the agreed fee in matching currency and unit. Confirm the amounts."):"The "+category+" amount differs in matching currency and payment period.";
  }
  coverage[category]=change==="uncertain"?"uncertain":"compared";
  if(change)findings.push({id:randomUUID(),category,change,reviewPriority:change==="changed"?"high":"medium",explanation,beforeEvidence:a.map(x=>x.evidence),afterEvidence:b.map(x=>x.evidence),method:"deterministic",ruleId,limitations,reviewState:"unreviewed"});
 }
 return {scope:"Explicit English salary, agreed/received fee amounts and employer fields only; no full-contract or visual-authenticity review. Equal comparable fee amounts are not flagged solely for a change of label.",schemaVersion:"1",comparisonId:randomUUID(),inputVersionIds:[before.documentId,after.documentId],inputDigests:[before.privateFileDigest,after.privateFileDigest],status:before.warnings.length||after.warnings.length?"needs_manual_review":findings.some(x=>x.change==="uncertain")?"partial":"complete",extractionWarnings:[...before.warnings,...after.warnings],findings,analysisCoverage:coverage,parserVersion:before.parserVersion,rulesVersion:"1.0.0",promptVersion:"1.0.0",provider:"none",modelIdentifier:null as string|null,modelRunStatus:"not_run" as string,generatedAt:new Date().toISOString(),durationMs:0,tokenUsage:null as {input:number;output:number}|null,estimatedCost:null as number|null,disclaimer:"Advisory comparison only. Confirm important terms with the issuer or an appropriate authority. No official identity, fraud or legal determination."};
}
export type ComparisonReport=ReturnType<typeof compareDocuments>;
