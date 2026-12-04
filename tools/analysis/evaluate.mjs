import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";
import {extractPdf} from "../../dist/src/analysis/pdf.js";
import {compareDocuments,resolves} from "../../dist/src/analysis/compare.js";
import {assistReport} from "../../dist/src/analysis/model.js";
import {syntheticPdf} from "./synthetic-pdf.mjs";
const dataset=JSON.parse(readFileSync("evidence/p4/synthetic-pairs.json","utf8"));
const mode=process.argv[2]??"development";
if(!["development","held-out","all-real"].includes(mode))throw Error("Unsupported evaluation split");
const pairs=dataset.pairs.filter(p=>mode==="all-real"||p.heldOut===(mode==="held-out"));
const rows=[];
for(const p of pairs){
 const t=Date.now(),a=extractPdf(syntheticPdf(p.before)),b=extractPdf(syntheticPdf(p.after));
 let r=compareDocuments(a,b);r.durationMs=Date.now()-t;
 if(mode==="all-real")r=await assistReport(r,a,b);
 const actual=r.findings.map(f=>f.category+":"+f.change).sort();
 const expected=[...p.expected].sort();
 const quotes=r.findings.flatMap(f=>[...f.beforeEvidence.map(s=>resolves(s,a)),...f.afterEvidence.map(s=>resolves(s,b))]);
 const highExpected=expected.filter(x=>x.endsWith(":changed")),highActual=actual.filter(x=>x.endsWith(":changed"));
 rows.push({id:p.id,group:p.group,heldOut:p.heldOut,expected,actual,exact:JSON.stringify(expected)===JSON.stringify(actual),status:r.status,quoteCount:quotes.length,resolvedQuotes:quotes.filter(Boolean).length,highExpected:highExpected.length,highActual:highActual.length,truePositive:highActual.filter(x=>highExpected.includes(x)).length,modelStatus:r.modelRunStatus,modelAssisted:r.findings.filter(x=>x.method==="model_assisted").length,tokens:r.tokenUsage,durationMs:r.durationMs,apiCostUsd:r.estimatedCost??0});
 console.log(JSON.stringify(rows.at(-1)));
}
const sum=(arr,k)=>arr.reduce((n,x)=>n+x[k],0);
function totals(arr){
 const tp=sum(arr,"truePositive"),expected=sum(arr,"highExpected"),actual=sum(arr,"highActual");
 return {pairs:arr.length,exact:arr.filter(x=>x.exact).length,seededHighPriority:expected,displayedHighPriority:actual,truePositive:tp,recall:expected?tp/expected:null,precision:actual?tp/actual:null,resolvedQuotes:sum(arr,"resolvedQuotes"),quotes:sum(arr,"quoteCount"),modelSucceeded:arr.filter(x=>x.modelStatus==="succeeded").length,modelAttempted:arr.filter(x=>x.modelStatus!=="not_run").length,manualOrPartial:arr.filter(x=>x.status!=="complete").length,totalDurationMs:sum(arr,"durationMs"),apiCostUsd:sum(arr,"apiCostUsd")};
}
const report={scope:"SYNTHETIC_PROTOTYPE_SINGLE_IMPLEMENTER_LABELS_NOT_INDEPENDENT",mode,model:mode==="all-real"?"qwen2.5:0.5b":null,modelDigest:mode==="all-real"?"a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67":null,parser:"pdfjs-dist@6.5.438",totals:totals(rows),holdout:totals(rows.filter(x=>x.heldOut)),rows};
writeFileSync(".toolchains/p4-evaluation-"+mode+".json",JSON.stringify(report,null,2)+"\n",{mode:0o600});
console.log("TOTALS "+JSON.stringify(report.totals)+" HOLDOUT "+JSON.stringify(report.holdout));
assert(rows.every(r=>r.exact&&r.quoteCount===r.resolvedQuotes));
assert(rows.filter(r=>r.group==="uncertain").every(r=>r.status!=="complete"));
