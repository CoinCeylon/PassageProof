import assert from "node:assert/strict";
import {test} from "node:test";
import * as viewer from "../../apps/viewer/app/local.js";

const report = (status, extractionWarnings=[]) => ({
  schemaVersion:"1", comparisonId:"comparison-1", parserVersion:"fixture", rulesVersion:"1.0.0", promptVersion:"1.0.0", status, modelRunStatus:"not_run", findings:[], inputVersionIds:["before","after"],
  inputDigests:["a".repeat(64),"b".repeat(64)], extractionWarnings,
});

test("manual review retains warnings and does not imply no differences", () => {
  const checked = viewer.inspectReport(report("needs_manual_review", ["Page 1 has no extractable text"]));
  assert.deepEqual(checked.extractionWarnings, ["Page 1 has no extractable text"]);
  assert.match(viewer.comparisonOutcome(checked), /could not complete/i);
});

test("only a completed empty report presents a no-differences outcome", () => {
  assert.equal(typeof viewer.comparisonOutcome, "function");
  for (const status of ["failed","partial","needs_manual_review"]) {
    assert.doesNotMatch(viewer.comparisonOutcome(viewer.inspectReport(report(status))), /no supported differences/i);
  }
  assert.match(viewer.comparisonOutcome(viewer.inspectReport(report("complete"))), /no supported differences/i);
});

test("metadata date policy accepts null and canonical UTC calendar dates", () => {
  assert.equal(typeof viewer.isCanonicalIssueTime, "function");
  assert.equal(viewer.isCanonicalIssueTime(null),true);
  assert.equal(viewer.isCanonicalIssueTime("2024-02-29T00:00:00.000Z"),true);
  assert.equal(viewer.isCanonicalIssueTime("2025-02-29T00:00:00.000Z"),false);
  assert.equal(viewer.isCanonicalIssueTime("2026-12-02"),false);
});

test("public pilot request cancels using the basic AbortController API", async () => {
  assert.equal(typeof viewer.readPublicPilot, "function");
  const caller = new AbortController();
  let argumentsSeen;
  const request = (_url,opts) => new Promise((_resolve,reject) => {
    argumentsSeen=opts;
    opts.signal.addEventListener("abort",()=>reject(opts.signal.reason),{once:true});
  });
  await assert.rejects(viewer.readPublicPilot(2,caller,5,request),{name:"AbortError"});
  assert.equal(caller.signal.aborted,true);
  assert.equal(argumentsSeen.method,"GET");
  assert.equal(argumentsSeen.cache,"no-store");
});

test("successful public request clears its deadline and uses the fixed route", async () => {
  assert.equal(typeof viewer.readPublicPilot, "function");
  const caller=new AbortController();
  const result=await viewer.readPublicPilot(1,caller,15,async(url)=>{
    assert.equal(url,"/api/public/pilot/1");
    return {ok:true,json:async()=>({status:"CONFIRMED"})};
  });
  assert.deepEqual(result,{status:"CONFIRMED"});
  await new Promise(resolve=>setTimeout(resolve,30));
  assert.equal(caller.signal.aborted,false);
});

test("public request rejects unknown revisions without fetching", async () => {
  assert.equal(typeof viewer.readPublicPilot,"function");
  await assert.rejects(viewer.readPublicPilot(3,new AbortController(),15,async()=>assert.fail("unexpected fetch")),/Unsupported pilot revision/);
});

test("contradictory complete reports with warnings or failed models are visibly incomplete",()=>{
 const r=report("complete",["Page 2 unavailable"]);assert.equal(viewer.inspectReport(r).status,"needs_manual_review");
 assert.equal(viewer.inspectReport({...report("complete"),modelRunStatus:"unavailable"}).status,"partial");
});
test("changed findings require evidence on both sides",()=>{
 const f={id:"finding-1",category:"salary",change:"changed",reviewPriority:"high",explanation:"Salary differs",method:"deterministic",beforeEvidence:[],afterEvidence:[]};
 assert.throws(()=>viewer.inspectReport({...report("complete"),findings:[f]}),/lacks evidence/);
 assert.equal(viewer.inspectReport({...report("complete"),findings:[{...f,change:"uncertain"}]}).status,"partial");
});

test("malformed extraction warnings and unknown model status cannot produce a complete report",()=>{
 for(const extractionWarnings of [undefined,null,["x".repeat(501)],[null],Array(41).fill("warning")])assert.throws(()=>viewer.inspectReport({...report("complete"),extractionWarnings}),/Malformed extraction warnings/);
 for(const modelRunStatus of [undefined,null,"unknown"])assert.throws(()=>viewer.inspectReport({...report("complete"),modelRunStatus}),/Malformed model status/);
});

const makeSpan=(side,line=1,start=0)=>({documentId:side===0?"before":"after",privateFileDigest:(side===0?"a":"b").repeat(64),extractionId:"extraction-"+side,pageNumber:1,blockId:"p1-l"+line,startCodePoint:start,endCodePoint:start+3,exactQuote:"USD",sourceTextDigest:"c".repeat(64)});
const finding=(category="salary",id="finding-1")=>({id,category,change:"changed",reviewPriority:"high",explanation:"Different amount",method:"deterministic",beforeEvidence:[makeSpan(0)],afterEvidence:[makeSpan(1)]});
const realReport=()=>({...report("complete"),findings:[finding()]});
test("all source references survive consented report serialization and re-import",()=>{
 const input=realReport(),checked=viewer.inspectReport({...input,untrustedExtra:"discard me"});
 assert.deepEqual(checked.findings[0].beforeEvidence,input.findings[0].beforeEvidence);
 assert.deepEqual(checked.findings[0].afterEvidence,input.findings[0].afterEvidence);
 for(const k of ["comparisonId","inputVersionIds","inputDigests","parserVersion","rulesVersion","promptVersion"])assert.deepEqual(checked[k],input[k]);
 assert(!("untrustedExtra" in checked));
 assert.deepEqual(viewer.inspectReport(JSON.parse(JSON.stringify({schemaVersion:"viewer-evidence-1",source:"local imported report",report:checked}))),checked);
 assert.throws(()=>viewer.inspectReport({schemaVersion:"viewer-evidence-1",source:"synthetic illustrative example",report:checked}),/Unsupported evidence export/);
});
test("reject missing or inconsistent provenance, duplicate findings and spans",()=>{
 for(const patch of [{blockId:"p999-l999"},{blockId:"p1-l01"},{blockId:"p1-l2"},{sourceTextDigest:undefined},{extractionId:undefined},{sourceTextDigest:"x".repeat(64)},{startCodePoint:1,endCodePoint:4}]){const r=realReport();Object.assign(r.findings[0].beforeEvidence[0],patch);assert.throws(()=>viewer.inspectReport(r));}
 for(const second of [finding(),finding("salary","another"),finding("fee","finding-1")])assert.throws(()=>viewer.inspectReport({...realReport(),findings:[finding(),second]}),/duplicate finding/);
 const r=realReport();r.findings[0].beforeEvidence.push(makeSpan(0));assert.throws(()=>viewer.inspectReport(r),/Invalid report evidence/);
 for(const patch of [{sourceTextDigest:"d".repeat(64)},{extractionId:"different-run"},{blockId:"p1-l2",startCodePoint:2,endCodePoint:5}]){const r=realReport(),f=finding("fee","finding-2");Object.assign(f.beforeEvidence[0],patch);r.findings.push(f);assert.throws(()=>viewer.inspectReport(r));}
});
