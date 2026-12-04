import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {mkdtempSync,realpathSync,writeFileSync,readFileSync,statSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {extractPdf,sandboxArgs} from "../../dist/src/analysis/pdf.js";
import {compareDocuments,resolves} from "../../dist/src/analysis/compare.js";
import {syntheticPdf} from "./synthetic-pdf.mjs";
const dir=mkdtempSync(join(realpathSync(tmpdir()),"pp-analysis-"));
try{
 const canary=join(dir,"canary");writeFileSync(canary,"SYNTHETIC PRIVATE CANARY",{mode:0o600});
 const probe=spawnSync("/usr/bin/sandbox-exec",sandboxArgs(process.cwd(),resolve("tools/analysis/probe-sandbox.mjs"),[canary]),{env:{PATH:"/usr/bin:/bin"},encoding:"utf8",timeout:5000});
 assert.equal(probe.status,0);assert.deepEqual(JSON.parse(probe.stdout),{read:true,write:true,network:true,env:true});
 const a=syntheticPdf(["Employer Northstar Ltd","Salary USD 1200 per month","Agreed fee USD 100 total"]),b=syntheticPdf(["Employer Northstar Ltd","Salary USD 900 per month","Received fee USD 120 total"]);
 const ea=extractPdf(a),eb=extractPdf(b);assert.deepEqual(ea.warnings,[]);assert.deepEqual(eb.warnings,[]);
 const r=compareDocuments(ea,eb);assert.deepEqual(r.findings.map(x=>x.category),["salary","fee"]);assert(r.findings.every(f=>f.beforeEvidence.every(s=>resolves(s,ea))&&f.afterEvidence.every(s=>resolves(s,eb))));
 for(const invalid of [Buffer.from("Not a PDF"),Buffer.from("%PDF-1.4\n/Encrypt"),Buffer.alloc(10*1024*1024+1),syntheticPdf([])]){
  const out=extractPdf(invalid);assert(out.warnings.length>0);assert.equal(compareDocuments(ea,out).status,"needs_manual_review");
 }
 const plain=["Employer Northstar Ltd","Salary USD 1200 per month","Agreed fee USD 100 total"];
 for(const opts of [{textSetup:"3 Tr"},{textSetup:"7 Tr"},{textSetup:"1 1 1 rg"},{x:-50},{lineStep:0}]){
  const hidden=extractPdf(syntheticPdf(plain,opts));assert(hidden.warnings.length>0,JSON.stringify(opts));assert.equal(compareDocuments(ea,hidden).status,"needs_manual_review");
 }
 console.log("PASS: invisible/clipping/white text, off-page and overlapping text fail closed.");
 const p1=join(dir,"before.pdf"),p2=join(dir,"after.pdf"),out=join(dir,"report.json");
 writeFileSync(p1,a,{mode:0o600});writeFileSync(p2,b,{mode:0o600});
 const cli=()=>spawnSync(process.execPath,["dist/src/analysis/cli.js",p1,p2,"--private-export",out],{encoding:"utf8",timeout:40000});
 assert.equal(cli().status,0);assert.equal(statSync(out).mode&0o777,0o600);
 const exported=JSON.parse(readFileSync(out,"utf8"));assert.equal(exported.findings.length,2);assert.equal(cli().status,1);
 console.log("PASS: OS sandbox denial, real PDF extraction, explicit table-style fields, unsupported input, private owner-only report and overwrite rejection.");
}finally{rmSync(dir,{recursive:true,force:true});}
