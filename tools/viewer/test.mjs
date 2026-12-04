import assert from "node:assert/strict";
import {chromium} from "playwright-core";
import {spawn} from "node:child_process";
import {readFileSync,existsSync,mkdirSync,symlinkSync,unlinkSync,writeFileSync} from "node:fs";
mkdirSync(".toolchains",{recursive:true});
import {homedir} from "node:os";
import {join} from "node:path";
import {createVerificationBundle} from "../../dist/src/storage/bundle.js";
import {buildSyntheticFixture} from "../../dist/src/cardano/phase3-demo.js";
import {compareDocuments,resolves} from "../../dist/src/analysis/compare.js";
import {extractPdf} from "../../dist/src/analysis/pdf.js";
import {syntheticPdf} from "../analysis/synthetic-pdf.mjs";
const bin=process.env.PP_CHROMIUM||join(homedir(),"Library/Caches/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell");
assert(existsSync(bin),"Set PP_CHROMIUM to installed compatible Chromium");
const server=spawn(process.execPath,["tools/viewer/serve.mjs"],{stdio:"pipe"});
let browser;
try{
 await new Promise((ok,bad)=>{server.stdout.once("data",ok);server.once("exit",()=>bad(Error("server exited")));setTimeout(()=>bad(Error("server timeout")),5000).unref()});
 browser=await chromium.launch({executablePath:bin,headless:true});
 const ctx=await browser.newContext({viewport:{width:360,height:800},acceptDownloads:true});
 const page=await ctx.newPage(),external=[],writes=[],errors=[];
 page.on("request",r=>{if(!r.url().startsWith("http://127.0.0.1:4317/"))external.push(r.url());if(r.method()!=="GET")writes.push(r.method())});
 page.on("pageerror",e=>errors.push(e.message));
 const publicCalls=[];page.on("request",r=>{if(r.url().includes("/api/public/pilot/"))publicCalls.push({url:r.url(),method:r.method(),data:r.postData()})});
 const getPilot=()=>page.getByRole("button",{name:"Check live pilot"});
 const choosePilot=rev=>page.locator("#pilot-revision").selectOption(String(rev));
 await page.goto("http://127.0.0.1:4317");await page.getByRole("button",{name:"Explore synthetic example"}).waitFor();
 await page.keyboard.press("Tab");assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Skip to content");
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=360));
 const fx=buildSyntheticFixture();
 const bundle=createVerificationBundle({bundleId:"synthetic",caseId:"synthetic",networkMagic:1,deploymentId:fx.doc1.datum.deploymentId,governanceKeyHash:fx.reg0.signers[0],documentAsset:{policyId:fx.doc1.datum.documentPolicy,assetName:fx.doc1.datum.documentName},targetRevision:1n,registryLineage:[fx.reg0],documentLineage:[fx.doc1,fx.doc2],disclosedDocument:{pdf:fx.pdf1,canonicalMetadata:fx.meta1,opening:fx.open1}});
 const json=Buffer.from(JSON.stringify(bundle,(_k,v)=>typeof v==="bigint"?v.toString():v));
 await page.locator("#bundle").setInputFiles({name:"synthetic.json",mimeType:"application/json",buffer:json});
 await page.locator("#pdf").setInputFiles({name:"synthetic.pdf",mimeType:"application/pdf",buffer:fx.pdf1});
 await page.getByRole("button",{name:"Inspect locally"}).click();
 await page.getByText("Matches supplied commitment",{exact:true}).waitFor();
 await page.getByText("Valid for supplied key (untrusted)",{exact:true}).waitFor();
 assert(await page.getByText("Bundle claims revision 1 (current status unknown)").isVisible());
 await page.locator("#pdf").setInputFiles({name:"altered.pdf",mimeType:"application/pdf",buffer:fx.pdf2});
 assert.equal(await page.getByText("Matches supplied commitment",{exact:true}).count(),0);
 await page.getByRole("button",{name:"Inspect locally"}).click();
 await page.getByText(/Does not match/).waitFor();
 // Exercise actual public-only read through the production browser.
 const liveR2=page.waitForResponse(r=>r.url().endsWith("/api/public/pilot/2"));
 await getPilot().click();
 const receipt2=await (await liveR2).json();
 await page.getByText(/Confirmed public history • Current revision/).waitFor({timeout:35000});
 assert(await page.getByText("Not checked by this request",{exact:true}).isVisible());
 assert(await page.getByText(/Does not match/).isVisible());
 if(process.env.PP_TEST_REAL_PRIVATE_PILOT==="1"){
  const {privatePilotDisclosure}=await import("./pilot-disclosure.mjs");
  const {proof,pdf}=privatePilotDisclosure(2,receipt2);
  try{
   await page.locator("#pilot-pdf").setInputFiles({name:"pilot-synthetic.pdf",mimeType:"application/pdf",buffer:pdf});
   await page.locator("#pilot-proof").setInputFiles({name:"private-synthetic.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(proof))});
   await page.getByRole("button",{name:"Match selected pilot PDF"}).click();
   await page.getByText("Matches confirmed pilot revision 2",{exact:true}).waitFor();
   const altered=Buffer.from(pdf);altered[altered.length-2]^=1;
   await page.locator("#pilot-pdf").setInputFiles({name:"modified-synthetic.pdf",mimeType:"application/pdf",buffer:altered});
   await page.getByRole("button",{name:"Match selected pilot PDF"}).click();
   await page.getByText("Does not match confirmed pilot commitment.",{exact:true}).waitFor();
   altered.fill(0);
   await page.locator("#pilot-pdf").setInputFiles({name:"pilot-synthetic.pdf",mimeType:"application/pdf",buffer:pdf});
   const wrong={...proof,revision:"1"};
   await page.locator("#pilot-proof").setInputFiles({name:"wrong-revision.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(wrong))});
   await page.getByRole("button",{name:"Match selected pilot PDF"}).click();
   await page.getByText("Does not match or unsupported private proof/PDF.",{exact:true}).waitFor();
   console.log("PASS: actual synthetic P2 PDF matched live confirmed commitment in browser; changed byte and wrong revision rejected; no private proof persisted or logged by application.");
  }finally{pdf.fill(0)}
 }
 const liveR1=page.waitForResponse(r=>r.url().endsWith("/api/public/pilot/1"));
 await choosePilot(1);await getPilot().click();
 const receipt1=await (await liveR1).json();
 await page.getByText(/Confirmed public history • Superseded revision/).waitFor({timeout:35000});
 // Reject provider outage and stale responses rather than retain a green verdict.
 await page.route("**/api/public/pilot/1",r=>r.fulfill({status:503,contentType:"application/json",body:JSON.stringify({status:"UNKNOWN"})}));
 await getPilot().click();await page.getByText(/Unknown: Current public chain evidence/).waitFor();
 await page.unroute("**/api/public/pilot/1");
 const recorded=structuredClone(receipt1);
 recorded.tip.time-=300;recorded.tip.slot-=300;
 await page.route("**/api/public/pilot/1",r=>r.fulfill({contentType:"application/json",body:JSON.stringify(recorded)}));
 await getPilot().click();await page.getByText(/Unknown: Public evidence was stale/).waitFor();
 await page.unroute("**/api/public/pilot/1");
 await page.route("**/api/public/pilot/1",r=>r.abort("failed"));
 await getPilot().click();await page.getByText(/Unknown: Public verifier offline/).waitFor();
 await page.unroute("**/api/public/pilot/1");
 assert(publicCalls.every(c=>/^http:\/\/127\.0\.0\.1:4317\/api\/public\/pilot\/[12]$/.test(c.url)&&c.method==="GET"&&c.data===null));
 await page.getByRole("button",{name:"02 Review comparison"}).click();
 const a=extractPdf(syntheticPdf(["Employer: Northstar Ltd","Salary: USD 1200 per month","Agreed fee: USD 100 total"])),b=extractPdf(syntheticPdf(["Employer: Northstar Ltd","Salary: USD 900 per month","Agreed fee: USD 100 total"]));
 let report=compareDocuments(a,b);
 if(process.env.PP_TEST_REAL_LOCAL_MODEL==="1"){
  const {assistReport}=await import("../../dist/src/analysis/model.js");
  report=await assistReport(report,a,b);
  assert.equal(report.modelRunStatus,"succeeded");
  assert(report.findings.every(f=>f.method==="model_assisted"));
 }
 await page.locator("#report").setInputFiles({name:"report.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(report))});
 await page.getByRole("button",{name:"Open report"}).click();await page.locator("blockquote").filter({hasText:"Salary: USD 900 per month"}).waitFor();
 if(process.env.PP_TEST_REAL_LOCAL_MODEL==="1"){
  assert(await page.getByText(/Model: succeeded/).isVisible());
  assert(await page.getByText(/Review question:/).isVisible());
  console.log("PASS: real local Qwen-generated advisory report displayed with original source excerpts in production browser.");
 }
 assert(await page.getByRole("button",{name:"Export evidence"}).isDisabled());
 await page.getByRole("checkbox").check();
 const [download]=await Promise.all([page.waitForEvent("download"),page.getByRole("button",{name:"Export evidence"}).click()]);
 assert.equal(download.suggestedFilename(),"passageproof-private-evidence.json");
 const data=JSON.parse(readFileSync(await download.path(),"utf8"));assert.equal(data.report.findings[0].category,"salary");
 for(const k of ["comparisonId","inputVersionIds","inputDigests","parserVersion","rulesVersion","promptVersion"])assert.deepEqual(data.report[k],report[k]);
 for(const f of data.report.findings){assert(f.beforeEvidence.every(s=>resolves(s,a)));assert(f.afterEvidence.every(s=>resolves(s,b)));}
 await page.locator("#report").setInputFiles({name:"exported.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(data))});
 await page.getByRole("button",{name:"Open report"}).click();await page.locator("blockquote").filter({hasText:"Salary: USD 900 per month"}).waitFor();assert(await page.getByRole("button",{name:"Export evidence"}).isDisabled());
 console.log("PASS: downloaded evidence retains exact source provenance, resolves to both original extractions and reopens with fresh consent.");
 // A second import requires fresh consent; malformed cross-run citations fail closed.
 await page.getByRole("checkbox").check();
 const invalid=structuredClone(report);invalid.findings[0].beforeEvidence[0].documentId="different-run";
 await page.locator("#report").setInputFiles({name:"invalid.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(invalid))});
 assert.equal(await page.getByRole("button",{name:"Export evidence"}).count(),0);
 await page.getByRole("button",{name:"Open report"}).click();await page.getByRole("alert").waitFor();
 assert.equal(await page.getByRole("button",{name:"Export evidence"}).count(),0);
 await page.locator("#report").setInputFiles({name:"report.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(report))});
 await page.getByRole("button",{name:"Open report"}).click();await page.locator("blockquote").filter({hasText:"Salary: USD 900 per month"}).waitFor();
 assert(await page.getByRole("button",{name:"Export evidence"}).isDisabled());
 await page.screenshot({path:".toolchains/p5-mobile.png",fullPage:true});
 await page.setViewportSize({width:1280,height:900});await page.screenshot({path:".toolchains/p5-desktop.png",fullPage:true});
 await page.getByRole("button",{name:"Clear session"}).click();assert.equal(await page.locator("blockquote").filter({hasText:"Salary: USD 900 per month"}).count(),0);
 const storage=await page.evaluate(async()=>({local:localStorage.length,session:sessionStorage.length,idb:(await indexedDB.databases()).length,sw:(await navigator.serviceWorker.getRegistrations()).length}));
 assert.deepEqual(storage,{local:0,session:0,idb:0,sw:0});assert.deepEqual(external,[]);assert.deepEqual(writes,[]);assert.deepEqual(errors,[]);
 const endpoints=await Promise.all([
 fetch("http://127.0.0.1:4317/api/public/pilot/1?document=PRIVATE_CANARY"),
 fetch("http://127.0.0.1:4317/api/public/pilot/3"),
 fetch("http://127.0.0.1:4317/api/public/pilot/1",{method:"POST",body:"PRIVATE_CANARY"}),
 fetch("http://127.0.0.1:4317/api/public/pilot/1",{headers:{origin:"https://example.com"}})
 ]);assert(endpoints.every(x=>x.status>=400));
 const canary=".toolchains/p7-static-canary.txt",link="apps/viewer/out/p7-private-link.txt";
 try{
  writeFileSync(canary,"SYNTHETIC_PRIVATE_CANARY",{flag:"wx",mode:0o600});symlinkSync("../../../"+canary,link);
  const res=await fetch("http://127.0.0.1:4317/p7-private-link.txt");assert.equal(res.status,404);assert(!(await res.text()).includes("SYNTHETIC_PRIVATE_CANARY"));
 }finally{if(existsSync(link))unlinkSync(link);if(existsSync(canary))unlinkSync(canary)}
 console.log("PASS: static symlink escape denied; changed file selection immediately invalidates old verdict/export consent.");
 console.log("PASS: Chromium 360px, keyboard, local commitment/signature, altered PDF, live P2 current/superseded, stale/offline/503 unknown, public request guard, comparison import/export consent, reset, no external browser requests or persistence.");
}finally{await browser?.close();server.kill()}
