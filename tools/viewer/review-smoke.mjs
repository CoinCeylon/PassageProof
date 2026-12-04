import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {readFileSync} from "node:fs";
import {homedir} from "node:os";
import {join} from "node:path";
import {chromium} from "playwright-core";

const dir=process.argv[2];
if(!dir)throw Error("Provide the generated synthetic example directory.");
const url="http://127.0.0.1:4317";
const server=spawn(process.execPath,["tools/viewer/serve.mjs"],{stdio:["ignore","pipe","inherit"]});
let browser;
try{
 await new Promise((ok,bad)=>{server.stdout.once("data",ok);server.once("exit",()=>bad(Error("Viewer exited")));setTimeout(()=>bad(Error("Viewer startup timed out")),5000).unref()});
 browser=await chromium.launch({executablePath:process.env.PP_CHROMIUM||join(homedir(),"Library/Caches/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell"),headless:true});
 const page=await browser.newPage();
 const unexpected=[];
 await page.route("**/*",req=>req.request().url().startsWith(url+"/")&&!req.request().url().includes("/api/")?req.continue():(unexpected.push(req.request().url()),req.abort()));
 await page.goto(url);
 await page.locator("#pdf").setInputFiles(join(dir,"fictional-contract.pdf"));
 await page.locator("#bundle").setInputFiles(join(dir,"fictional-bundle.json"));
 await page.getByRole("button",{name:"Inspect locally"}).click();
 await page.getByText("Matches supplied commitment",{exact:true}).waitFor();
 assert(await page.getByText(/current status unknown/).isVisible());
 await page.getByRole("button",{name:"02 Review comparison"}).click();
 const reportPath=join(dir,"fictional-salary-report.json");
 await page.locator("#report").setInputFiles(reportPath);
 await page.getByRole("button",{name:"Open report"}).click();
 await page.locator("blockquote").filter({hasText:"Salary: USD 900 per month"}).waitFor();
 const report=JSON.parse(readFileSync(reportPath,"utf8"));
 for(const status of ["failed","needs_manual_review","partial","complete"]){
   const complete=status==="complete";
   const item={...report,status,findings:[],extractionWarnings:complete?[]:["Page 1 has no extractable text"]};
   await page.locator("#report").setInputFiles({name:"ordinary-review.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(item))});
   await page.getByRole("button",{name:"Open report"}).click();
   await page.getByText(complete?/No supported differences reported/:status==="partial"?/Comparison is incomplete/:/Could not complete the comparison/).waitFor();
   if(!complete){
     assert.equal(await page.getByText(/No supported differences reported/).count(),0);
     await page.getByText("Extraction warnings",{exact:true}).click();
     assert(await page.getByText("Page 1 has no extractable text",{exact:true}).isVisible());
   }
 }
 assert.deepEqual(unexpected,[]);
 console.log("PASS: synthetic local PDF match, unknown chain status, salary diff, and four comparison outcomes in Chromium; no network requests beyond loopback.");
}finally{
 await browser?.close();
 server.kill();
}
