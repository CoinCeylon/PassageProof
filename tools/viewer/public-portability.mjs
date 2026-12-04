import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {existsSync} from "node:fs";
import {chromium} from "playwright-core";
import {homedir} from "node:os";
import {join} from "node:path";

const origin="http://127.0.0.1:4317";
const profiles=[
 ["Chromium",process.env.PP_CHROMIUM||join(homedir(),"Library/Caches/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell")],
 ...(process.env.PP_EDGE?[["Microsoft Edge",process.env.PP_EDGE]]:[])
];
const server=spawn(process.execPath,["tools/viewer/serve.mjs"],{stdio:["ignore","pipe","inherit"]});
try{
 await new Promise((ok,bad)=>{server.stdout.once("data",ok);server.once("exit",()=>bad(Error("Viewer exited")));setTimeout(()=>bad(Error("Viewer did not start")),5000).unref()});
 for(const [name,executablePath] of profiles){
  assert(existsSync(executablePath),"Browser path is unavailable: "+name);
  const browser=await chromium.launch({executablePath,headless:true});
  try{
   const page=await browser.newPage({viewport:{width:390,height:844}});
   const unexpected=[];
   await page.addInitScript(()=>{
    Object.defineProperty(AbortSignal,"any",{value:undefined,configurable:true});
    Object.defineProperty(AbortSignal,"timeout",{value:undefined,configurable:true});
   });
   await page.route("**/*",route=>{
    const req=route.request();
    if(req.url().startsWith(origin+"/")&&req.method()==="GET")return route.continue();
    unexpected.push(req.url());return route.abort();
   });
   await page.goto(origin);
   assert(await page.evaluate(()=>typeof window.cardano==="undefined"&&!AbortSignal.any&&!AbortSignal.timeout));
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=390));
   await page.getByRole("button",{name:"Check live pilot"}).click();
   await page.getByText(/Confirmed public history.*Current revision/).waitFor({timeout:35000});
   await page.getByLabel("Pilot revision").selectOption("1");
   await page.getByRole("button",{name:"Check live pilot"}).click();
   await page.getByText(/Confirmed public history.*Superseded revision/).waitFor({timeout:35000});
   await page.route("**/api/public/pilot/1",route=>route.fulfill({status:503,contentType:"application/json",body:'{"status":"UNKNOWN"}'}));
   await page.getByRole("button",{name:"Check live pilot"}).click();
   await page.getByText(/Unknown: Current public chain evidence unavailable/).waitFor();
   assert.deepEqual(unexpected,[]);
   console.log(name+" "+browser.version()+": PASS, live current/superseded, outage→Unknown, no wallet or extra browser network.");
  }finally{await browser.close();}
 }
}finally{server.kill();}
