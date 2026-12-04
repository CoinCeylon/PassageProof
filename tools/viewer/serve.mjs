import {createServer} from "node:http";
import {readFile,stat,realpath} from "node:fs/promises";
import {resolve,extname,sep} from "node:path";
import {verifyPublicPilot} from "../../dist/src/cardano/verify-first-issue.js";
import {PreprodProvider} from "../../dist/src/cardano/preprod.js";
const blueprint=await readFile("evidence/p2.1/plutus-templates.json");
let active=false,lastStart=0;
const publicResponse=(res,headers,status,value)=>{res.writeHead(status,{...headers,"Content-Type":"application/json; charset=utf-8"});res.end(JSON.stringify(value));};
async function pilot(req,res,headers){
 const match=/^\/api\/public\/pilot\/([12])$/.exec(req.url??"");
 if(!match||req.method!=="GET"||req.headers["content-length"]||req.headers["transfer-encoding"]||req.headers.origin&&req.headers.origin!=="http://"+req.headers.host||req.headers["sec-fetch-site"]==="cross-site"){
  publicResponse(res,headers,400,{status:"UNKNOWN",reason:"Unsupported public request."});return;
 }
 if(active||Date.now()-lastStart<1000){publicResponse(res,headers,429,{status:"UNKNOWN",reason:"Public verifier busy. Try again."});return;}
 active=true;lastStart=Date.now();
 try{
  const deadline=AbortSignal.timeout(25000);
  const provider=new PreprodProvider((url,init)=>fetch(url,{...init,signal:init?.signal?AbortSignal.any([deadline,init.signal]):deadline}));
  const result=await verifyPublicPilot(provider,blueprint,Number(match[1]));
  publicResponse(res,headers,200,result);
 }catch{publicResponse(res,headers,503,{status:"UNKNOWN",reason:"Public chain evidence unavailable."});}finally{active=false;}
}
const root=await realpath(resolve("apps/viewer/out"));
const mime={".html":"text/html; charset=utf-8",".js":"text/javascript; charset=utf-8",".css":"text/css; charset=utf-8",".json":"application/json",".txt":"text/plain; charset=utf-8",".svg":"image/svg+xml",".ico":"image/x-icon",".woff2":"font/woff2"};
const server=createServer(async(req,res)=>{
 const headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'","Permissions-Policy":"camera=(), microphone=(), geolocation=()"};
 try{
  if(!["GET","HEAD"].includes(req.method)||!["127.0.0.1:4317","localhost:4317"].includes(req.headers.host))throw Error("unsupported");
  if((req.url??"").startsWith("/api/")){await pilot(req,res,headers);return;}
  const path=decodeURIComponent(new URL(req.url,"http://127.0.0.1:4317").pathname);
  const file=resolve(root,"."+ (path==="/"?"/index.html":path));
  if(!file.startsWith(root+sep)||!Object.hasOwn(mime,extname(file)))throw Error("not found");
  const actual=await realpath(file);
  if(actual!==file||!actual.startsWith(root+sep)||!(await stat(actual)).isFile())throw Error("not found");
  res.writeHead(200,{...headers,"Content-Type":mime[extname(file)]??"application/octet-stream"});res.end(req.method==="HEAD"?undefined:await readFile(actual));
 }catch{res.writeHead(404,headers);res.end("Not found")}
});
server.listen(4317,"127.0.0.1",()=>console.log("PassageProof local viewer http://127.0.0.1:4317"));
