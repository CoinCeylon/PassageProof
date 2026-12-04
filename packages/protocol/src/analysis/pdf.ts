import {spawnSync} from "node:child_process";
import {realpathSync} from "node:fs";
import {resolve,dirname} from "node:path";
import {randomUUID,createHash} from "node:crypto";
export type ExtractedPdf={documentId:string;extractionId:string;privateFileDigest:string;parserVersion:string;pages:string[];warnings:string[]};
const digest=(bytes:Buffer)=>createHash("sha256").update(bytes).digest("hex");
function quote(s:string){return JSON.stringify(s);}
export function sandboxArgs(root:string,worker:string,extra:string[]=[]):string[]{
 const node=realpathSync(process.execPath),project=realpathSync(root),moduleRoot=realpathSync(resolve(root,"node_modules")),script=realpathSync(worker);
 // Deny by default. Read only runtime files and installed dependencies, not the project or home.
 const ancestors=new Set<string>();
 for(const path of [node,moduleRoot,script,project]){let parent=dirname(path);while(parent!=="/"){ancestors.add(parent);parent=dirname(parent);}}
 const meta=[...ancestors].map(x=>"(literal "+quote(x)+")").join(" ");
 const profile=`(version 1)
 (deny default)
 (allow process-exec (literal ${quote(node)}))
 (allow process-fork)
 (allow sysctl-read)
 (allow mach-lookup (global-name "com.apple.system.logger"))
 (allow file-read* (subpath "/System/Library") (subpath "/usr/lib") (subpath "/usr/share") (subpath "/private/var/db/dyld") (subpath "/dev") (literal "/") (literal "/private") (literal "/private/var") (literal "/Users") (literal ${quote(node)}) (subpath ${quote(dirname(node))}) (subpath ${quote(moduleRoot)}) (literal ${quote(script)}) (literal ${quote(resolve(project,"package.json"))}))
 (allow file-read-metadata ${meta} (subpath ${quote(project)}))
 (deny network*)
 (deny file-write*)`;
 return ["-p",profile,node,"--max-old-space-size=192",script,...extra];
}
export function extractPdf(bytes:Buffer,root=process.cwd()):ExtractedPdf{
 const out:ExtractedPdf={documentId:randomUUID(),extractionId:randomUUID(),privateFileDigest:digest(bytes),parserVersion:"pdfjs-dist@6.5.438",pages:[],warnings:[]};
 if(bytes.length<8||bytes.length>10*1024*1024||bytes.subarray(0,5).toString()!=="%PDF-"||process.platform!=="darwin"){
   out.warnings.push("Unsupported input or parser sandbox unavailable");return out;
 }
 if(/\/(?:Encrypt|JavaScript|JS|Launch|OpenAction|EmbeddedFile|RichMedia)\b/.test(bytes.toString("latin1"))){out.warnings.push("Active or encrypted PDF unsupported");return out;}
 try{
  const r=spawnSync("/usr/bin/sandbox-exec",sandboxArgs(root,resolve(root,"tools/analysis/pdf-worker.mjs")),{cwd:root,env:{PATH:"/usr/bin:/bin",LANG:"en_US.UTF-8"},input:bytes,timeout:15000,maxBuffer:1024*1024});
  if(r.error||r.status!==0)throw Error("parser failed");
  const data=JSON.parse(r.stdout.toString()) as {version?:string;pages?:string[]};
  if(data.version!=="6.5.438"||!Array.isArray(data.pages)||data.pages.length<1||data.pages.length>20||data.pages.some(x=>typeof x!=="string"))throw Error("parser output");
  out.pages=data.pages;
  if(out.pages.some(x=>!x.trim()||x.includes("\ufffd")||/[^\x00-\x7f]/.test(x)))out.warnings.push("Empty page, non-ASCII text or extraction replacement; manual review");
 }catch{out.warnings.push("Isolated PDF parser failed or unsupported input");}
 return out;
}
