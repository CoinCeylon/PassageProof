import {readOwnerFile} from "../storage/local-vault.js";
import {extractPdf} from "./pdf.js";
import {compareDocuments} from "./compare.js";
import {assistReport} from "./model.js";
import {constants,openSync,closeSync,writeFileSync,fsyncSync,lstatSync,realpathSync} from "node:fs";
import {dirname,resolve,relative} from "node:path";
async function main(){
 const args=process.argv.slice(2);
 if(args.length!==4&&args.length!==5)throw Error("Usage: node dist/src/analysis/cli.js BEFORE.pdf AFTER.pdf --private-export REPORT.json [--synthetic-local-model]");
 const [beforePath,afterPath,flag,destination,modelFlag]=args;
 if(flag!=="--private-export"||modelFlag&&modelFlag!=="--synthetic-local-model")throw Error("Explicit private export flag required");
 const out=resolve(destination!),parent=realpathSync(dirname(out)),repo=realpathSync(process.cwd()),rel=relative(repo,parent);
 if(!rel||!(rel===".."||rel.startsWith("../")))throw Error("Do not export private reports inside the project");
 const st=lstatSync(parent);
 if(!st.isDirectory()||st.uid!==process.getuid?.()||(st.mode&0o777)!==0o700||realpathSync(dirname(out))!==dirname(out))throw Error("Use a real operator-owned mode 0700 export directory");
 const start=Date.now(),a=readOwnerFile(resolve(beforePath!),10*1024*1024,false),b=readOwnerFile(resolve(afterPath!),10*1024*1024,false);
 let report;
 try{
  const before=extractPdf(a),after=extractPdf(b);
  report=compareDocuments(before,after);report.durationMs=Date.now()-start;
  if(modelFlag)report=await assistReport(report,before,after);
 }finally{a.fill(0);b.fill(0);}
 const fd=openSync(out,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
 try{writeFileSync(fd,JSON.stringify(report,null,2)+"\n");fsyncSync(fd);}finally{closeSync(fd);}
 console.log(JSON.stringify({status:report.status,findings:report.findings.length,modelRunStatus:report.modelRunStatus,notice:"Private report exported; contains confidential excerpts and digests. Do not publish."}));
}
main().catch(()=>{console.error("Comparison failed: verify input PDF size/type, explicit arguments and private output directory. No private content logged.");process.exitCode=1;});
