import {readFileSync,openSync,writeFileSync,closeSync,realpathSync,lstatSync,constants} from "node:fs";
import {dirname,resolve,relative,isAbsolute} from "node:path";
import {verifyPublicPilot} from "../../dist/src/cardano/verify-first-issue.js";
import {PreprodProvider} from "../../dist/src/cardano/preprod.js";
import {privatePilotDisclosure} from "./pilot-disclosure.mjs";
try{
 const [rev,flag,target,...extra]=process.argv.slice(2);
 if(!["1","2"].includes(rev)||flag!=="--private-export"||!target||extra.length)throw Error("usage");
 const out=resolve(target),parent=realpathSync(dirname(out)),repo=realpathSync(process.cwd()),rel=relative(repo,parent),st=lstatSync(parent);
 if(!rel||!(rel===".."||rel.startsWith("../"))||!st.isDirectory()||st.uid!==process.getuid?.()||(st.mode&0o777)!==0o700||parent!==dirname(out)||!isAbsolute(out))throw Error("unsafe directory");
 const r=await verifyPublicPilot(new PreprodProvider(),readFileSync("evidence/p2.1/plutus-templates.json"),Number(rev));
 const {proof,pdf}=privatePilotDisclosure(Number(rev),r);pdf.fill(0);
 const fd=openSync(out,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
 try{writeFileSync(fd,JSON.stringify(proof)+"\n")}finally{closeSync(fd)}
 console.log("Private synthetic pilot disclosure exported explicitly. Do not publish or upload.");
}catch{console.error("Export refused: use a fresh pinned synthetic pilot and an explicit new file in an owner-only 0700 directory outside the repository.");process.exitCode=1}
