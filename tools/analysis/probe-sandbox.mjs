import {readFileSync,writeFileSync} from "node:fs";
import net from "node:net";
const blocked={read:false,write:false,network:false,env:!process.env.HOME&&!process.env.OPENAI_API_KEY};
try{readFileSync(process.argv[2]);}catch{blocked.read=true;}
try{writeFileSync(process.argv[2]+".probe","no");}catch{blocked.write=true;}
await new Promise(resolve=>{
 const s=net.createConnection({host:"127.0.0.1",port:11434});
 s.on("connect",()=>{s.destroy();resolve();});
 s.on("error",e=>{blocked.network=e.code==="EPERM"||e.code==="EACCES";resolve();});
 s.setTimeout(1000,()=>{s.destroy();resolve();});
});
console.log(JSON.stringify(blocked));
