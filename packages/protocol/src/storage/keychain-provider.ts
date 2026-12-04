import { spawnSync } from "node:child_process";
import { isAbsolute } from "node:path";
import { lstatSync } from "node:fs";
import type { KeyProvider } from "./local-vault.js";

const MAX_PAYLOAD=10*1024*1024;
export function macOSKeychainProvider(helper:string):KeyProvider {
  if(process.platform!=="darwin"||!isAbsolute(helper))throw Error("A trusted absolute macOS helper path is required");
  const st=lstatSync(helper);
  if(!st.isFile()||st.isSymbolicLink()||st.uid!==process.getuid?.()||(st.mode&0o022)!==0)throw Error("Unsafe Keychain helper");
  const invoke=(operation:"seal"|"open",aad:Buffer,nonce:Buffer,payload:Buffer,tag?:Buffer)=>{
    if(aad.length<1||aad.length>4096||nonce.length!==12||payload.length>MAX_PAYLOAD||tag&&tag.length!==16)throw Error("Invalid encryption input");
    const length=Buffer.alloc(4);length.writeUInt32BE(aad.length);
    const input=Buffer.concat([length,aad,nonce,...(tag?[tag]:[]),payload]);
    try{
      const r=spawnSync(helper,[operation],{input,timeout:30000,maxBuffer:MAX_PAYLOAD+4096,stdio:["pipe","pipe","pipe"]});
      if(r.error||r.status!==0||!Buffer.isBuffer(r.stdout)){
        r.stdout?.fill(0);r.stderr?.fill(0);throw Error("Local Keychain encryption operation unavailable or authentication failed");
      }
      r.stderr?.fill(0);
      return r.stdout;
    }finally{input.fill(0);}
  };
  return {
    keyId:"macos-keychain-master-v1",
    seal(aad,nonce,plain){
      const result=invoke("seal",aad,nonce,plain);
      if(result.length!==plain.length+16)throw Error("Invalid encryption response");
      return {tag:result.subarray(0,16),ciphertext:result.subarray(16)};
    },
    open(aad,nonce,ct,tag){return invoke("open",aad,nonce,ct,tag);}
  };
}
