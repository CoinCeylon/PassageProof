import { closeSync, constants, fsyncSync, openSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { ensureOwnerDir, readOwnerFile } from "../storage/local-vault.js";
import { parseRef } from "./preprod.js";

const HASH = /^[0-9a-f]{64}$/;
const MAX_RECORDS = 256;
const MAX_BYTES = 1024 * 1024;
export type PublicIntent = {
  bodyHash: string;
  envelopeHash: string;
  operation: "bootstrap" | "issue" | "revision" | "registry-transition" | "document-withdrawal";
  inputs: string[];
  expirySlotExclusive: number;
};
type Checkpoint = { blockHash: string; blockHeight: number };
type RecordState = "prepared" | "attempted" | "unknown" | "pending" | "confirmed" | "conflict" | "expired";
type Entry = PublicIntent & { state: RecordState; attempted: boolean; checkpoint: Checkpoint | null };
export type Observation = {
  tip: { hash: string; height: number; slot: number; time: number };
  inclusion: Checkpoint | null;
  inputSpentByOther: boolean;
  currentStateMatches: boolean;
};
function check(x: unknown, message: string): asserts x { if (!x) throw Error(message); }
function keys(o: object, expected: string[]) { check(JSON.stringify(Object.keys(o).sort()) === JSON.stringify(expected.slice().sort()), "Unexpected journal fields"); }
function uint(x: unknown): x is number { return typeof x==="number" && Number.isSafeInteger(x) && x>=0; }
function intent(v: PublicIntent): PublicIntent {
  keys(v,["bodyHash","envelopeHash","operation","inputs","expirySlotExclusive"]);
  check(HASH.test(v.bodyHash)&&HASH.test(v.envelopeHash),"Invalid journal hash");
  check(["bootstrap","issue","revision","registry-transition","document-withdrawal"].includes(v.operation),"Unknown operation");
  check(Array.isArray(v.inputs)&&v.inputs.length>=1&&v.inputs.length<=8&&new Set(v.inputs).size===v.inputs.length,"Invalid journal inputs");
  for(const ref of v.inputs) parseRef(ref);
  check(uint(v.expirySlotExclusive)&&v.expirySlotExclusive>0,"Invalid expiry");
  return {...v,inputs:[...v.inputs]};
}
function decode(v: unknown): Entry[] {
  check(v!==null&&typeof v==="object"&&!Array.isArray(v),"Invalid journal");
  const obj=v as {schema:number;entries:Entry[]};keys(obj,["schema","entries"]);
  check(obj.schema===1&&Array.isArray(obj.entries)&&obj.entries.length<=MAX_RECORDS,"Invalid journal format");
  const seen=new Set<string>();
  for(const e of obj.entries){
    keys(e,["bodyHash","envelopeHash","operation","inputs","expirySlotExclusive","state","attempted","checkpoint"]);
    const {state,attempted,checkpoint,...i}=e;intent(i);
    check(!seen.has(e.bodyHash),"Duplicate body");seen.add(e.bodyHash);
    check(["prepared","attempted","unknown","pending","confirmed","conflict","expired"].includes(state)&&typeof attempted==="boolean","Invalid journal state");
    check(state!=="prepared"||!attempted,"Invalid prepared state");
    check(state!=="attempted"||attempted,"Missing attempt guard");
    if(checkpoint!==null){keys(checkpoint,["blockHash","blockHeight"]);check(HASH.test(checkpoint.blockHash)&&uint(checkpoint.blockHeight),"Invalid checkpoint");}
    check(state!=="confirmed"||checkpoint!==null,"Missing confirmation checkpoint");
  }
  return obj.entries;
}
export class PublicIntentJournal {
  private readonly path: string;
  private readonly lock: string;
  constructor(private readonly root: string) {
    ensureOwnerDir(root);
    this.path=join(root,"public-intents.json");this.lock=join(root,"public-intents.lock");
  }
  private load(): Entry[] {
    try{return decode(JSON.parse(readOwnerFile(this.path,MAX_BYTES,true).toString("utf8")));}
    catch(e){if((e as NodeJS.ErrnoException).code==="ENOENT")return [];throw e;}
  }
  list(): Entry[] {return this.load();}
  private update<T>(f:(rows:Entry[])=>T):T {
    const fd=openSync(this.lock,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
    let tmp:string|undefined;
    try{
      const rows=this.load(),result=f(rows);
      decode({schema:1,entries:rows});
      const text=JSON.stringify({schema:1,entries:rows})+"\n";
      check(Buffer.byteLength(text)<=MAX_BYTES,"Journal capacity exceeded");
      tmp=join(this.root,".journal-"+randomBytes(16).toString("hex")+".tmp");
      const out=openSync(tmp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
      try{writeFileSync(out,text);fsyncSync(out);}finally{closeSync(out);}
      renameSync(tmp,this.path);tmp=undefined;
      const dir=openSync(this.root,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
      try{fsyncSync(dir);}finally{closeSync(dir);}
      return result;
    }finally{
      if(tmp!==undefined)unlinkSync(tmp);
      closeSync(fd);unlinkSync(this.lock);
    }
  }
  prepare(value:PublicIntent):Entry {
    const i=intent(value);
    return this.update(rows=>{
      check(rows.length<MAX_RECORDS,"Journal full");
      check(!rows.some(x=>x.bodyHash===i.bodyHash),"Body already recorded");
      check(!rows.some(x=>!["expired","conflict","confirmed"].includes(x.state)&&x.inputs.some(ref=>i.inputs.includes(ref))),"Conflicting unresolved input");
      const e:Entry={...i,state:"prepared",attempted:false,checkpoint:null};rows.push(e);return {...e};
    });
  }
  markAttempt(bodyHash:string,envelopeHash:string):void {
    this.update(rows=>{
      const e=rows.find(x=>x.bodyHash===bodyHash);
      check(e&&e.envelopeHash===envelopeHash&&e.state==="prepared"&&!e.attempted,"Attempt not permitted");
      e.attempted=true;e.state="attempted";
    });
  }
  reconcile(bodyHash:string,obs:Observation|null,nowMs=Date.now()):RecordState {
    return this.update(rows=>{
      const e=rows.find(x=>x.bodyHash===bodyHash);check(e,"Unknown intent");
      if(!Number.isSafeInteger(nowMs)||!obs||!HASH.test(obs.tip.hash)||!uint(obs.tip.height)||!uint(obs.tip.slot)||!uint(obs.tip.time)||nowMs/1000-obs.tip.time>120||nowMs/1000-obs.tip.time< -15){
        e.state="unknown";return e.state;
      }
      if(obs.inclusion){
        const b=obs.inclusion;
        if(!HASH.test(b.blockHash)||!uint(b.blockHeight)||b.blockHeight>obs.tip.height||obs.inputSpentByOther){e.state="unknown";return e.state;}
        if(e.checkpoint&&(e.checkpoint.blockHash!==b.blockHash||e.checkpoint.blockHeight!==b.blockHeight)){
          e.checkpoint={...b};e.state="unknown";return e.state;
        }
        e.checkpoint={...b};
        e.state=obs.tip.height-b.blockHeight>=3&&obs.currentStateMatches?"confirmed":"pending";return e.state;
      }
      if(e.checkpoint){e.checkpoint=null;e.state="unknown";return e.state;}
      if(obs.inputSpentByOther){e.state="conflict";return e.state;}
      if(obs.tip.slot>=e.expirySlotExclusive){e.state="expired";return e.state;}
      e.state=e.attempted?"unknown":"prepared";return e.state;
    });
  }
}
