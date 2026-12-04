import assert from "node:assert/strict";
import {mkdtempSync,rmSync,readFileSync,writeFileSync,statSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {test} from "node:test";
import {PublicIntentJournal,type PublicIntent} from "../src/cardano/public-journal.js";
const now=1796038000000;
const make=(n:string):PublicIntent=>({bodyHash:n.repeat(64),envelopeHash:"a".repeat(64),operation:"issue",inputs:["b".repeat(64)+"#0"],expirySlotExclusive:1000});
const observation=(height=100,slot=900)=>({tip:{hash:"c".repeat(64),height,slot,time:now/1000},inclusion:null as {blockHash:string;blockHeight:number}|null,inputSpentByOther:false,currentStateMatches:true});
test("journal restart preserves once-only attempts, rejects conflicts and expires unresolved intents",()=>{
 const root=mkdtempSync(join(tmpdir(),"pp-journal-"));
 try{
  const a=make("1"),b=make("2"),j=new PublicIntentJournal(root);
  j.prepare(a);assert.throws(()=>j.prepare(b),/Conflicting/);
  j.markAttempt(a.bodyHash,a.envelopeHash);
  const resumed=new PublicIntentJournal(root);
  assert.equal(resumed.list()[0]?.attempted,true);
  assert.equal(resumed.reconcile(a.bodyHash,observation(),now),"unknown");
  assert.throws(()=>resumed.markAttempt(a.bodyHash,a.envelopeHash),/not permitted/);
  assert.equal(resumed.reconcile(a.bodyHash,observation(100,1000),now),"expired");
  resumed.prepare(b);assert.equal(resumed.list().length,2);
  assert.equal(statSync(join(root,"public-intents.json")).mode&0o777,0o600);
  assert.throws(()=>resumed.prepare({...make("3"),pdf:"PRIVATE"} as PublicIntent),/Unexpected/);
  assert(!readFileSync(join(root,"public-intents.json"),"utf8").includes("PRIVATE"));
 }finally{rmSync(root,{recursive:true,force:true});}
});
test("journal requires three-block depth, demotes stale or rolled-back inclusion, rejects conflicting spends",()=>{
 const root=mkdtempSync(join(tmpdir(),"pp-journal-"));
 try{
  const a=make("1"),j=new PublicIntentJournal(root);j.prepare(a);j.markAttempt(a.bodyHash,a.envelopeHash);
  const included={...observation(),inclusion:{blockHash:"d".repeat(64),blockHeight:98}};
  assert.equal(j.reconcile(a.bodyHash,included,now),"pending");
  assert.equal(j.reconcile(a.bodyHash,{...included,tip:{...included.tip,height:101}},now),"confirmed");
  assert.equal(j.reconcile(a.bodyHash,{...included,tip:{...included.tip,height:101}},now+121000),"unknown");
  assert.equal(j.reconcile(a.bodyHash,{...included,tip:{...included.tip,height:101}},now),"confirmed");
  assert.equal(j.reconcile(a.bodyHash,observation(102),now),"unknown");
  assert.equal(j.reconcile(a.bodyHash,{...observation(103),inputSpentByOther:true},now),"conflict");
  assert.equal(j.list()[0]?.attempted,true);
 }finally{rmSync(root,{recursive:true,force:true});}
});
test("journal fails closed on malformed state and abandoned write lock",()=>{
 const root=mkdtempSync(join(tmpdir(),"pp-journal-"));
 try{
  const j=new PublicIntentJournal(root);
  writeFileSync(join(root,"public-intents.lock"),"",{mode:0o600});
  assert.throws(()=>j.prepare(make("1")),/EEXIST/);
  rmSync(join(root,"public-intents.lock"));
  writeFileSync(join(root,"public-intents.json"),'{"schema":1,"entries":[],"private":"no"}',{mode:0o600});
  assert.throws(()=>j.list(),/Unexpected/);
 }finally{rmSync(root,{recursive:true,force:true});}
});
