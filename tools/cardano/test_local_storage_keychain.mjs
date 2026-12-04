import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { macOSKeychainProvider } from "../../dist/src/storage/keychain-provider.js";
import { LocalCaseVault, RETENTION_MS } from "../../dist/src/storage/local-vault.js";
import { commitment } from "../../dist/src/encoding.js";

if (process.platform !== "darwin") throw Error("macOS Keychain required");
const dir=mkdtempSync(join(tmpdir(),"pp-keychain-integration-"));
const helper=join(dir,"integration-test-crypto");
let provisioned=false;
function run(executable,args){
  const r=spawnSync(executable,args,{stdio:"inherit",timeout:30000});
  if(r.error||r.status!==0)throw Error("Synthetic Keychain test command failed");
}
try {
  run("swiftc",["-D","STORAGE_INTEGRATION_TEST",resolve("tools/cardano/local_storage_crypto.swift"),"-o",helper]);
  run(helper,["provision"]);provisioned=true;
  const root=join(dir,"vault"),provider=macOSKeychainProvider(helper),v=new LocalCaseVault(root,provider);
  const pdf=Buffer.from("%PDF-1.4\n% Synthetic integration test\n%%EOF\n"),now=Date.now();
  const imported=v.importCaseDocument("synthetic","offer",pdf,{label:"synthetic only"},"test",now);
  const file=join(root,"cases","synthetic","offer.pdf.enc.json");
  assert.equal(statSync(file).mode&0o777,0o600);
  const reopened=new LocalCaseVault(root,macOSKeychainProvider(helper)).openCaseDocument("synthetic","offer","test",now+1);
  assert(reopened.pdf.equals(pdf));
  assert.equal(commitment(reopened.pdf,reopened.canonicalMetadata,reopened.opening).digest.toString("hex"),imported.commitmentHex);
  reopened.pdf.fill(0);reopened.opening.fill(0);
  const saved=readFileSync(file,"utf8"),env=JSON.parse(saved);
  env.tag=(env.tag[0]==="0"?"1":"0")+env.tag.slice(1);
  writeFileSync(file,JSON.stringify(env),{mode:0o600});
  assert.throws(()=>v.openCaseDocument("synthetic","offer","test",now+1),/authentication failed/);
  writeFileSync(file,saved,{mode:0o600});
  assert.throws(()=>v.openCaseDocument("synthetic","offer","test",now+RETENTION_MS),/expired/);
  assert.deepEqual(v.sweepExpired(now+RETENTION_MS),["synthetic"]);
  console.log("PASS: real Keychain-backed vault round trip, restart, commitment, tamper rejection, expiry and purge; synthetic data only.");
}finally{
  try{if(provisioned)run(helper,["cleanup-test"]);}finally{rmSync(dir,{recursive:true,force:true});}
}
