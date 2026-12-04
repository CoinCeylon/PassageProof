import {mkdirSync,writeFileSync} from "node:fs";
import {resolve,join} from "node:path";
import {createVerificationBundle} from "../../dist/src/storage/bundle.js";
import {buildSyntheticFixture} from "../../dist/src/cardano/phase3-demo.js";
import {compareDocuments} from "../../dist/src/analysis/compare.js";
import {extractPdf} from "../../dist/src/analysis/pdf.js";
import {syntheticPdf} from "../analysis/synthetic-pdf.mjs";

if(process.argv.length!==3)throw Error("Run with a new output directory as the only argument.");
const out=resolve(process.argv[2]), fx=buildSyntheticFixture();
const bundle=createVerificationBundle({bundleId:"judge-synthetic",caseId:"judge-synthetic",networkMagic:1,deploymentId:fx.doc1.datum.deploymentId,governanceKeyHash:fx.reg0.signers[0],documentAsset:{policyId:fx.doc1.datum.documentPolicy,assetName:fx.doc1.datum.documentName},targetRevision:1n,registryLineage:[fx.reg0],documentLineage:[fx.doc1,fx.doc2],disclosedDocument:{pdf:fx.pdf1,canonicalMetadata:fx.meta1,opening:fx.open1}});
const before=syntheticPdf(["Employer: Northstar Ltd","Salary: USD 1200 per month"]);
const after=syntheticPdf(["Employer: Northstar Ltd","Salary: USD 900 per month"]);
const report=compareDocuments(extractPdf(before),extractPdf(after));
const json=x=>JSON.stringify(x,(_k,v)=>typeof v==="bigint"?v.toString():v,2)+"\n";
mkdirSync(out,{mode:0o700});
for(const [name,data] of Object.entries({"fictional-contract.pdf":fx.pdf1,"fictional-bundle.json":json(bundle),"salary-before.pdf":before,"salary-after.pdf":after,"fictional-salary-report.json":json(report)})){
 writeFileSync(join(out,name),data,{flag:"wx",mode:0o600});
}
console.log("Created five synthetic-only examples; no wallet, real documents, or live pilot secrets used.");
