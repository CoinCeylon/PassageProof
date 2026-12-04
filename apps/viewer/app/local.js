const enc=new TextEncoder(), dec=new TextDecoder("utf-8",{fatal:true});
const ensure=(x,msg)=>{if(!x)throw Error(msg)};
const bytes=(s,n)=>{ensure(typeof s==="string"&&s.length===2*n&&/^[a-f0-9]+$/.test(s),"Invalid hexadecimal field");return Uint8Array.from(s.match(/../g).map(x=>parseInt(x,16)))};
const hex=x=>Array.from(x,b=>b.toString(16).padStart(2,"0")).join("");
const sha=async x=>new Uint8Array(await crypto.subtle.digest("SHA-256",x));
const join=(...xs)=>{const a=new Uint8Array(xs.reduce((n,x)=>n+x.length,0));let i=0;for(const x of xs){a.set(x,i);i+=x.length}return a};
const uint=(s,n)=>{ensure(typeof s==="string"&&/^(0|[1-9][0-9]{0,18})$/.test(s),"Invalid counter");let v=BigInt(s);ensure(v<=((1n<<BigInt(n*8))-1n),"Counter overflow");const a=new Uint8Array(n);for(let i=n-1;i>=0;i--){a[i]=Number(v&255n);v>>=8n}return a};
const b64=(s,max)=>{ensure(typeof s==="string"&&s.length<=Math.ceil(max/3)*4&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s),"Invalid base64");return Uint8Array.from(atob(s),c=>c.charCodeAt(0))};
export async function loadJson(file,max=25*1024*1024){ensure(file&&file.size>0&&file.size<=max,"File missing or too large");return JSON.parse(dec.decode(await file.arrayBuffer()))}
export function isCanonicalIssueTime(value){
 return value===null||(typeof value==="string"&&value.length===24&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)&&!value.startsWith("0000")&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value);
}
function checkedMetadata(encoded,length){
 const meta=b64(encoded,4096), text=dec.decode(meta), m=JSON.parse(text);
 ensure(m&&Object.keys(m).sort().join(",")==="byteLength,claimedIssuedAt,documentType,mediaType,schemaVersion"&&m.byteLength===String(length)&&m.schemaVersion==="1"&&m.mediaType==="application/pdf"&&["offer","contract","fee_receipt"].includes(m.documentType),"Metadata/file mismatch");
 ensure(isCanonicalIssueTime(m.claimedIssuedAt),"Invalid metadata time");
 ensure(JSON.stringify({byteLength:m.byteLength,claimedIssuedAt:m.claimedIssuedAt,documentType:m.documentType,mediaType:m.mediaType,schemaVersion:m.schemaVersion})===text,"Noncanonical metadata");
 return meta;
}
export async function inspectBundle(bundle,pdfFile){
 const empty={file:"Unavailable",signature:"Unavailable",chain:"Unknown",revision:"Unknown",trust:"Unknown",notice:"No independently authenticated chain evidence. Demo issuer only."};
 try{
  ensure(bundle?.schemaVersion===1&&bundle.networkMagic===1&&Array.isArray(bundle.registryLineage)&&bundle.registryLineage.length<=256&&Array.isArray(bundle.documentLineage)&&bundle.documentLineage.length<=256,"Unsupported bundle");
  const {integritySha256,...payload}=bundle;
  ensure(hex(await sha(enc.encode(JSON.stringify(payload))))===integritySha256,"Bundle checksum mismatch");
  const d=bundle.documentLineage.find(s=>s.datum?.revision===bundle.targetRevision&&["issue","revise"].includes(s.action?.action));
  ensure(d&&d.datum.documentPolicy===bundle.documentAsset?.policyId&&d.datum.documentName===bundle.documentAsset?.assetName,"Missing signed revision");
  const datum=d.datum,reg=bundle.registryLineage.find(s=>s.ref===d.registryRefAtAction)?.datum;
  ensure(reg&&reg.keyEpoch===datum.keyEpoch&&datum.deploymentId===bundle.deploymentId&&reg.deploymentId===bundle.deploymentId&&reg.registryPolicy===datum.registryPolicy&&reg.registryName===datum.registryName,"Inconsistent registry reference");
  const header=join(enc.encode("PassageProof:revision:v1\0"),uint("1",2),uint("1",4),bytes(bundle.deploymentId,32),bytes(datum.registryPolicy,28),bytes(datum.registryName,32),bytes(datum.documentPolicy,28),bytes(datum.documentName,32),uint(d.action.action==="issue"?"1":"2",1),uint(datum.revision,8),bytes(datum.previousHeaderDigest,32),bytes(datum.commitment,32),uint(datum.keyEpoch,8));
  const hash=await sha(header);ensure(hex(hash)===datum.headerDigest,"Header digest mismatch");
  let signature="Unavailable on this browser";
  try{const key=await crypto.subtle.importKey("raw",bytes(reg.documentPublicKey,32),{name:"Ed25519"},false,["verify"]);signature=await crypto.subtle.verify({name:"Ed25519"},key,bytes(d.action.signature,64),hash)?"Valid for supplied key (untrusted)":"Invalid"}catch(e){if(e.message==="Invalid hexadecimal field")throw e;}
  let file="Unavailable (select a PDF and a disclosed opening)";
  const disclosure=bundle.disclosedDocument;
  if(disclosure&&pdfFile){
   ensure(pdfFile.size<=10*1024*1024&&pdfFile.size>0&&disclosure.warning==="CONTAINS_CONFIDENTIAL_DOCUMENT_AND_OPENING","Unsupported PDF or disclosure");
   const data=new Uint8Array(await pdfFile.arrayBuffer());let opening;
   try{
    ensure(dec.decode(data.slice(0,5))==="%PDF-","Not a PDF");
    const meta=checkedMetadata(disclosure.canonicalMetadataBase64,data.length);
    opening=bytes(disclosure.openingHex,32);
    const digest=await sha(join(enc.encode("PassageProof:commit:v1\0"),opening,await sha(data),await sha(meta)));
    file=hex(digest)===datum.commitment?"Matches supplied commitment":"Does not match supplied commitment";
   }catch{file="Does not match or unsupported file/metadata"}finally{data.fill(0);opening?.fill(0)}
  }
  return {...empty,file,signature,revision:"Bundle claims revision "+bundle.targetRevision+" (current status unknown)",notice:"Bundle checksum is not authentication. Local signature and file checks cannot establish chain authorization, current revision or issuer identity."};
 }catch(e){return {...empty,notice:"Bundle rejected: "+(e instanceof Error?e.message:"invalid input")}}
}
const str=(s,n=1000)=>typeof s==="string"&&s.length<=n;
const id=s=>typeof s==="string"&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(s);
const digest=s=>typeof s==="string"&&/^[a-f0-9]{64}$/.test(s);
export function inspectReport(r){
 // Exported real reports can be re-opened, but an illustrative example is not source evidence.
 if(r?.schemaVersion==="viewer-evidence-1"){
  ensure(r.source==="local imported report"&&r.report?.schemaVersion==="1","Unsupported evidence export");r=r.report;
 }
 ensure(r?.schemaVersion==="1"&&id(r.comparisonId)&&["complete","partial","needs_manual_review","failed"].includes(r.status)&&Array.isArray(r.findings)&&r.findings.length<=3&&Array.isArray(r.inputVersionIds)&&r.inputVersionIds.length===2&&r.inputVersionIds.every(id)&&Array.isArray(r.inputDigests)&&r.inputDigests.length===2&&r.inputDigests.every(digest)&&r.inputVersionIds[0]!==r.inputVersionIds[1]&&[r.parserVersion,r.rulesVersion,r.promptVersion].every(x=>str(x,128)&&x.trim()),"Unsupported comparison report");
 const ids=new Set(),categories=new Set(),extractionIds=[null,null],pages=[new Map(),new Map()];
 const safe=r.findings.map(f=>{
  ensure(f&&id(f.id)&&!ids.has(f.id)&&!categories.has(f.category)&&["salary","fee","employer"].includes(f.category)&&["changed","uncertain"].includes(f.change)&&["high","medium","low"].includes(f.reviewPriority)&&str(f.explanation,1000)&&["deterministic","model_assisted"].includes(f.method),"Malformed or duplicate finding");
  ids.add(f.id);categories.add(f.category);
  const spans=(list,side)=>{
   ensure(Array.isArray(list)&&list.length<=64,"Too many spans");const seen=new Set();
   return list.map(s=>{
    ensure(s&&s.documentId===r.inputVersionIds[side]&&s.privateFileDigest===r.inputDigests[side]&&id(s.extractionId)&&digest(s.sourceTextDigest)&&Number.isSafeInteger(s.pageNumber)&&s.pageNumber>=1&&s.pageNumber<=20&&typeof s.blockId==="string"&&new RegExp("^p"+s.pageNumber+"-l[1-9][0-9]{0,5}$").test(s.blockId)&&!seen.has(s.blockId)&&Number.isSafeInteger(s.startCodePoint)&&Number.isSafeInteger(s.endCodePoint)&&s.startCodePoint>=0&&s.endCodePoint>s.startCodePoint&&s.endCodePoint<=100000&&str(s.exactQuote,10000)&&!/[\r\n]/.test(s.exactQuote)&&Array.from(s.exactQuote).length===s.endCodePoint-s.startCodePoint,"Invalid report evidence");
    seen.add(s.blockId);
    ensure(extractionIds[side]===null||extractionIds[side]===s.extractionId,"Conflicting extraction identity");extractionIds[side]=s.extractionId;
    const page=pages[side].get(s.pageNumber)??{digest:s.sourceTextDigest,blocks:new Map()};
    ensure(page.digest===s.sourceTextDigest,"Conflicting page digest");
    const line=Number(s.blockId.split("-l")[1]);
    ensure((line===1?s.startCodePoint===0:s.startCodePoint>=line-1),"Invalid line offset");
    for(const [otherLine,other] of page.blocks){
     ensure(otherLine===line?other.start===s.startCodePoint&&other.end===s.endCodePoint&&other.quote===s.exactQuote:otherLine<line?other.end<s.startCodePoint:s.endCodePoint<other.start,"Conflicting evidence blocks");
    }
    page.blocks.set(line,{start:s.startCodePoint,end:s.endCodePoint,quote:s.exactQuote});pages[side].set(s.pageNumber,page);
    return {documentId:s.documentId,privateFileDigest:s.privateFileDigest,extractionId:s.extractionId,pageNumber:s.pageNumber,blockId:s.blockId,startCodePoint:s.startCodePoint,endCodePoint:s.endCodePoint,exactQuote:s.exactQuote,sourceTextDigest:s.sourceTextDigest};
   });
  };
  const beforeEvidence=spans(f.beforeEvidence,0),afterEvidence=spans(f.afterEvidence,1);
  ensure(f.change!=="changed"||(beforeEvidence.length>0&&afterEvidence.length>0),"Changed finding lacks evidence");
  return {id:f.id,category:f.category,change:f.change,reviewPriority:f.reviewPriority,explanation:f.explanation,beforeEvidence,afterEvidence,method:f.method,reviewQuestion:str(f.reviewQuestion,200)?f.reviewQuestion:null};
 });
 ensure(Array.isArray(r.extractionWarnings)&&r.extractionWarnings.length<=40&&r.extractionWarnings.every(w=>str(w,500)&&w.trim()),"Malformed extraction warnings");
 ensure(["succeeded","unavailable","invalid_output","not_run"].includes(r.modelRunStatus),"Malformed model status");
 ensure(!safe.some(f=>f.method==="model_assisted")||r.modelRunStatus==="succeeded","Inconsistent model evidence");
 ensure(extractionIds[0]===null||extractionIds[1]===null||extractionIds[0]!==extractionIds[1],"Conflicting extraction identity");
 const extractionWarnings=[...r.extractionWarnings];
 const status=r.status==="complete"?(extractionWarnings.length?"needs_manual_review":safe.some(f=>f.change==="uncertain")||["unavailable","invalid_output"].includes(r.modelRunStatus)?"partial":"complete"):r.status;
 // Explicit allowlist: do not export arbitrary imported attributes or imply source authentication.
 return {schemaVersion:"1",comparisonId:r.comparisonId,inputVersionIds:[...r.inputVersionIds],inputDigests:[...r.inputDigests],parserVersion:r.parserVersion,rulesVersion:r.rulesVersion,promptVersion:r.promptVersion,status,findings:safe,extractionWarnings,modelRunStatus:r.modelRunStatus};
}


export function comparisonOutcome(report){
 if(report.status==="complete")return report.findings.length?null:"No supported differences reported. Not a full-contract review.";
 if(report.status==="partial")return "Comparison is incomplete. Review the source documents before drawing a conclusion.";
 return "Could not complete the comparison. Review the source documents manually.";
}

// Use baseline AbortController for browsers without AbortSignal.any/timeout.
export async function readPublicPilot(revision,controller,timeoutMs=30000,request=globalThis.fetch){
 if(revision!==1&&revision!==2)throw Error("Unsupported pilot revision");
 const timer=setTimeout(()=>controller.abort(),timeoutMs);
 try{
  const response=await request("/api/public/pilot/"+revision,{method:"GET",cache:"no-store",signal:controller.signal});
  return response.ok?await response.json():null;
 }finally{clearTimeout(timer)}
}

// Browser validates the fixed public response and freshness independently of local bundle state.
const pilotDeployment="ed2cbdc192630d90f826ef9e43158a7a1f79bece28a78ea43f0fc263a2c0edeb";
const pilotRegistry="91c578f53ddf663ea37b9e0f8ae0a20053e1e5353f2aa031383e81b65b861696#0";
const pilotIssue="74cca76fec6bb3aca09d45174635f3f90442b7fde30c2a4767b637782ee343be#0";
const pilotRevision="95c9becab676b28cc53b529affaffaee2749bdca19b9197907c22cceaea90212#0";
export function publicFresh(r,now=Date.now()){
 return r?.status==="CONFIRMED"&&Number.isSafeInteger(r.tip?.time)&&Number.isSafeInteger(r.tip?.slot)&&r.tip.time===1655683200+r.tip.slot&&now/1000-r.tip.time>=-15&&now/1000-r.tip.time<=120;
}
export function inspectPublicPilot(r,revision,now=Date.now()){
 if(r?.status!=="CONFIRMED")return {status:"UNKNOWN",reason:"Current public chain evidence unavailable or rejected."};
 const d=r.document,g=r.registry,hash=x=>typeof x==="string"&&/^[a-f0-9]{64}$/.test(x),ref=x=>typeof x==="string"&&/^[a-f0-9]{64}#0$/.test(x);
 if(r.scope!=="P2_PINNED_PILOT_PUBLIC_ONLY"||r.schemaVersion!==1||r.requestedRevision!==revision||r.network!=="Cardano Preprod"||r.provider!=="Koios"||r.fileMatch!=="unavailable"||r.identity!=="demo_only"||r.deploymentId!==pilotDeployment||g?.ref!==pilotRegistry||g.status!=="active"||g.epoch!=="0"||!hash(g.documentPublicKey)||!publicFresh(r,now)||!hash(r.tip.hash)||!Number.isSafeInteger(r.tip.height)||r.tip.height<1||d?.revision!==String(revision)||d.ref!==(revision===1?pilotIssue:pilotRevision)||!Number.isSafeInteger(d.depth)||d.depth<3||!ref(d.currentRef)||!/^([1-9][0-9]{0,18})$/.test(d.currentRevision)||BigInt(d.currentRevision)<BigInt(d.revision)||d.revisionStatus!==(d.currentRevision===d.revision?"current":"superseded")||(d.revisionStatus==="current"&&d.currentRef!==d.ref)||!hash(d.commitment)||!hash(d.headerDigest)||typeof d.policy!=="string"||!/^[a-f0-9]{56}$/.test(d.policy)||!hash(d.name))return {status:"UNKNOWN",reason:"Public evidence was stale, malformed or outside the pinned pilot."};
 return r;
}

// Private opening proof for the fixed synthetic P2 pilot. This object never enters a request.
export async function inspectPilotDisclosure(proof,file,observation){
 try{
  if(!publicFresh(observation))return "Unknown: public observation unavailable or expired.";
  const d=observation.document;
  ensure(proof&&Object.keys(proof).sort().join(",")==="anchor,canonicalMetadataBase64,deploymentId,openingHex,revision,schema,warning"&&proof.schema==="passageproof-pilot-disclosure-v1"&&proof.warning==="PRIVATE_OPENING_DO_NOT_PUBLISH"&&proof.deploymentId===observation.deploymentId&&proof.revision===d.revision&&proof.anchor===d.ref,"Wrong proof or revision");
  ensure(file&&file.size>0&&file.size<=10*1024*1024,"Unsupported file");
  const data=new Uint8Array(await file.arrayBuffer());
  let opening,meta,preimage;
  try{
   ensure(dec.decode(data.slice(0,5))==="%PDF-","Unsupported PDF");
   meta=checkedMetadata(proof.canonicalMetadataBase64,data.length);
   opening=bytes(proof.openingHex,32);
   preimage=join(enc.encode("PassageProof:commit:v1\0"),opening,await sha(data),await sha(meta));
   const actual=hex(await sha(preimage));
   if(!publicFresh(observation))return "Unknown: public observation expired during local check.";
   return actual===d.commitment?"Matches confirmed pilot revision "+d.revision:"Does not match confirmed pilot commitment.";
  }finally{data.fill(0);opening?.fill(0);meta?.fill(0);preimage?.fill(0)}
 }catch{return "Does not match or unsupported private proof/PDF."}
}
