import {localDocument} from "../../dist/src/cardano/demo-vault.js";
import {checkLocalDocument} from "../../dist/src/cardano/verify-first-issue.js";
// Return only the synthetic demo's private disclosure; never log it or place it in the web tree.
export function privatePilotDisclosure(revision,receipt){
 if(![1,2].includes(revision)||receipt.status!=="CONFIRMED"||receipt.requestedRevision!==revision||receipt.scope!=="P2_PINNED_PILOT_PUBLIC_ONLY")throw Error("Fresh pinned pilot observation required");
 const age=Date.now()/1000-receipt.tip.time;
 if(age>120||age< -15)throw Error("Stale pilot observation");
 const doc=localDocument(revision,receipt.document.headerDigest);
 try{
  checkLocalDocument(doc,receipt.document.commitment,[]);
  return {proof:{schema:"passageproof-pilot-disclosure-v1",warning:"PRIVATE_OPENING_DO_NOT_PUBLISH",deploymentId:receipt.deploymentId,revision:String(revision),anchor:receipt.document.ref,canonicalMetadataBase64:doc.canonicalMetadata.toString("base64"),openingHex:doc.opening.toString("hex")},pdf:Buffer.from(doc.pdf)};
 }finally{doc.opening.fill(0);doc.canonicalMetadata.fill(0);doc.pdf.fill(0)}
}
