import {readFileSync,statSync} from "node:fs";
import {reviewSignedPaymentEnvelope} from "../../dist/src/cardano/payment-witnesses.js";

if(process.argv[2]==="--help"||process.argv.length!==6){
 console.log("Usage: node tools/cardano/review-payment-envelope.mjs unsigned.hex signed.hex reviewedBodyHash observedPreprodSlot");
 console.log("Offline only. The slot must come from a fresh verified Preprod observation. This does not check UTxOs, protocol parameters or ledger acceptance.");
 process.exit(process.argv[2]==="--help"?0:2);
}
const [unsignedPath,signedPath,bodyHash,slotText]=process.argv.slice(2);
try{
 const load=name=>{
  const info=statSync(name);
  if(!info.isFile()||info.size>65540)throw Error("Expected bounded hex text files.");
  return readFileSync(name,"utf8").trim();
 };
 if(!/^(0|[1-9][0-9]*)$/.test(slotText))throw Error("Expected a decimal Preprod slot.");
 const review=reviewSignedPaymentEnvelope(load(unsignedPath),load(signedPath),bodyHash,Number(slotText));
 console.log(JSON.stringify({scope:"OFFLINE_PAYMENT_ENVELOPE_CHECK_ONLY",...review,ledgerAcceptance:"not_checked"}));
}catch(error){
 const msg=error instanceof Error?error.message:"";
 const safe=["Invalid observed Preprod slot","Invalid reviewed body hash","Envelope exceeds offline review limit","Reviewed unsigned body already has payment witnesses","Expected only Shelley payment witnesses","Signed bytes changed the reviewed transaction body","Signed bytes changed the reviewed script or other non-payment witnesses","Signed envelope rejected by the reviewed Preprod body checks","Observed slot is outside reviewed validity","Signed envelope is not an exact reconstruction with the required valid payment witnesses","Expected bounded hex text files.","Expected a decimal Preprod slot."];
 console.error("Envelope review rejected: "+(safe.includes(msg)?msg:"Malformed or unreadable input."));
 process.exitCode=1;
}
