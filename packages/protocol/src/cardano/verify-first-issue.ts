import { AssetId, blake2b, deserializeTx, HexBlob, RedeemerTag, type TransactionBody } from "@meshsdk/core-cst";
import { commitment, header, hex, sha256 } from "../encoding.js";
import { verifyDigest } from "../signature.js";
import { decodeDocumentDatum, decodeRedeemer, decodeRegistryDatum, type DocumentDatum } from "../state-codec.js";
import { enrollmentDigest } from "./bootstrap.js";
import { applyDocumentScripts } from "./issue.js";
import { type AssetOutput, type MintHistory, type PreprodProvider, type TxRef, type VerificationTip } from "./preprod.js";
import { prepareSuccessor } from "./revision-state.js";

export const firstIssue = {
  bootstrapTransactionId: "91c578f53ddf663ea37b9e0f8ae0a20053e1e5353f2aa031383e81b65b861696",
  bootstrapSeed: { txHash: "5ccb3fe06d99faa6c47cf2f95366a75e672286ed54495aa284d01850f0d79c74", outputIndex: 1 },
  registryDatumHash: "1a228ddbac46e59e519935ab2f490ff6851adfb83c31f17f505e1464dc7541c2",
  deploymentId: "ed2cbdc192630d90f826ef9e43158a7a1f79bece28a78ea43f0fc263a2c0edeb",
  governancePaymentKeyHash: "30cae79a7da4019e770c4fb45fd0cd575c057e575675607392af2b76",
  issuanceTransactionId: "74cca76fec6bb3aca09d45174635f3f90442b7fde30c2a4767b637782ee343be",
} as const;

export type LocalDocument = { pdf: Uint8Array; canonicalMetadata: Buffer; opening: Buffer };
type Reader = Pick<PreprodProvider, "verificationTip" | "mintHistory" | "assetOutputs"> &
  Partial<Pick<PreprodProvider, "scriptHistory" | "utxo">>;
type Result =
  | { result: "VALID"; reason: string; evidence: Record<string, unknown> }
  | { result: "INVALID" | "UNKNOWN"; reason: string };
class VerificationError extends Error {
  constructor(readonly verdict: "INVALID" | "UNKNOWN", message: string) { super(message); }
}
function need(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new VerificationError("UNKNOWN", reason);
}
function verify(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new VerificationError("INVALID", reason);
}

const outref = (ref: TxRef) => `${ref.txHash}#${ref.outputIndex}`;
const datumHash = (datum: string) => blake2b.hash(HexBlob(datum), 32);
const refs = (inputs: ReturnType<TransactionBody["inputs"]> | undefined) =>
  inputs?.values().map(input => `${input.transactionId()}#${input.index()}`) ?? [];
const singleton = (xs: unknown[], policy: string, name: string) => {
  const a = xs[0] as { policy_id?: unknown; asset_name?: unknown; quantity?: unknown } | undefined;
  return xs.length === 1 && a?.policy_id === policy && a.asset_name === name && a.quantity === "1";
};

function checkTip(tip: VerificationTip, now: number) {
  const age = now / 1000 - tip.time;
  need(age >= -15 && age <= 120 && tip.time === 1655683200 + tip.slot, "Preprod tip is stale, future-dated or inconsistent");
}

function checkMint(history: MintHistory, tip: VerificationTip, expectedHash: string, seed: TxRef, expectedReferences: string[],
  script: { hash: string; single: string }, unit: string, address: string) {
  need(history.hash === expectedHash && history.slot <= tip.slot && history.depth >= 3 && tip.height - history.height >= 3,
    "Missing or insufficiently confirmed mint history");
  const tx = deserializeTx(history.cbor);
  const body = tx.body(), witnesses = tx.witnessSet();
  need(body.hash().toString() === expectedHash && tx.toCbor() === history.cbor, "Provider transaction bytes do not reproduce the expected transaction ID");
  need(tx.isValid() === history.validContract && history.policy === script.hash, "Provider mint outcome conflicts with the expected policy or envelope");
  verify(tx.isValid(), "Mint failed on chain");
  const start = body.validityStartInterval(), end = body.ttl();
  need(start !== undefined && end !== undefined && start <= history.slot && history.slot < end, "Inconsistent inclusion slot");
  verify(body.networkId() === 0 && !tx.auxiliaryData() && !body.auxiliaryDataHash() && !body.certs() && !body.withdrawals() &&
    !body.votingProcedures() && !body.proposalProcedures() && !body.donation() && !body.update(),
  "Unexpected network, auxiliary data or actions in the pilot mint");
  verify(JSON.stringify(refs(body.inputs())) === JSON.stringify([outref(seed)]) &&
    JSON.stringify(refs(body.referenceInputs())) === JSON.stringify(expectedReferences), "Mint seed or historical registry reference mismatch");
  verify(body.mint()?.size === 1 && body.mint()?.get(AssetId(unit)) === 1n, "Mint does not create exactly one expected NFT");
  const scripts = witnesses.plutusV3Scripts()?.values() ?? [];
  const redeemers = witnesses.redeemers()?.values() ?? [];
  const r = redeemers[0];
  verify(scripts.length === 1 && scripts[0]?.rawBytes() === script.single && scripts[0]?.hash() === script.hash &&
    !witnesses.nativeScripts() && !witnesses.plutusV1Scripts() && !witnesses.plutusV2Scripts() &&
    !witnesses.bootstraps() && !witnesses.plutusData() && redeemers.length === 1 && r?.tag() === RedeemerTag.Mint && r.index() === 0n,
  "Unexpected mint script or redeemer");
  const outputs = body.outputs(), o = outputs[0], inline = o?.datum()?.asInlineData()?.toCbor();
  verify(outputs.length === 2 && o && inline && o.address().toBech32() === address && o.amount().coin() > 0n &&
    o.amount().multiasset()?.size === 1 && o.amount().multiasset()?.get(AssetId(unit)) === 1n && !o.scriptRef() &&
    !outputs[1]?.datum() && !outputs[1]?.scriptRef() && !outputs[1]?.amount().multiasset()?.size,
  "Invalid mint state output or change");
  return { body, witnesses, inline, lovelace: o.amount().coin(), redeemer: Buffer.from(r.data().toCbor(), "hex") };
}

function checkCurrent(rows: AssetOutput[], history: MintHistory, policy: string, name: string, address: string,
  state: { inline: string; lovelace: bigint }, label: string) {
  const [row] = rows;
  need(rows.length === 1 && row && !row.spent, `${label} singleton state missing, spent or ambiguous`);
  verify(singleton(row.assets, policy, name), `${label} does not carry the expected singleton NFT`);
  need(outref(row.ref) === `${history.hash}#0`, `${label} current output differs from the mint; successor verification is outside this demo`);
  need(row.height === history.height && row.inlineDatum === state.inline && row.datumHash === datumHash(state.inline) &&
    row.address === address && row.lovelace === state.lovelace && !row.hasReferenceScript,
  `${label} current state conflicts with the historical output`);
}

function checkSignature(digest: Buffer, signature: string, key: string, label: string) {
  const result = verifyDigest(digest, hex(signature, 64), hex(key, 32));
  need(result !== "unavailable", "Ed25519 verification unavailable");
  verify(result === "valid", `${label} signature invalid`);
}

function checkSigners(mint: Pick<ReturnType<typeof checkMint>, "body" | "witnesses">, hash: string, expected: string[]) {
  const witnesses = mint.witnesses.vkeys()?.values() ?? [];
  const actual = witnesses.map(w => blake2b.hash(HexBlob(w.vkey()), 28).toString()).sort();
  const required = mint.body.requiredSigners()?.values().map(k => k.toCore()).sort();
  verify(new Set(expected).size === 2 && JSON.stringify(actual) === JSON.stringify([...expected].sort()) &&
    JSON.stringify(required) === JSON.stringify(actual), "Required issuer or governance payment witness missing or unexpected");
  for (const w of witnesses) checkSignature(hex(hash, 32), w.signature(), w.vkey(), "Payment");
}

type RevisionAnchor = { history: MintHistory; state: DocumentDatum; inline: string; lovelace: bigint };

function readSuccessor(history: MintHistory, expectedHash: string, tip: VerificationTip, registryRef: string,
  script: { address: string; hash: string; single: string }, unit: string, signers: string[]) {
  need(history.hash === expectedHash && history.slot <= tip.slot && history.depth >= 3 && tip.height - history.height >= 3,
    "Missing or insufficiently confirmed successor history");
  const tx = deserializeTx(history.cbor), body = tx.body(), witnesses = tx.witnessSet();
  need(body.hash().toString() === expectedHash && tx.toCbor() === history.cbor &&
    tx.isValid() === history.validContract && history.policy === script.hash, "Conflicting successor body or script outcome");
  const start = body.validityStartInterval(), end = body.ttl();
  need(start !== undefined && end !== undefined && start <= history.slot && history.slot < end, "Inconsistent successor inclusion slot");
  verify(tx.isValid() && body.networkId() === 0 && !body.mint() && !tx.auxiliaryData() && !body.auxiliaryDataHash() &&
    !body.certs() && !body.withdrawals() && !body.votingProcedures() && !body.proposalProcedures() && !body.donation() && !body.update(),
  "Invalid or unexpected successor actions");
  verify(JSON.stringify(refs(body.referenceInputs())) === JSON.stringify([registryRef]),
    "Successor registry reference differs from the authenticated immutable registry");
  checkSigners({ body, witnesses }, history.hash, signers);
  const attached = witnesses.plutusV3Scripts()?.values() ?? [], redeemers = witnesses.redeemers()?.values() ?? [];
  const r = redeemers[0];
  verify(attached.length === 1 && attached[0]?.rawBytes() === script.single && attached[0]?.hash() === script.hash &&
    !witnesses.nativeScripts() && !witnesses.plutusV1Scripts() && !witnesses.plutusV2Scripts() &&
    !witnesses.bootstraps() && !witnesses.plutusData() && redeemers.length === 1 && r?.tag() === RedeemerTag.Spend,
  "Unexpected successor script or redeemer");
  const inputs = body.inputs().values().slice().sort((a, b) =>
    a.transactionId().localeCompare(b.transactionId()) || Number(a.index()) - Number(b.index()));
  const previous = inputs[Number(r.index())];
  verify(inputs.length === 2 && previous && previous.index() === 0n, "Unsupported successor inputs or predecessor index");
  const [next, change, ...extra] = body.outputs();
  const inline = next?.datum()?.asInlineData()?.toCbor();
  verify(next && inline && change && extra.length === 0 && next.address().toBech32() === script.address &&
    next.amount().coin() > 0n && next.amount().multiasset()?.size === 1 && next.amount().multiasset()?.get(AssetId(unit)) === 1n &&
    !next.scriptRef() && !change.datum() && !change.scriptRef() && !change.amount().multiasset()?.size,
  "Invalid successor singleton output or change");
  const action = decodeRedeemer("document_state", Buffer.from(r.data().toCbor(), "hex"));
  verify(action.action === "revise", "Unsupported successor operation");
  return { history, inline, lovelace: next.amount().coin(), state: decodeDocumentDatum(Buffer.from(inline, "hex")),
    signature: action.signature, previous: { txHash: previous.transactionId(), outputIndex: 0 } };
}

async function walkSuccessors(reader: Reader, current: AssetOutput, first: RevisionAnchor, tip: VerificationTip,
  script: { address: string; hash: string; single: string }, documentKey: string, signers: string[]) {
  const { documentPolicy, documentName, keyEpoch } = first.state;
  const registryRef = `${firstIssue.bootstrapTransactionId}#0`;
  need(current.ref.outputIndex === 0 && reader.scriptHistory && reader.utxo, "Unsupported successor verification inputs");
  const descending: (ReturnType<typeof readSuccessor> & { resolvedPrior: Awaited<ReturnType<PreprodProvider["utxo"]>> })[] = [];
  const seen = new Set<string>();
  let hash = current.ref.txHash;
  while (hash !== first.history.hash) {
    need(!seen.has(hash) && seen.size < 256, "Cyclic or over-limit document history");
    seen.add(hash);
    const step = readSuccessor(await reader.scriptHistory(hash), hash, tip, registryRef, script,
      documentPolicy + documentName, signers);
    const source = await reader.utxo(step.previous);
    need(source.spent && outref(source.ref) === outref(step.previous), "Predecessor spend is missing or contradictory");
    verify(source.address === script.address && singleton(source.assets, documentPolicy, documentName),
      "Predecessor does not carry the expected document NFT");
    descending.push({ ...step, resolvedPrior: source });
    hash = step.previous.txHash;
  }
  const chain: RevisionAnchor[] = [first];
  for (const step of descending.reverse()) {
    const prior = chain.at(-1)!;
    const differentBlock = step.history.slot > prior.history.slot && step.history.height > prior.history.height;
    const sameBlock = step.history.slot === prior.history.slot && step.history.height === prior.history.height &&
      step.history.block === prior.history.block;
    need(differentBlock || sameBlock, "Successor ordering is inconsistent");
    need(step.resolvedPrior.lovelace === prior.lovelace && step.resolvedPrior.height === prior.history.height &&
      step.resolvedPrior.hasDatum && !step.resolvedPrior.hasReferenceScript, "Predecessor output differs from the transaction history");
    verify(step.state.revision === prior.state.revision + 1n && step.state.previousHeaderDigest === prior.state.headerDigest &&
      step.state.commitment !== prior.state.commitment && step.lovelace >= prior.lovelace,
    "Successor revision, predecessor, commitment or deposit is invalid");
    const intended = prepareSuccessor(prior.state, step.state.commitment, keyEpoch);
    verify(step.inline === intended.datum, "Successor identity, issuer epoch or signed header is invalid");
    checkSignature(hex(intended.headerDigest, 32), step.signature, documentKey, "Successor issuer document");
    chain.push(step);
  }
  return chain;
}

export function checkLocalDocument(local: LocalDocument, expectedCommitment: string, envelopes: readonly string[]) {
  const metadata = JSON.parse(local.canonicalMetadata.toString("utf8"));
  verify(metadata.byteLength === String(local.pdf.length), "Local PDF length differs from the authenticated metadata");
  const calculated = commitment(local.pdf, local.canonicalMetadata, local.opening);
  try {
    verify(calculated.digest.toString("hex") === expectedCommitment, "Local PDF, metadata or opening does not match the anchored commitment");
    const hidden = [Buffer.from(local.pdf), local.canonicalMetadata, local.opening, calculated.fileDigest, calculated.metadataDigest];
    for (const field of ["claimedIssuedAt", "mediaType", "documentType"]) {
      if (typeof metadata[field] === "string") hidden.push(Buffer.from(metadata[field]));
    }
    for (const envelope of envelopes) {
      const bytes = Buffer.from(envelope, "hex");
      verify(hidden.every(secret => !bytes.includes(secret) && !bytes.includes(Buffer.from(secret.toString("hex")))),
        "Private document material found in a verified transaction");
    }
  } finally {
    calculated.canonical.fill(0);
    calculated.fileDigest.fill(0);
    calculated.metadataDigest.fill(0);
    calculated.preimage.fill(0);
  }
}

async function verifyPilot(reader: Reader, blueprint: Uint8Array,
  loadDocument: ((headerDigest: string) => LocalDocument) | null, now: () => number, requestedRevision: bigint): Promise<Result> {
  let unavailable = "Preprod history, singleton state or pinned deployment evidence is unavailable or malformed.";
  try {
    const root = firstIssue;
    const seed = { txHash: root.bootstrapTransactionId, outputIndex: 1 };
    const scripts = applyDocumentScripts(blueprint, root, seed);
    const registryPolicy = scripts.bootstrap.mint.hash, registryName = scripts.bootstrap.assetName;
    const documentPolicy = scripts.mint.hash, documentName = scripts.name;
    const before = await reader.verificationTip();
    checkTip(before, now());
    const [bootstrap, issue, registryRows, documentRows] = await Promise.all([
      reader.mintHistory(root.bootstrapTransactionId), reader.mintHistory(root.issuanceTransactionId),
      reader.assetOutputs(registryPolicy, registryName), reader.assetOutputs(documentPolicy, documentName),
    ]);
    const registryAddress = scripts.bootstrap.registry.address;
    const regMint = checkMint(bootstrap, before, root.bootstrapTransactionId, root.bootstrapSeed, [],
      scripts.bootstrap.mint, registryPolicy + registryName, registryAddress);
    checkCurrent(registryRows, bootstrap, registryPolicy, registryName, registryAddress, regMint, "Registry");
    verify(datumHash(regMint.inline) === root.registryDatumHash, "Registry datum differs from the pinned bootstrap");
    const registry = decodeRegistryDatum(Buffer.from(regMint.inline, "hex"));
    verify(registry.deploymentId === root.deploymentId && registry.registryPolicy === registryPolicy && registry.registryName === registryName &&
      registry.registryRevision === 0n && registry.keyEpoch === 0n && registry.status === "active" && registry.unsafeThroughEpoch === null,
    "Registry does not authorize the immutable demo epoch");
    const signers = [registry.transactionKeyHash, root.governancePaymentKeyHash];
    checkSigners(regMint, bootstrap.hash, signers);
    const enrolled = enrollmentDigest(scripts.bootstrap, { ...root, issuerPaymentKeyHash: registry.transactionKeyHash,
      issuerPublicKey: registry.documentPublicKey });
    checkSignature(enrolled, decodeRedeemer("registry_bootstrap", regMint.redeemer).newKeyProof, registry.documentPublicKey, "Enrollment");
    need(issue.height > bootstrap.height && issue.slot > bootstrap.slot, "Issuance history precedes registry enrollment");
    const docMint = checkMint(issue, before, root.issuanceTransactionId, seed, [`${bootstrap.hash}#0`],
      scripts.mint, documentPolicy + documentName, scripts.state.address);
    checkSigners(docMint, issue.hash, signers);
    const d = decodeDocumentDatum(Buffer.from(docMint.inline, "hex"));
    verify(d.deploymentId === root.deploymentId && d.registryPolicy === registryPolicy && d.registryName === registryName &&
      d.documentPolicy === documentPolicy && d.documentName === documentName && d.status === "active" &&
      d.revision === 1n && d.keyEpoch === registry.keyEpoch && d.previousHeaderDigest === "00".repeat(32),
    "Document identity, status or epoch does not match issued revision 1");
    const deployment = { networkMagic: "1", deploymentId: d.deploymentId };
    const signed = header(Buffer.from(JSON.stringify({ ...deployment, schemaVersion: "1", registryPolicy, registryName,
      documentPolicy, documentName, action: "issue", revision: "1", keyEpoch: d.keyEpoch.toString(),
      previousHeaderDigest: d.previousHeaderDigest, commitment: d.commitment })), deployment);
    verify(signed.digest.toString("hex") === d.headerDigest, "Reconstructed header digest differs from the anchored datum");
    checkSignature(signed.digest, decodeRedeemer("document_mint", docMint.redeemer).signature, registry.documentPublicKey, "Issuer document");
    const [current] = documentRows;
    need(documentRows.length === 1 && current && !current.spent, "Document singleton state missing, spent or ambiguous");
    verify(singleton(current.assets, documentPolicy, documentName), "Document does not carry the expected singleton NFT");
    const first = { history: issue, state: d, inline: docMint.inline, lovelace: docMint.lovelace };
    const chain = outref(current.ref) === `${issue.hash}#0` ? [first] :
      await walkSuccessors(reader, current, first, before, scripts.state, registry.documentPublicKey, signers);
    const head = chain.at(-1)!;
    checkCurrent(documentRows, head.history, documentPolicy, documentName, scripts.state.address, head, "Document");
    const [after, finalRegistry, finalDocument] = await Promise.all([
      reader.verificationTip(), reader.assetOutputs(registryPolicy, registryName), reader.assetOutputs(documentPolicy, documentName),
    ]);
    checkTip(after, now());
    checkTip(before, now());
    need(after.slot >= before.slot && after.height >= before.height &&
      (after.height !== before.height || after.hash === before.hash), "Preprod tip changed inconsistently during verification");
    checkCurrent(finalRegistry, bootstrap, registryPolicy, registryName, registryAddress, regMint, "Registry");
    checkCurrent(finalDocument, head.history, documentPolicy, documentName, scripts.state.address, head, "Document");
    const selected = chain.find(anchor => anchor.state.revision === requestedRevision);
    need(selected, "Requested revision has no confirmed anchor");
    const historical = selected !== head;
    if (loadDocument) {
      unavailable = "Local PDF or encrypted opening is unavailable, malformed or failed authentication.";
      const local = loadDocument(selected.state.headerDigest);
      try {
        checkLocalDocument(local, selected.state.commitment, [bootstrap.cbor, ...chain.map(a => a.history.cbor)]);
      } finally {
        local.opening.fill(0);
        local.canonicalMetadata.fill(0);
      }
    }
    checkTip(after, now());
    const revision = selected.state;
    const anchor = selected.history;
    return { result: "VALID", reason: !loadDocument ? "Pinned pilot chain history confirmed; no local file was checked." : historical ? "The local PDF matches a historically authorized, superseded revision." :
      "The local PDF matches the current revision authorized by the PassageProof demo registry.",
      evidence: { network: "Cardano Preprod", provider: "Koios", tip: after, registry: {
        ref: `${bootstrap.hash}#0`, block: bootstrap.block, slot: bootstrap.slot, depth: Math.min(before.height - bootstrap.height, bootstrap.depth),
        policy: registryPolicy, name: registryName, status: registry.status, epoch: registry.keyEpoch.toString(),
        documentPublicKey: registry.documentPublicKey,
      }, document: { ref: `${anchor.hash}#0`, block: anchor.block, slot: anchor.slot, depth: Math.min(before.height - anchor.height, anchor.depth),
        policy: documentPolicy, name: documentName, status: revision.status, revisionStatus: historical ? "superseded" : "current",
        revision: revision.revision.toString(), commitment: revision.commitment, headerDigest: revision.headerDigest,
        datumHash: datumHash(selected.inline), envelopeSha256: sha256(Buffer.from(anchor.cbor, "hex")).toString("hex"),
        currentRef: `${head.history.hash}#0`, currentRevision: head.state.revision.toString(),
        lineage: chain.map(a => ({ ref: `${a.history.hash}#0`, headerDigest: a.state.headerDigest, previousHeaderDigest: a.state.previousHeaderDigest })),
      }, verified: ["bootstrap and mint history", "singleton registry and document", "enrollment proof", "issuer and governance witnesses",
        "issuer-document signature", ...(loadDocument ? ["local PDF commitment", "no confidential document fields in mint envelopes"] : [])] } };
  } catch (error) {
    if (error instanceof VerificationError) return { result: error.verdict, reason: error.message };
    return { result: "UNKNOWN", reason: unavailable };
  }
}


// Preserve the original file-verification API: never produce a VALID file result without a local document.
export async function verifyFirstIssue(reader: Reader, blueprint: Uint8Array,
  loadDocument: (headerDigest: string) => LocalDocument, now: () => number = Date.now, requestedRevision = 1n): Promise<Result> {
  if(typeof loadDocument!=="function")return {result:"UNKNOWN",reason:"Local document loader required"};
  return verifyPilot(reader,blueprint,loadDocument,now,requestedRevision);
}

// Public-only read of this independently pinned P2 pilot. No file, opening or private key access.
// CONFIRMED is deliberately a different verdict from VALID (local file matched).
export async function verifyPublicPilot(reader: Reader, blueprint: Uint8Array, requestedRevision: 1|2, now:()=>number=Date.now) {
  if(requestedRevision!==1&&requestedRevision!==2)throw Error("Unsupported pilot revision");
  const r=await verifyPilot(reader,blueprint,null,now,BigInt(requestedRevision));
  const base={schemaVersion:1,scope:"P2_PINNED_PILOT_PUBLIC_ONLY",network:"Cardano Preprod",provider:"Koios",requestedRevision,
    fileMatch:"unavailable",identity:"demo_only",checkedAt:new Date(now()).toISOString()};
  if(r.result!=="VALID")return {...base,status:r.result,reason:r.reason};
  const e=r.evidence as {tip:VerificationTip;registry:{ref:string;status:string;epoch:string;documentPublicKey:string};document:{ref:string;revision:string;revisionStatus:string;currentRef:string;currentRevision:string;depth:number;policy:string;name:string;commitment:string;headerDigest:string;lineage:Array<{ref:string;headerDigest:string;previousHeaderDigest:string}>}};
  return {...base,status:"CONFIRMED" as const,reason:"Pinned pilot history and issuer signature authenticated against fresh provider evidence. No PDF or official identity was checked.",
    deploymentId:firstIssue.deploymentId,tip:{hash:e.tip.hash,height:e.tip.height,slot:e.tip.slot,time:e.tip.time},
    registry:{ref:e.registry.ref,status:e.registry.status,epoch:e.registry.epoch,documentPublicKey:e.registry.documentPublicKey},
    document:{ref:e.document.ref,revision:e.document.revision,revisionStatus:e.document.revisionStatus,currentRef:e.document.currentRef,currentRevision:e.document.currentRevision,
      depth:e.document.depth,policy:e.document.policy,name:e.document.name,commitment:e.document.commitment,headerDigest:e.document.headerDigest,lineage:e.document.lineage}};
}
