import { header, hex, nextCounter } from "../encoding.js";
import { encodeDocumentDatum, type DocumentDatum } from "../state-codec.js";

export function prepareSuccessor(prior: DocumentDatum, commitment: string, keyEpoch: bigint) {
  if (prior.status !== "active" || commitment === prior.commitment) throw new Error("Revision requires active state and a changed commitment");
  const deployment = { networkMagic: "1", deploymentId: prior.deploymentId };
  const revision = nextCounter(prior.revision);
  const { registryPolicy, registryName, documentPolicy, documentName } = prior;
  const fields = { ...deployment, schemaVersion: "1", registryPolicy, registryName, documentPolicy, documentName,
    action: "revise", revision: revision.toString(), previousHeaderDigest: prior.headerDigest, commitment, keyEpoch: keyEpoch.toString() };
  const encoded = header(Buffer.from(JSON.stringify(fields)), deployment, hex(prior.headerDigest, 32));
  const headerDigest = encoded.digest.toString("hex");
  const datum = encodeDocumentDatum({ ...prior, revision, commitment, previousHeaderDigest: prior.headerDigest, headerDigest, keyEpoch });
  return { fields, headerDigest, headerBytes: encoded.bytes.toString("hex"), datum: datum.toString("hex") };
}
