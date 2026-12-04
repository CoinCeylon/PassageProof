import { parseArgs } from "node:util";
import { localDocument, readLocal } from "./demo-vault.js";
import { PreprodProvider } from "./preprod.js";
import { verifyFirstIssue } from "./verify-first-issue.js";

let result: Awaited<ReturnType<typeof verifyFirstIssue>>;
try {
  const { values } = parseArgs({ options: { revision: { type: "string" }, pdf: { type: "string" } } });
  const requested = values.revision ?? "1";
  if (requested !== "1" && requested !== "2") throw new Error("Unsupported synthetic revision");
  const revision = requested === "1" ? 1 : 2;
  const blueprint = readLocal("evidence/p2.1/plutus-templates.json", 1024 * 1024);
  result = await verifyFirstIssue(new PreprodProvider(), blueprint,
    digest => localDocument(revision, digest, values.pdf), Date.now, BigInt(revision));
} catch {
  result = { result: "UNKNOWN", reason: "Required local input unavailable. Usage: verify-first-issue-cli.js [--revision 1|2] [--pdf LOCAL_FILE]" };
}
console.log(JSON.stringify({ ...result, scope: "Demo issuer — no official identity verification." }, null, 2));
process.exitCode = { VALID: 0, INVALID: 1, UNKNOWN: 2 }[result.result];
