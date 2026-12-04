// Re-execute the public bootstrap and issuance with Aiken's independent UPLC runtime.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CborWriter, deserializeTx, toTxUnspentOutput } from "@meshsdk/core-cst";
import { PreprodProvider } from "../../dist/src/cardano/preprod.js";
import { firstIssue } from "../../dist/src/cardano/verify-first-issue.js";

const [aiken] = process.argv.slice(2);
assert(aiken, "Pass the pinned Aiken executable path");
assert.equal(execFileSync(aiken, ["--version"], { encoding: "utf8" }).trim(), "aiken v1.1.24+bacbeb3");
const provider = new PreprodProvider();
const [bootstrap, issue] = await Promise.all([
  provider.mintHistory(firstIssue.bootstrapTransactionId), provider.mintHistory(firstIssue.issuanceTransactionId),
]);
const registry = deserializeTx(bootstrap.cbor).body().outputs()[0].datum().asInlineData().toCbor();
const scratch = mkdtempSync(join(tmpdir(), "passageproof-aiken-"));
function writeArray(name, values) {
  const writer = new CborWriter();
  writer.writeStartArray(values.length);
  for (const value of values) writer.writeEncodedValue(Buffer.from(value.toCbor(), "hex"));
  const path = join(scratch, name);
  writeFileSync(path, writer.encodeAsHex(), { mode: 0o600 });
  return path;
}
try {
  const results = [];
  for (const tx of [bootstrap, issue]) {
    const body = deserializeTx(tx.cbor).body();
    assert.equal(body.hash().toString(), tx.hash);
    assert(tx.validContract && tx.depth >= 3);
    const refs = [body.inputs(), body.collateral(), body.referenceInputs()].flatMap(set => set?.values() ?? []);
    const resolved = await Promise.all(refs.map(async input => {
      const ref = { txHash: input.transactionId(), outputIndex: Number(input.index()) };
      const row = await provider.utxo(ref);
      const isRegistry = ref.txHash === bootstrap.hash && ref.outputIndex === 0;
      assert.equal(row.hasDatum, isRegistry);
      assert(!row.hasReferenceScript);
      return toTxUnspentOutput({ input: ref, output: {
        address: row.address,
        amount: [{ unit: "lovelace", quantity: row.lovelace.toString() },
          ...row.assets.map(a => ({ unit: a.policy_id + a.asset_name, quantity: a.quantity }))],
        ...(isRegistry ? { plutusData: registry } : {}),
      } });
    }));
    const wire = join(scratch, "tx.hex");
    writeFileSync(wire, tx.cbor, { mode: 0o600 });
    const args = ["tx", "simulate", "--zero-time", "1655769600000", "--zero-slot", "86400", "--slot-length", "1000",
      wire, writeArray("inputs.hex", resolved.map(u => u.input())), writeArray("outputs.hex", resolved.map(u => u.output()))];
    const execution = JSON.parse(execFileSync(aiken, args, { encoding: "utf8", timeout: 15_000 }));
    const [mint] = execution;
    assert(execution.length === 1 && Number.isSafeInteger(mint.mem) && Number.isSafeInteger(mint.cpu) &&
      mint.mem > 0 && mint.cpu > 0 && mint.traces.length === 0);
    results.push({ transactionId: tx.hash, execution });
  }
  console.log(JSON.stringify({ result: "PASS", runtime: "Aiken 1.1.24+bacbeb3", transactions: results }, null, 2));
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
