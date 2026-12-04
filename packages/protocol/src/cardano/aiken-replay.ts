import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CborWriter, toTxUnspentOutput } from "@meshsdk/core-cst";
import { type ChainOutput, type Execution } from "./preprod.js";

export function replaySpend(cbor: string, resolved: { output: ChainOutput; unit?: string; inline?: string }[], aiken: string): Execution {
  if (execFileSync(aiken, ["--version"], { encoding: "utf8", timeout: 15_000 }).trim() !== "aiken v1.1.24+bacbeb3") {
    throw new Error("Expected the pinned Aiken");
  }
  const utxos = resolved.map(({ output, unit, inline }) => toTxUnspentOutput({
    input: output.ref, output: { address: output.address, amount: [{ unit: "lovelace", quantity: output.lovelace.toString() },
      ...(unit ? [{ unit, quantity: "1" }] : [])], ...(inline ? { plutusData: inline } : {}) },
  }));
  const folder = mkdtempSync(join(tmpdir(), "passageproof-spend-"));
  try {
    function write(name: string, hex: string) {
      const file = join(folder, name);
      writeFileSync(file, hex, { flag: "wx", mode: 0o600 });
      return file;
    }
    function array(items: string[]) {
      const writer = new CborWriter();
      writer.writeStartArray(items.length);
      for (const hex of items) writer.writeEncodedValue(Buffer.from(hex, "hex"));
      return writer.encodeAsHex();
    }
    const raw = execFileSync(aiken, ["tx", "simulate", "--zero-time", "1655769600000", "--zero-slot", "86400", "--slot-length", "1000",
      write("tx.hex", cbor), write("inputs.hex", array(utxos.map(u => u.input().toCbor()))),
      write("outputs.hex", array(utxos.map(u => u.output().toCbor())))],
    { encoding: "utf8", timeout: 30_000, stdio: ["ignore", "pipe", "pipe"] });
    const results = JSON.parse(raw);
    if (!Array.isArray(results) || results.length !== 1) throw new Error("Expected one Aiken spend evaluation");
    const [result] = results;
    if (!Number.isSafeInteger(result.mem) || result.mem <= 0 || !Number.isSafeInteger(result.cpu) || result.cpu <= 0 ||
      !Array.isArray(result.traces) || result.traces.length) throw new Error("Invalid Aiken spend evaluation");
    return { mem: result.mem, steps: result.cpu };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}
