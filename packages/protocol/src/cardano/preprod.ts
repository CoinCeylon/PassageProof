import { deserializeTx } from "@meshsdk/core-cst";
import { decimal, hex, sha256 } from "../encoding.js";

const API = "https://preprod.koios.rest/api/v1/";
const U32 = 0xffffffffn;
type Row = Record<string, unknown>;
export type TxRef = Readonly<{ txHash: string; outputIndex: number }>;
export type Execution = Readonly<{ mem: number; steps: number }>;
export type Tip = Readonly<{ hash: string; epoch: number; height: number; slot: number; time: number }>;
export type PreprodParameters = Readonly<{
  feeFixed: number; feePerByte: number; coinsPerByte: number; maxTxSize: number; maxValueSize: number;
  collateralPercent: number; maxCollateralInputs: number; memoryPrice: number; stepsPrice: number;
  maxMemory: number; maxSteps: number; refScriptPrice: number; costModels: number[][];
}>;
export type Snapshot = Readonly<{ tip: Tip; parameters: PreprodParameters; parametersSha256: string }>;
export type ChainOutput = Readonly<{
  ref: TxRef; address: string; lovelace: bigint; height: number; spent: boolean; assets: unknown[];
  hasDatum: boolean; hasReferenceScript: boolean;
}>;
export type VerificationTip = Pick<Tip, "hash" | "height" | "slot" | "time">;
export type MintHistory = {
  hash: string; block: string; height: number; slot: number; depth: number;
  cbor: string; validContract: boolean; policy: string;
};
export type AssetOutput = ChainOutput & { inlineDatum: string; datumHash: string };

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function object(value: unknown): Row {
  check(value && typeof value === "object" && !Array.isArray(value), "Malformed provider object");
  return value as Row;
}
function rows(value: unknown): Row[] {
  check(Array.isArray(value), "Malformed provider rows");
  return value.map(object);
}
function integer(value: unknown, minimum = 0): number {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= minimum, "Invalid provider integer");
  return value;
}
function price(value: unknown): number {
  check(typeof value === "number" && Number.isFinite(value) && value > 0, "Invalid protocol price");
  return value;
}
function hash(value: unknown, width = 32): string {
  return hex(value, width).toString("hex");
}
function text(value: unknown): string {
  check(typeof value === "string" && value.length > 0 && value.length <= 256, "Malformed provider string");
  return value;
}
function dataBytes(value: unknown): string {
  check(typeof value === "string" && value.length > 0 && value.length <= 64 * 1024 &&
    value.length % 2 === 0 && !/[^0-9a-f]/.test(value), "Malformed provider datum bytes");
  return value;
}
export function parseRef(value: string): TxRef {
  const parts = value.split("#");
  check(parts.length === 2, "Expected txid#index");
  return { txHash: hash(parts[0]), outputIndex: Number(decimal(parts[1], U32)) };
}
export function parseProtocolParameters(value: unknown): PreprodParameters {
  const v = object(value);
  const prices = object(v.executionUnitPrices);
  const caps = object(v.maxTxExecutionUnits);
  const cost = object(v.costModels);
  const costModels = ["PlutusV1", "PlutusV2", "PlutusV3"].map((lang, index) => {
    const row = cost[lang];
    check(Array.isArray(row) && row.length >= [166, 175, 251][index]! && row.length <= 1024 &&
      row.every(n => typeof n === "number" && Number.isSafeInteger(n)), "Missing or inexact network cost model");
    return row as number[];
  });
  return {
    feeFixed: integer(v.txFeeFixed, 1), feePerByte: integer(v.txFeePerByte, 1),
    coinsPerByte: integer(v.utxoCostPerByte, 1), maxTxSize: integer(v.maxTxSize, 1),
    maxValueSize: integer(v.maxValueSize, 1), collateralPercent: integer(v.collateralPercentage, 1),
    maxCollateralInputs: integer(v.maxCollateralInputs, 1), memoryPrice: price(prices.priceMemory),
    stepsPrice: price(prices.priceSteps), maxMemory: integer(caps.memory, 1), maxSteps: integer(caps.steps, 1),
    refScriptPrice: price(v.minFeeRefScriptCostPerByte), costModels,
  };
}

export class PreprodProvider {
  // Callers never supply arbitrary endpoints or transaction submission methods.
  constructor(private readonly request: typeof fetch = fetch) {}

  private async read(path: string, payload?: object): Promise<{ value: unknown; raw: Buffer }> {
    const options: RequestInit = { redirect: "error", cache: "no-store", signal: AbortSignal.timeout(15_000) };
    if (payload !== undefined) Object.assign(options, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
    const response = await this.request(API + path, options);
    check(response.ok && response.body, `Preprod provider ${path} HTTP ${response.status}`);
    const chunks: Uint8Array[] = [];
    const reader = response.body.getReader();
    let size = 0;
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > 2 * 1024 * 1024) {
        await reader.cancel();
        throw new Error("Provider response too large");
      }
      chunks.push(chunk.value);
    }
    const raw = Buffer.concat(chunks);
    return { value: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)) as unknown, raw };
  }

  async snapshot(now = Date.now()): Promise<Snapshot> {
    const [genesis, latest, protocol] = await Promise.all([
      this.read("genesis?select=networkmagic,networkid"), this.read("tip"), this.read("cli_protocol_params"),
    ]);
    const network = rows(genesis.value);
    check(network.length === 1 && network[0]?.networkmagic === "1" && network[0]?.networkid === "Testnet",
      "Provider does not identify as Cardano Preprod");
    const result = rows(latest.value);
    check(result.length === 1, "Ambiguous provider tip");
    const tip = result[0]!;
    const time = integer(tip.block_time, 1);
    const age = now / 1000 - time;
    check(age >= -15 && age <= 120, "Preprod tip is stale or future-dated");
    return {
      tip: { hash: hash(tip.hash), epoch: integer(tip.epoch_no), height: integer(tip.block_height, 1),
        slot: integer(tip.abs_slot), time },
      parameters: parseProtocolParameters(protocol.value),
      parametersSha256: sha256(protocol.raw).toString("hex"),
    };
  }

  async addressOutputRefs(addresses: readonly string[]): Promise<TxRef[]> {
    check(addresses.length === 2 && new Set(addresses).size === 2 &&
      addresses.every(address => /^addr_test1[0-9a-z]{53}$/.test(address)), "Expected two dedicated Preprod payment addresses");
    const { value } = await this.read("address_utxos?limit=33", { _addresses: addresses, _extended: true });
    const result = rows(value);
    check(result.length <= 32, "Too many outputs for automatic discovery; select explicit references");
    const refs = result.map(row => {
      check(typeof row.address === "string" && addresses.includes(row.address) && row.is_spent === false,
        "Discovery returned an unrequested address or spent output");
      return parseRef(`${row.tx_hash}#${integer(row.tx_index)}`);
    });
    check(new Set(refs.map(ref => `${ref.txHash}#${ref.outputIndex}`)).size === refs.length, "Duplicate discovery outputs");
    return refs;
  }

  async utxo(ref: TxRef): Promise<ChainOutput> {
    parseRef(`${ref.txHash}#${ref.outputIndex}`);
    const { value } = await this.read("utxo_info", { _utxo_refs: [`${ref.txHash}#${ref.outputIndex}`], _extended: true });
    const result = rows(value);
    check(result.length === 1, "Preprod UTxO unavailable or ambiguous");
    const row = result[0]!;
    check(row.tx_hash === ref.txHash && row.tx_index === ref.outputIndex && typeof row.is_spent === "boolean",
      "Provider did not return the requested UTxO with a spent status");
    check(row.asset_list === null || Array.isArray(row.asset_list), "Missing Preprod asset information");
    check(Object.hasOwn(row, "datum_hash") && Object.hasOwn(row, "inline_datum") &&
      Object.hasOwn(row, "reference_script"), "Incomplete extended Preprod output");
    return { ref, address: text(row.address), lovelace: decimal(row.value), height: integer(row.block_height, 1),
      spent: row.is_spent, assets: row.asset_list ?? [], hasDatum: row.datum_hash !== null || row.inline_datum !== null,
      hasReferenceScript: row.reference_script !== null };
  }

  async history(txHash: string): Promise<{ height: number; references: TxRef[] }> {
    hash(txHash);
    const { value } = await this.read("tx_info", { _tx_hashes: [txHash], _inputs: true, _scripts: true });
    const result = rows(value);
    check(result.length === 1 && result[0]?.tx_hash === txHash, "Historical transaction unavailable");
    const selected = result[0]!;
    check(Object.hasOwn(selected, "reference_inputs"), "Historical reference-input information unavailable");
    return { height: integer(selected.block_height, 1),
      references: rows(selected.reference_inputs ?? []).map(ref => parseRef(`${ref.tx_hash}#${ref.tx_index}`)) };
  }

  async verificationTip(): Promise<VerificationTip> {
    const [genesis, latest] = await Promise.all([this.read("genesis?select=networkmagic,networkid"), this.read("tip")]);
    const network = rows(genesis.value);
    check(network.length === 1 && network[0]?.networkmagic === "1" && network[0]?.networkid === "Testnet",
      "Provider does not identify as Cardano Preprod");
    const [tip, ...others] = rows(latest.value);
    check(tip && others.length === 0, "Preprod tip unavailable or ambiguous");
    return { hash: hash(tip.hash), height: integer(tip.block_height, 1), slot: integer(tip.abs_slot), time: integer(tip.block_time, 1) };
  }

  // Read-only inclusion lookup; an empty successful response is distinct from provider failure.
  async transactionPresent(txHash: string): Promise<boolean> {
    hash(txHash);
    const { value } = await this.read("tx_status", { _tx_hashes: [txHash] });
    const result = rows(value);
    if (result.length === 0) return false;
    check(result.length === 1 && result[0]?.tx_hash === txHash, "Ambiguous transaction status");
    integer(result[0]!.num_confirmations);
    return true;
  }

  async mintHistory(txHash: string): Promise<MintHistory> {
    return this.scriptHistory(txHash);
  }

  async scriptHistory(txHash: string): Promise<MintHistory> {
    hash(txHash);
    const request = { _tx_hashes: [txHash] };
    const [details, raw, status] = await Promise.all([
      this.read("tx_info", { ...request, _scripts: true }),
      this.read("tx_cbor", request),
      this.read("tx_status", request),
    ]);
    const [info, cbor, confirmation] = [details, raw, status].map(response => {
      const [item, ...others] = rows(response.value);
      check(item?.tx_hash === txHash && others.length === 0, "Missing or ambiguous script transaction history");
      return item;
    });
    check(info && cbor && confirmation, "Incomplete mint history");
    const block = hash(info.block_hash);
    const height = integer(info.block_height, 1);
    const slot = integer(info.absolute_slot);
    check(cbor.block_hash === block && cbor.block_height === height && cbor.absolute_slot === slot, "Conflicting mint inclusion");
    const [script, ...others] = rows(info.plutus_contracts);
    check(script && others.length === 0 && typeof script.valid_contract === "boolean", "Missing or ambiguous mint outcome");
    return { hash: txHash, block, height, slot, depth: integer(confirmation.num_confirmations),
      cbor: dataBytes(cbor.cbor), validContract: script.valid_contract, policy: hash(script.script_hash, 28) };
  }

  async assetOutputs(policy: string, name: string): Promise<AssetOutput[]> {
    hash(policy, 28);
    hash(name);
    const { value } = await this.read("asset_utxos?limit=2", { _asset_list: [[policy, name]], _extended: true });
    return rows(value).map(row => {
      check(typeof row.is_spent === "boolean" && Array.isArray(row.asset_list) && Object.hasOwn(row, "reference_script"),
        "Incomplete singleton asset evidence");
      return {
        ref: parseRef(`${row.tx_hash}#${integer(row.tx_index)}`), address: text(row.address), lovelace: decimal(row.value),
        height: integer(row.block_height, 1), spent: row.is_spent, assets: row.asset_list,
        hasDatum: true, hasReferenceScript: row.reference_script !== null,
        inlineDatum: dataBytes(object(row.inline_datum).bytes), datumHash: hash(row.datum_hash),
      };
    });
  }

  async datum(datumHash: string): Promise<string> {
    hash(datumHash);
    const { value } = await this.read("datum_info", { _datum_hashes: [datumHash] });
    const result = rows(value);
    check(result.length === 1 && result[0]?.datum_hash === datumHash, "Datum bytes unavailable");
    return dataBytes(result[0]?.bytes);
  }

  async evaluateUnsignedBootstrap(cbor: string): Promise<Execution> {
    return this.evaluateUnsignedPilot(cbor, "mint", 0);
  }

  async evaluateUnsignedPilot(cbor: string, purpose: "mint" | "spend", index: number): Promise<Execution> {
    check(cbor.length > 0 && cbor.length % 2 === 0 && cbor.length <= 128 * 1024, "Oversized evaluation request");
    hex(cbor, cbor.length / 2);
    const tx = deserializeTx(cbor);
    check(tx.body().networkId() === 0 && !(tx.witnessSet().vkeys()?.values().length) &&
      !(tx.witnessSet().bootstraps()?.values().length), "Only unsigned testnet CBOR may be evaluated");
    const id = "passageproof-unsigned-bootstrap";
    const { value } = await this.read("ogmios", {
      jsonrpc: "2.0", id, method: "evaluateTransaction", params: { transaction: { cbor } },
    });
    const reply = object(value);
    check(reply.id === id && !Object.hasOwn(reply, "error"), "Preprod node evaluation rejected or unavailable");
    const result = rows(reply.result);
    check(result.length === 1, "Expected exactly one evaluated mint redeemer");
    const validator = object(result[0]?.validator);
    const budget = object(result[0]?.budget);
    check(validator.purpose === purpose && validator.index === index, "Unexpected node evaluation redeemer");
    return { mem: integer(budget.memory, 1), steps: integer(budget.cpu, 1) };
  }
}
