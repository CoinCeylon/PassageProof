import { MAX_COUNTER } from "./encoding.js";

/** The bounded subset used by PassageProof v1 datums, redeemers and parameters. */
export type PlutusData = bigint | Uint8Array | Constructor;
export type Constructor = Readonly<{ tag: number; fields: readonly PlutusData[] }>;
export const constr = (tag: number, ...fields: PlutusData[]): Constructor => ({ tag, fields });

const MAX_CBOR = 1024;
const MAX_DEPTH = 4;
const MAX_FIELDS = 13;

function head(major: number, value: bigint): Buffer {
  if (value < 24n) return Buffer.of(major | Number(value));
  for (const [suffix, width] of [[24, 1], [25, 2], [26, 4], [27, 8]] as const) {
    if (value < 1n << BigInt(width * 8)) {
      return Buffer.concat([Buffer.of(major | suffix), Buffer.from(value.toString(16).padStart(width * 2, "0"), "hex")]);
    }
  }
  throw new Error("Integer exceeds v1 CBOR range");
}

export function encodeData(data: PlutusData): Buffer {
  function encode(value: PlutusData, depth: number): Buffer {
    if (depth > MAX_DEPTH) throw new Error("Data nesting exceeds v1 limit");
    if (typeof value === "bigint") {
      if (value < 0n || value > MAX_COUNTER) throw new Error("Data integer out of range");
      return head(0, value);
    }
    if (value instanceof Uint8Array) {
      if (value.length > 64) throw new Error("Data byte string exceeds v1 limit");
      return Buffer.concat([head(0x40, BigInt(value.length)), value]);
    }
    if (!Number.isInteger(value.tag) || value.tag < 0 || value.tag > 6 ||
        !Array.isArray(value.fields) || value.fields.length > MAX_FIELDS) {
      throw new Error("Invalid v1 Data constructor");
    }
    const fields = value.fields;
    return fields.length
      ? Buffer.concat([Buffer.of(0xd8, 121 + value.tag, 0x9f), ...fields.map(v => encode(v, depth + 1)), Buffer.of(0xff)])
      : Buffer.of(0xd8, 121 + value.tag, 0x80);
  }
  const encoded = encode(data, 0);
  if (encoded.length > MAX_CBOR) throw new Error("Data exceeds v1 size limit");
  return encoded;
}

export function decodeData(input: Uint8Array): PlutusData {
  if (input.length > MAX_CBOR) throw new Error("Data exceeds v1 size limit");
  const bytes = Buffer.from(input);
  let offset = 0;
  function take(count: number): Buffer {
    if (offset + count > bytes.length) throw new Error("Truncated Data");
    const result = bytes.subarray(offset, offset + count);
    offset += count;
    return result;
  }
  const byte = () => take(1)[0]!;
  function argument(info: number): bigint {
    if (info < 24) return BigInt(info);
    const width = [1, 2, 4, 8][info - 24];
    if (!width) throw new Error("Unsupported CBOR argument");
    const value = BigInt("0x" + take(width).toString("hex"));
    if (head(0, value)[0] !== info) throw new Error("Nonminimal CBOR argument");
    return value;
  }
  function read(depth: number): PlutusData {
    if (depth > MAX_DEPTH) throw new Error("Data nesting exceeds v1 limit");
    const initial = byte();
    if (initial === 0xd8) {
      const tag = byte() - 121;
      if (tag < 0 || tag > 6) throw new Error("Unsupported Data constructor");
      const list = byte();
      if (list === 0x80) return constr(tag);
      if (list !== 0x9f || bytes[offset] === 0xff) throw new Error("Noncanonical constructor fields");
      const fields: PlutusData[] = [];
      while (bytes[offset] !== 0xff) {
        if (fields.length === MAX_FIELDS) throw new Error("Too many constructor fields");
        fields.push(read(depth + 1));
      }
      byte();
      return constr(tag, ...fields);
    }
    const major = initial >> 5;
    if (major !== 0 && major !== 2) throw new Error("Unsupported Data CBOR type");
    const value = argument(initial & 31);
    if (major === 0 && value <= MAX_COUNTER) return value;
    if (major === 2 && value <= 64n) return take(Number(value));
    throw new Error("Data argument out of range");
  }
  const value = read(0);
  if (offset !== bytes.length || !encodeData(value).equals(bytes)) throw new Error("Noncanonical or trailing Data");
  return value;
}

export function fieldsOf(data: PlutusData, tag: number, count: number): readonly PlutusData[] {
  if (typeof data === "bigint" || data instanceof Uint8Array || data.tag !== tag || data.fields.length !== count) {
    throw new Error("Unexpected Data constructor");
  }
  return data.fields;
}
