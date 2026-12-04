import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  rmSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { canonicalMetadata, commitment, decimal, hex } from "../encoding.js";

export const MAX_PDF_BYTES = 10 * 1024 * 1024;
export const RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const SAFE_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;

export type KeyProvider = { keyId: string } & (
  | { getKey(): Buffer }
  | { seal(aad: Buffer, nonce: Buffer, plaintext: Buffer): { ciphertext: Buffer; tag: Buffer };
      open(aad: Buffer, nonce: Buffer, ciphertext: Buffer, tag: Buffer): Buffer }
);

export type AuditEntry = {
  actorId: string;
  action: string;
  caseId: string;
  objectId: string;
  result: "ok" | "denied" | "error";
  timestamp: string;
  txRef?: string;
};

export function validateSafeId(id: string, label: string): string {
  if (!SAFE_ID_RE.test(id)) {
    throw new Error(`Invalid ${label}: must match ${SAFE_ID_RE.source}`);
  }
  return id;
}

export function ensureOwnerDir(dir: string): void {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  const st = lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory() || st.uid !== process.getuid?.() ||
      (st.mode & 0o777) !== 0o700) {
    throw new Error("Vault directory must be a real owner-only (0700) directory, not a symlink");
  }
}

export function readOwnerFile(file: string, maxBytes: number, requireMode600 = true): Buffer {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) {
      throw new Error("Unsupported local file size or type");
    }
    if (requireMode600 && ((st.mode & 0o777) !== 0o600 || st.uid !== process.getuid?.() || st.nlink !== 1)) {
      throw new Error("Local file must be owner-only (0600)");
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, null);
      if (n === 0) break;
      offset += n;
    }
    if (offset !== st.size) {
      buf.fill(0);
      throw new Error("File size changed during read");
    }
    return buf;
  } finally {
    closeSync(fd);
  }
}

export function writeOwnerFile(file: string, data: Buffer | string): void {
  try {
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || st.nlink !== 1 ||
        st.uid !== process.getuid?.() || (st.mode & 0o777) !== 0o600) {
      throw new Error("Refusing to overwrite unsafe file or symlink");
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const tmp = join(dirname(file), ".pp-write-" + randomBytes(16).toString("hex") + ".tmp");
  const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  let moved = false;
  try {
    try { writeFileSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, file); moved = true;
    const parent = openSync(dirname(file), constants.O_RDONLY | constants.O_DIRECTORY);
    try { fsyncSync(parent); } finally { closeSync(parent); }
  } finally {
    if (!moved) unlinkSync(tmp);
  }
}

export function fileKeyProvider(keyPath: string, keyId: string): KeyProvider {
  validateSafeId(keyId, "keyId");
  return {
    keyId,
    getKey() {
      const key = readOwnerFile(keyPath, 32, true);
      if (key.length !== 32) {
        key.fill(0);
        throw new Error("Master key must be exactly 32 bytes");
      }
      return key;
    },
  };
}

export function validatePdfBytes(pdf: Uint8Array): void {
  if (pdf.length < 8 || pdf.length > MAX_PDF_BYTES) {
    throw new Error("PDF length out of bounds (1..10 MiB)");
  }
  const head = Buffer.from(pdf.subarray(0, 5)).toString("ascii");
  if (head !== "%PDF-") {
    throw new Error("Input is not a valid PDF header");
  }
  const body = Buffer.from(pdf).toString("latin1");
  for (const forbidden of ["/Encrypt", "/JavaScript", "/JS", "/Launch", "/OpenAction"]) {
    if (body.includes(forbidden)) {
      throw new Error(`Unsupported or active PDF construct: ${forbidden}`);
    }
  }
}

type EncryptedEnvelope = {
  schema: "2";
  algorithm: "AES-256-GCM";
  keyId: string;
  caseId: string;
  objectId: string;
  objectType: string;
  aad: string;
  nonce: string;
  tag: string;
  ciphertext: string;
  createdAtMs: number;
  expiresAtMs: number;
};

function sealObject(
  keyProvider: KeyProvider,
  caseId: string,
  objectId: string,
  objectType: string,
  plaintext: Buffer,
  nowMs: number,
): EncryptedEnvelope {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0 || !Number.isSafeInteger(nowMs + RETENTION_MS)) {
    throw new Error("Invalid creation timestamp");
  }
  const aad = JSON.stringify(["PassageProof-local-v2", keyProvider.keyId, caseId, objectId, objectType, nowMs, nowMs + RETENTION_MS]);
  const nonce = randomBytes(12);
  const aadBytes = Buffer.from(aad, "utf8");
  let ct: Buffer, tag: Buffer;
  if ("seal" in keyProvider) {
    ({ciphertext:ct,tag} = keyProvider.seal(aadBytes,nonce,plaintext));
  } else {
    const key = keyProvider.getKey();
    try {
      const cipher = createCipheriv("aes-256-gcm",key,nonce);
      cipher.setAAD(aadBytes);
      ct = Buffer.concat([cipher.update(plaintext),cipher.final()]);
      tag = cipher.getAuthTag();
    } finally { key.fill(0); }
  }
  if (tag.length!==16 || ct.length!==plaintext.length) throw Error("Invalid encryption output");
  return {schema:"2",algorithm:"AES-256-GCM",keyId:keyProvider.keyId,caseId,objectId,objectType,aad,
    nonce:nonce.toString("hex"),tag:tag.toString("hex"),ciphertext:ct.toString("hex"),
    createdAtMs:nowMs,expiresAtMs:nowMs+RETENTION_MS};
}

function unsealObject(
  keyProvider: KeyProvider,
  env: EncryptedEnvelope,
  expectedCaseId: string,
  expectedObjectId: string,
  expectedObjectType: string,
  nowMs: number,
): Buffer {
  if (
    !env ||
    env.schema !== "2" ||
    env.algorithm !== "AES-256-GCM" ||
    env.keyId !== keyProvider.keyId ||
    env.caseId !== expectedCaseId ||
    env.objectId !== expectedObjectId ||
    env.objectType !== expectedObjectType
  ) {
    throw new Error("Envelope metadata or case binding mismatch");
  }
  if (!Number.isSafeInteger(env.createdAtMs) || env.createdAtMs < 0 ||
      !Number.isSafeInteger(env.expiresAtMs) || env.expiresAtMs !== env.createdAtMs + RETENTION_MS ||
      !Number.isSafeInteger(nowMs) || nowMs < env.createdAtMs) {
    throw new Error("Invalid authenticated retention timestamps");
  }
  if (nowMs >= env.expiresAtMs) {
    throw new Error("Encrypted local artifact has expired (7-day retention)");
  }
  const expectedAad = JSON.stringify(["PassageProof-local-v2", keyProvider.keyId, expectedCaseId, expectedObjectId, expectedObjectType, env.createdAtMs, env.expiresAtMs]);
  if (env.aad !== expectedAad) {
    throw new Error("Envelope AAD mismatch");
  }
  if ("open" in keyProvider) {
    const ct = hex(env.ciphertext, env.ciphertext.length / 2);
    const plain = keyProvider.open(Buffer.from(expectedAad,"utf8"),hex(env.nonce,12),ct,hex(env.tag,16));
    if (plain.length!==ct.length) {plain.fill(0);throw Error("Invalid decryption output");}
    return plain;
  }
  const key = keyProvider.getKey();
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, hex(env.nonce, 12));
    decipher.setAAD(Buffer.from(expectedAad, "utf8"));
    decipher.setAuthTag(hex(env.tag, 16));
    const p1 = decipher.update(hex(env.ciphertext, env.ciphertext.length / 2));
    try {
      const p2 = decipher.final();
      try { return Buffer.concat([p1, p2]); } finally { p2.fill(0); }
    } finally { p1.fill(0); }
  } finally {
    key.fill(0);
  }
}

export class LocalCaseVault {
  readonly rootDir: string;
  readonly casesDir: string;
  readonly auditPath: string;

  constructor(rootDir: string, private readonly keyProvider: KeyProvider) {
    this.rootDir = resolve(rootDir);
    ensureOwnerDir(this.rootDir);
    this.casesDir = join(this.rootDir, "cases");
    ensureOwnerDir(this.casesDir);
    this.auditPath = join(this.rootDir, "audit.log.jsonl");
  }

  private caseDir(caseId: string): string {
    const safe = validateSafeId(caseId, "caseId");
    const dir = join(this.casesDir, safe);
    if (!dir.startsWith(this.casesDir + "/")) throw new Error("Path traversal rejected");
    if (existsSync(dir)) {
      const st = lstatSync(dir);
      if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== process.getuid?.() ||
          (st.mode & 0o777) !== 0o700) throw new Error("Case directory must be owner-only and not a symlink");
    }
    return dir;
  }

  audit(entry: AuditEntry): void {
    // Redacted audit record: never stores PDF bytes, filenames, openings, or raw hashes.
    const line = JSON.stringify({
      actorId: entry.actorId,
      action: entry.action,
      caseId: entry.caseId,
      objectId: entry.objectId,
      result: entry.result,
      timestamp: entry.timestamp,
      ...(entry.txRef ? { txRef: entry.txRef } : {}),
    });
    const existing = existsSync(this.auditPath) ? readOwnerFile(this.auditPath, 5 * 1024 * 1024, true).toString("utf8") : "";
    writeOwnerFile(this.auditPath, existing + line + "\n");
  }

  importCaseDocument(
    caseId: string,
    objectId: string,
    pdf: Uint8Array,
    metadata: Record<string, unknown>,
    actorId = "local-operator",
    nowMs = Date.now(),
  ): { commitmentHex: string; openingHex: string; canonicalMetadata: Buffer } {
    validateSafeId(caseId, "caseId");
    validateSafeId(objectId, "objectId");
    validatePdfBytes(pdf);
    // The public commitment uses the frozen five-field protocol metadata schema.
    // Additional case metadata is confidential and stored only inside the encrypted opening.
    const canonical = canonicalMetadata(Buffer.from(JSON.stringify({
      schemaVersion: "1",
      byteLength: String(pdf.length),
      claimedIssuedAt: null,
      documentType: "offer",
      mediaType: "application/pdf",
    })), pdf.length);
    const opening = randomBytes(32);
    const commitmentHex = commitment(pdf, canonical, opening).digest.toString("hex");

    const dir = this.caseDir(caseId);
    ensureOwnerDir(dir);
    const pdfEnv = sealObject(this.keyProvider, caseId, objectId, "pdf", Buffer.from(pdf), nowMs);
    const openingPayload = Buffer.from(
      JSON.stringify({ metadata: JSON.parse(canonical.toString("utf8")), privateMetadata: metadata, opening: opening.toString("hex") }),
      "utf8",
    );
    const openEnv = sealObject(this.keyProvider, caseId, objectId, "opening", openingPayload, nowMs);
    openingPayload.fill(0);

    writeOwnerFile(join(dir, `${objectId}.pdf.enc.json`), JSON.stringify(pdfEnv, null, 2) + "\n");
    writeOwnerFile(join(dir, `${objectId}.opening.enc.json`), JSON.stringify(openEnv, null, 2) + "\n");
    this.audit({
      actorId,
      action: "import_case_document",
      caseId,
      objectId,
      result: "ok",
      timestamp: new Date(nowMs).toISOString(),
    });
    return { commitmentHex, openingHex: opening.toString("hex"), canonicalMetadata: canonical };
  }

  openCaseDocument(
    caseId: string,
    objectId: string,
    actorId = "local-operator",
    nowMs = Date.now(),
  ): { pdf: Buffer; canonicalMetadata: Buffer; opening: Buffer } {
    validateSafeId(caseId, "caseId");
    validateSafeId(objectId, "objectId");
    const dir = this.caseDir(caseId);
    const pdfEnv = JSON.parse(readOwnerFile(join(dir, `${objectId}.pdf.enc.json`), 25 * 1024 * 1024, true).toString("utf8")) as EncryptedEnvelope;
    const openEnv = JSON.parse(readOwnerFile(join(dir, `${objectId}.opening.enc.json`), 64 * 1024, true).toString("utf8")) as EncryptedEnvelope;

    const pdf = unsealObject(this.keyProvider, pdfEnv, caseId, objectId, "pdf", nowMs);
    let openBuf: Buffer;
    try {
      openBuf = unsealObject(this.keyProvider, openEnv, caseId, objectId, "opening", nowMs);
    } catch (error) {
      pdf.fill(0);
      throw error;
    }
    try {
      const parsed = JSON.parse(openBuf.toString("utf8")) as { metadata: Record<string, unknown>; opening: string };
      const expectedSize = Number(decimal(String(parsed.metadata.byteLength), BigInt(MAX_PDF_BYTES), 1n));
      const meta = canonicalMetadata(Buffer.from(JSON.stringify(parsed.metadata), "utf8"), expectedSize);
      const opening = hex(parsed.opening, 32);
      this.audit({
        actorId,
        action: "open_case_document",
        caseId,
        objectId,
        result: "ok",
        timestamp: new Date(nowMs).toISOString(),
      });
      return { pdf, canonicalMetadata: meta, opening };
    } catch (error) {
      pdf.fill(0);
      throw error;
    } finally {
      openBuf.fill(0);
    }
  }

  deleteCase(caseId: string, actorId = "local-operator", nowMs = Date.now()): void {
    const dir = this.caseDir(caseId);
    if (existsSync(dir)) {
      rmSync(dir, { recursive: true, force: true });
    }
    this.audit({
      actorId,
      action: "delete_case",
      caseId,
      objectId: "*",
      result: "ok",
      timestamp: new Date(nowMs).toISOString(),
    });
  }

  sweepExpired(nowMs = Date.now()): string[] {
    const purged: string[] = [];
    for (const caseId of readdirSync(this.casesDir)) {
      const dir = join(this.casesDir, caseId);
      const st = lstatSync(dir);
      if (!st.isDirectory()) continue;
      let expired = false;
      for (const file of readdirSync(dir)) {
        if (!file.endsWith(".enc.json")) continue;
        try {
          const env = JSON.parse(readOwnerFile(join(dir, file), 25 * 1024 * 1024, true).toString("utf8")) as EncryptedEnvelope;
          if (!env || env.schema !== "2" || !Number.isSafeInteger(env.createdAtMs) ||
              !Number.isSafeInteger(env.expiresAtMs) || env.expiresAtMs !== env.createdAtMs + RETENTION_MS ||
              nowMs >= env.expiresAtMs) expired = true;
        } catch {
          expired = true;
        }
      }
      if (expired) {
        this.deleteCase(caseId, "retention-sweep", nowMs);
        purged.push(caseId);
      }
    }
    return purged;
  }
}
