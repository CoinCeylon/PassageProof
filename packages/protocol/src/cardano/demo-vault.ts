import { createDecipheriv } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { canonicalMetadata, decimal, hex, parseWire } from "../encoding.js";
import { type LocalDocument } from "./verify-first-issue.js";

export const support = join(homedir(), "Library/Application Support/PassageProof");
export function revisionFiles(revision: 1 | 2) {
  const tag = revision === 1 ? "first-issue-r1" : "revision-2";
  const vault = join(support, "preprod-p22", tag);
  const keyId = `preprod-${tag}-local`;
  return { vault, keyId, key: join(support, "private-config", keyId + ".aes256"),
    opening: join(vault, `revision-${revision}.private-commitment.aes256gcm.json`),
    pdf: join(vault, `synthetic-offer-r${revision}.pdf`),
    aad: (digest: string) => `PassageProof|preprod-${tag}|synthetic-private-commitment|v1|${digest}` };
}

export function readLocal(file: string, max: number, ownerOnly = false): Buffer {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size <= 0 || stat.size > max ||
      (ownerOnly && ((stat.mode & 0o777) !== 0o600 || stat.uid !== process.getuid?.()))) {
      throw new Error("Unsupported local file");
    }
    const bytes = Buffer.alloc(stat.size + 1);
    let size = 0;
    while (size < bytes.length) {
      const count = readSync(fd, bytes, size, bytes.length - size, null);
      if (count === 0) break;
      size += count;
    }
    if (size !== stat.size) {
      bytes.fill(0);
      throw new Error("Local file changed during read");
    }
    return bytes.subarray(0, size);
  } finally {
    closeSync(fd);
  }
}

export function localDocument(revision: 1 | 2, digest: string, pdfPath?: string): LocalDocument {
  const files = revisionFiles(revision);
  const data = parseWire(readLocal(files.opening, 8192, true), 8192);
  const aad = files.aad(digest);
  if (data.schema !== "1" || data.algorithm !== "AES-256-GCM" || data.keyId !== files.keyId || data.aad !== aad ||
    typeof data.ciphertext !== "string") throw new Error("Unsupported opening envelope");
  const pdf = readLocal(pdfPath ?? files.pdf, 10 * 1024 * 1024);
  const key = readLocal(files.key, 32, true);
  try {
    const cipher = createDecipheriv("aes-256-gcm", key, hex(data.nonce, 12));
    cipher.setAAD(Buffer.from(aad));
    cipher.setAuthTag(hex(data.tag, 16));
    const pending = cipher.update(hex(data.ciphertext, data.ciphertext.length / 2));
    try {
      // Interpret decrypted bytes only after the authentication tag succeeds.
      const tail = cipher.final();
      const plaintext = Buffer.concat([pending, tail]);
      tail.fill(0);
      try {
        const opened = JSON.parse(plaintext.toString("utf8"));
        const expectedSize = Number(decimal(opened.metadata.byteLength, 10n * 1024n * 1024n, 1n));
        const metadata = Buffer.from(JSON.stringify(opened.metadata));
        try {
          return { pdf, canonicalMetadata: canonicalMetadata(metadata, expectedSize), opening: hex(opened.opening, 32) };
        } finally {
          metadata.fill(0);
        }
      } finally {
        plaintext.fill(0);
      }
    } finally {
      pending.fill(0);
    }
  } finally {
    key.fill(0);
  }
}
