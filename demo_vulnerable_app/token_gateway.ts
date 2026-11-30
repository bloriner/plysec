// Mock Node/TypeScript auth gateway with broken ciphers & standalone ML-KEM
import crypto from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";

const AES_KEY = "hardcoded-ts-aes-key-demo-only-0123";

export function legacyTokenHash(token: string): string {
  return crypto.createHash("md5").update(token).digest("hex");
}

export function legacyEncrypt(data: Buffer, key: Buffer, iv: Buffer) {
  return crypto.createCipheriv("des-ede3-cbc", key, iv);
}

export function establishStandalonePqcSession(recipientPk: Uint8Array) {
  // HIGH: Un-hybridized ML-KEM-768 without classical X25519 fallback
  return ml_kem768.encapsulate(recipientPk);
}
