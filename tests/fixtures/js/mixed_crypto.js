"use strict";
/**
 * Sample service touching several crypto primitives, used to exercise the
 * JS detection rules: RSA keygen, AES usage, a PQC kyber call, and a
 * SHA-256 hash.
 */
const crypto = require("crypto");
const kyber = require("crystals-kyber");

function generateServerIdentityKey() {
  // Classical RSA keypair still used for the legacy TLS endpoint.
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
}

function encryptSessionPayload(key, iv, plaintext) {
  // AES-GCM remains fine against quantum attackers in practice.
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ciphertext, tag]);
}

function negotiatePqHandshake() {
  // Kyber key encapsulation for the new quantum-safe handshake path.
  const { publicKey, privateKey } = kyber.keypair();
  return { publicKey, privateKey };
}

function fingerprintArtifact(data) {
  // Content-addressed hash for build artifacts, not security sensitive.
  return crypto.createHash("sha256").update(data).digest("hex");
}

module.exports = {
  generateServerIdentityKey,
  encryptSessionPayload,
  negotiatePqHandshake,
  fingerprintArtifact,
};
