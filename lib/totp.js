const crypto = require("node:crypto");

function normalizeBase32(secret) {
  const raw = String(secret || "")
    .toUpperCase()
    .replace(/[\s-]+/g, "")
    .replace(/=+$/g, "");
  if (!raw) {
    throw new Error("TOTP secret 为空");
  }
  if (!/^[A-Z2-7]+$/.test(raw)) {
    throw new Error("TOTP secret 不是合法的 Base32");
  }
  return raw;
}

function decodeBase32(secret) {
  const normalized = normalizeBase32(secret);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let buffer = 0;
  let bits = 0;
  const bytes = [];
  for (const char of normalized) {
    const value = alphabet.indexOf(char);
    if (value < 0) {
      throw new Error("TOTP secret 包含非法字符");
    }
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }
  if (bytes.length === 0) {
    throw new Error("TOTP secret 太短");
  }
  return Buffer.from(bytes);
}

function generateTotp(secret, options = {}) {
  const timestampMs = Number(options.timestampMs ?? Date.now());
  const period = Number(options.period ?? 30);
  const digits = Number(options.digits ?? 6);
  const algorithm = String(options.algorithm ?? "sha1").toLowerCase();
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new Error("timestampMs 无效");
  }
  if (!Number.isInteger(period) || period <= 0) {
    throw new Error("TOTP period 无效");
  }
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) {
    throw new Error("TOTP digits 必须是 6-10");
  }
  if (!["sha1", "sha256", "sha512"].includes(algorithm)) {
    throw new Error("TOTP algorithm 仅支持 sha1/sha256/sha512");
  }
  const key = decodeBase32(secret);
  const counter = BigInt(Math.floor(timestampMs / 1000 / period));
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(counter);
  const digest = crypto
    .createHmac(algorithm, key)
    .update(counterBuffer)
    .digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24)
    | ((digest[offset + 1] & 0xff) << 16)
    | ((digest[offset + 2] & 0xff) << 8)
    | (digest[offset + 3] & 0xff);
  const modulo = 10 ** digits;
  return String(binary % modulo).padStart(digits, "0");
}

function totpRemainingSeconds(options = {}) {
  const timestampMs = Number(options.timestampMs ?? Date.now());
  const period = Number(options.period ?? 30);
  const elapsed = Math.floor(timestampMs / 1000) % period;
  return period - elapsed;
}

module.exports = {
  decodeBase32,
  generateTotp,
  normalizeBase32,
  totpRemainingSeconds,
};
