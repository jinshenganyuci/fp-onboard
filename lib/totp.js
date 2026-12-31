const crypto = require("node:crypto");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function normalizeBase32(secret, options = {}) {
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
  const minLength = Number(options.minLength || 0);
  if (minLength > 0 && raw.length < minLength) {
    throw new Error(`TOTP secret 太短（至少 ${minLength} 位 Base32）`);
  }
  return raw;
}

function decodeBase32(secret) {
  const normalized = normalizeBase32(secret);
  let buffer = 0;
  let bits = 0;
  const bytes = [];
  for (const char of normalized) {
    const value = BASE32_ALPHABET.indexOf(char);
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

function normalizeAlgorithm(value) {
  const algorithm = String(value || "sha1").toLowerCase().replace(/-/g, "");
  if (!["sha1", "sha256", "sha512"].includes(algorithm)) {
    throw new Error("TOTP algorithm 仅支持 sha1/sha256/sha512");
  }
  return algorithm;
}

function generateTotp(secret, options = {}) {
  const timestampMs = Number(options.timestampMs ?? Date.now());
  const period = Number(options.period ?? 30);
  const digits = Number(options.digits ?? 6);
  const algorithm = normalizeAlgorithm(options.algorithm ?? "sha1");
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new Error("timestampMs 无效");
  }
  if (!Number.isInteger(period) || period <= 0) {
    throw new Error("TOTP period 无效");
  }
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) {
    throw new Error("TOTP digits 必须是 6-10");
  }
  const key = decodeBase32(secret);
  const counter = BigInt(Math.floor(timestampMs / 1000 / period));
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(counter);
  const digest = crypto.createHmac(algorithm, key).update(counterBuffer).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  const modulo = 10 ** digits;
  return String(binary % modulo).padStart(digits, "0");
}

function verifyTotp(secret, code, options = {}) {
  const expected = String(code || "").replace(/\s+/g, "");
  const digits = Number(options.digits ?? 6);
  if (!new RegExp(`^\\d{${digits}}$`).test(expected)) {
    return false;
  }
  const timestampMs = Number(options.timestampMs ?? Date.now());
  const period = Number(options.period ?? 30);
  const window = Math.max(0, Math.min(3, Number(options.window ?? 1)));
  for (let step = -window; step <= window; step += 1) {
    const candidate = generateTotp(secret, {
      ...options,
      timestampMs: timestampMs + step * period * 1000,
    });
    if (candidate === expected) {
      return true;
    }
  }
  return false;
}

function totpRemainingSeconds(options = {}) {
  const timestampMs = Number(options.timestampMs ?? Date.now());
  const period = Number(options.period ?? 30);
  const elapsed = Math.floor(timestampMs / 1000) % period;
  return period - elapsed;
}

function generateBase32Secret(bytes = 20) {
  const raw = crypto.randomBytes(bytes);
  let bits = 0;
  let buffer = 0;
  let output = "";
  for (const byte of raw) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32_ALPHABET[(buffer >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(buffer << (5 - bits)) & 0x1f];
  }
  return output;
}

function parseOtpAuthUri(input) {
  const raw = String(input || "").trim();
  if (!raw.toLowerCase().startsWith("otpauth://")) {
    return {
      secret: normalizeBase32(raw, { minLength: 16 }),
      digits: 6,
      period: 30,
      algorithm: "sha1",
      issuer: "",
      accountName: "",
      rawUri: null,
    };
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("otpauth URI 格式无效");
  }
  if (parsed.hostname.toLowerCase() !== "totp") {
    throw new Error("仅支持 TOTP 类型的 otpauth URI（不支持 HOTP）");
  }
  const secret = normalizeBase32(parsed.searchParams.get("secret") || "", { minLength: 16 });
  const digits = Number(parsed.searchParams.get("digits") || 6);
  const period = Number(parsed.searchParams.get("period") || 30);
  const algorithm = normalizeAlgorithm(parsed.searchParams.get("algorithm") || "sha1");
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) {
    throw new Error("otpauth digits 必须是 6-10");
  }
  if (!Number.isInteger(period) || period < 10 || period > 120) {
    throw new Error("otpauth period 必须是 10-120 秒");
  }
  let issuer = String(parsed.searchParams.get("issuer") || "").trim();
  let accountName = "";
  const label = decodeURIComponent(String(parsed.pathname || "").replace(/^\/+/, ""));
  if (label) {
    const colon = label.indexOf(":");
    if (colon >= 0) {
      if (!issuer) issuer = label.slice(0, colon).trim();
      accountName = label.slice(colon + 1).trim();
    } else {
      accountName = label.trim();
    }
  }
  return {
    secret,
    digits,
    period,
    algorithm,
    issuer,
    accountName,
    rawUri: raw,
  };
}

function formatOtpAuthUri({
  secret,
  digits = 6,
  period = 30,
  algorithm = "sha1",
  issuer = "OpenAI",
  accountName = "",
}) {
  const normalized = normalizeBase32(secret);
  const label = accountName ? `${issuer}:${accountName}` : issuer;
  const params = new URLSearchParams({
    secret: normalized,
    issuer,
    digits: String(digits),
    period: String(period),
    algorithm: String(algorithm).toUpperCase(),
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

module.exports = {
  decodeBase32,
  formatOtpAuthUri,
  generateBase32Secret,
  generateTotp,
  normalizeBase32,
  parseOtpAuthUri,
  totpRemainingSeconds,
  verifyTotp,
};
