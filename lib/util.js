const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function nowIso() {
  return new Date().toISOString();
}

function normalizeText(value) {
  return String(value || "").replace(/\s+/g, " ").trim();
}

function atomicWriteFile(filePath, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tempPath, content, { mode });
  fs.renameSync(tempPath, filePath);
  try {
    fs.chmodSync(filePath, mode);
  } catch {}
}

function atomicWriteJson(filePath, value, mode = 0o600) {
  atomicWriteFile(filePath, JSON.stringify(value, null, 2), mode);
}

function readJsonFile(filePath, fallback) {
  try {
    const text = fs.readFileSync(filePath, "utf8");
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

function generateId(prefix = "job") {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(5).toString("hex")}`;
}

function maskEmail(email) {
  const value = String(email || "");
  const at = value.indexOf("@");
  if (at <= 0) {
    return value ? "***" : "";
  }
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}${"*".repeat(Math.max(2, Math.min(6, local.length - visible.length)))}@${domain}`;
}

function maskSecret(secret, prefix = 3, suffix = 4) {
  const value = String(secret || "");
  if (!value) return "";
  if (value.length <= prefix + suffix + 2) return "••••••";
  return `${value.slice(0, prefix)}${"•".repeat(Math.max(4, Math.min(16, value.length - prefix - suffix)))}${value.slice(-suffix)}`;
}

function errorToJSON(error, fallbackCode = "INTERNAL_ERROR") {
  const code = error?.code || fallbackCode;
  return {
    code: String(code),
    message: String(error?.message || error || "未知错误"),
    details:
      error?.details && typeof error.details === "object" && !Array.isArray(error.details)
        ? error.details
        : undefined,
  };
}

function isHttpUrl(value) {
  try {
    const parsed = new URL(String(value || ""));
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

module.exports = {
  atomicWriteFile,
  atomicWriteJson,
  errorToJSON,
  generateId,
  isHttpUrl,
  maskEmail,
  maskSecret,
  normalizeText,
  nowIso,
  readJsonFile,
  sleep,
};
