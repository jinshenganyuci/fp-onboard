const crypto = require("node:crypto");

const SESSION_COOKIE = "fp_onboard_session";
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const MAX_FAILED_ATTEMPTS = 10;
const LOCKOUT_MS = 60 * 1000;

function parseCookies(req) {
  const header = String(req.headers.cookie || "");
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(value);
    } catch {
      out[key] = value;
    }
  }
  return out;
}

function getClientIp(req) {
  const fwd = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return fwd || req.socket?.remoteAddress || "unknown";
}

function createAuthManager() {
  const sessions = new Map();
  const attempts = new Map();

  function pruneExpired() {
    const now = Date.now();
    for (const [token, info] of sessions.entries()) {
      if (info.expiresAt <= now) {
        sessions.delete(token);
      }
    }
  }

  function createSession() {
    pruneExpired();
    const token = crypto.randomBytes(32).toString("base64url");
    sessions.set(token, {
      createdAt: Date.now(),
      expiresAt: Date.now() + SESSION_TTL_MS,
    });
    return token;
  }

  function invalidateAll() {
    sessions.clear();
  }

  function invalidateRequest(req) {
    const cookies = parseCookies(req);
    const token = cookies[SESSION_COOKIE];
    if (token) {
      sessions.delete(token);
    }
  }

  function isAuthenticated(req) {
    const cookies = parseCookies(req);
    const token = cookies[SESSION_COOKIE];
    if (!token) return false;
    const info = sessions.get(token);
    if (!info) return false;
    if (info.expiresAt <= Date.now()) {
      sessions.delete(token);
      return false;
    }
    return true;
  }

  function buildSetCookieHeader(token, req) {
    const isHttps =
      req?.socket?.encrypted
      || String(req?.headers?.["x-forwarded-proto"] || "").toLowerCase() === "https";
    const maxAge = Math.floor(SESSION_TTL_MS / 1000);
    return [
      `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
      "Path=/",
      "HttpOnly",
      "SameSite=Lax",
      `Max-Age=${maxAge}`,
      ...(isHttps ? ["Secure"] : []),
    ].join("; ");
  }

  function buildClearCookieHeader() {
    return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
  }

  function checkRateLimit(req) {
    const ip = getClientIp(req);
    const record = attempts.get(ip);
    if (!record) return { blocked: false, retryAfterSec: 0 };
    if (record.lockedUntil && record.lockedUntil > Date.now()) {
      return {
        blocked: true,
        retryAfterSec: Math.ceil((record.lockedUntil - Date.now()) / 1000),
      };
    }
    if (record.lockedUntil && record.lockedUntil <= Date.now()) {
      attempts.delete(ip);
    }
    return { blocked: false, retryAfterSec: 0 };
  }

  function recordFailure(req) {
    const ip = getClientIp(req);
    const record = attempts.get(ip) || { count: 0, lockedUntil: 0 };
    record.count += 1;
    if (record.count >= MAX_FAILED_ATTEMPTS) {
      record.lockedUntil = Date.now() + LOCKOUT_MS;
      record.count = 0;
    }
    attempts.set(ip, record);
  }

  function clearFailures(req) {
    attempts.delete(getClientIp(req));
  }

  return {
    buildClearCookieHeader,
    buildSetCookieHeader,
    checkRateLimit,
    clearFailures,
    createSession,
    invalidateAll,
    invalidateRequest,
    isAuthenticated,
    recordFailure,
  };
}

module.exports = {
  SESSION_COOKIE,
  createAuthManager,
};
