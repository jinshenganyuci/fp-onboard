const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { parseRelayUri, publicRelay } = require("./relay");
const { parseProxyUrl } = require("./proxy");
const { endpointHostPort } = require("./cpr-client");

const SUPPORTED_PLATFORMS = ["windows", "macos", "linux"];
const SUPPORTED_BRANDS = ["Chrome", "Edge", "Opera", "Vivaldi"];

function atomicWriteJson(filePath, value, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(value, null, 2), { mode });
  fs.renameSync(tempPath, filePath);
  try {
    fs.chmodSync(filePath, mode);
  } catch {}
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== "string") {
    return false;
  }
  const parts = storedHash.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") {
    return false;
  }
  const [, salt, expectedHex] = parts;
  const actual = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  if (actual.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(actual, expected);
}

function normalizeUrl(value) {
  const raw = String(value || "").trim().replace(/\/+$/, "");
  if (!raw) {
    return "";
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`无效 URL: ${raw}`);
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("URL 仅支持 http:// 或 https://");
  }
  return parsed.toString().replace(/\/+$/, "");
}

function maskSecret(secret) {
  const s = String(secret || "").trim();
  if (!s) return "";
  if (s.length <= 6) return "••••••";
  return `${s.slice(0, 3)}••••${s.slice(-4)}`;
}

function createSettingsStore({ dataDir }) {
  const settingsPath = path.join(dataDir, "settings.json");

  const envDefaults = {
    cprApiUrl: String(process.env.CPR_API_URL || "").trim().replace(/\/+$/, ""),
    cprPublicUrl: String(process.env.CPR_PUBLIC_URL || "").trim().replace(/\/+$/, ""),
    cprAdminKey: String(process.env.CPR_ADMIN_KEY || "").trim(),
    cprProxyId: String(process.env.CPR_PROXY_ID || "").trim(),
    relayEnabled: String(process.env.RELAY_ENABLED || "").toLowerCase() === "true",
    relayUri: String(process.env.RELAY_URI || "").trim(),
    defaultProxy: String(process.env.DEFAULT_PROXY || "").trim(),
    defaultPlatform: SUPPORTED_PLATFORMS.includes(String(process.env.DEFAULT_PLATFORM || "").toLowerCase())
      ? String(process.env.DEFAULT_PLATFORM).toLowerCase()
      : "macos",
    defaultBrand: SUPPORTED_BRANDS.includes(String(process.env.DEFAULT_BRAND || ""))
      ? String(process.env.DEFAULT_BRAND)
      : "Chrome",
    macosDefaultVersion: String(process.env.FINGERPRINT_MACOS_VERSION || "27.3.1").trim() || "27.3.1",
    defaultLocale: String(process.env.DEFAULT_LOCALE || "en-US").trim() || "en-US",
    profileRetention:
      String(process.env.PROFILE_RETENTION || "burn").toLowerCase() === "keep" ? "keep" : "burn",
    jobTimeoutSec: Math.max(60, Math.min(1800, Math.round(Number(process.env.JOB_TIMEOUT_MS || 420000) / 1000))),
    manualInputTimeoutSec: Math.max(
      60,
      Math.min(1200, Math.round(Number(process.env.MANUAL_INPUT_TIMEOUT_MS || 240000) / 1000)),
    ),
    maxConcurrency: Math.max(
      1,
      Math.min(20, Math.round(Number(process.env.MAX_CONCURRENCY || 5))),
    ),
    slowProxyMode: String(process.env.SLOW_PROXY_MODE || "").toLowerCase() === "true",
    imapDomainMap: String(process.env.IMAP_DOMAIN_MAP || "").trim(),
  };

  function loadFile() {
    try {
      const parsed = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
      if (parsed && typeof parsed === "object") {
        return parsed;
      }
    } catch {}
    return {};
  }

  let saved = loadFile();

  // If ACCESS_PASSWORD / ADMIN_PASSWORD env is set and no password stored yet, seed it.
  const envPassword = String(process.env.ACCESS_PASSWORD || process.env.ADMIN_PASSWORD || "").trim();
  if (!saved.passwordHash && envPassword) {
    saved.passwordHash = hashPassword(envPassword);
    saved.passwordSource = "env";
    saved.updatedAt = new Date().toISOString();
    atomicWriteJson(settingsPath, saved);
  }

  function persist() {
    saved.updatedAt = new Date().toISOString();
    atomicWriteJson(settingsPath, saved);
  }

  function ensureCredMap() {
    if (!saved.proxyCredentials || typeof saved.proxyCredentials !== "object") {
      saved.proxyCredentials = {};
    }
    return saved.proxyCredentials;
  }

  function saveProxyCredential({ proxyId, endpoint, hostPort, username, password } = {}) {
    const user = String(username || "");
    const pass = String(password || "");
    if (!user && !pass) {
      return false;
    }
    const map = ensureCredMap();
    const record = {
      username: user,
      password: pass,
      updatedAt: new Date().toISOString(),
    };
    const hp = hostPort || (endpoint ? endpointHostPort(endpoint) : "");
    let wrote = false;
    if (proxyId) {
      map[`id:${String(proxyId).trim()}`] = record;
      wrote = true;
    }
    if (hp) {
      map[`hp:${hp.toLowerCase()}`] = record;
      wrote = true;
    }
    if (wrote) {
      persist();
    }
    return wrote;
  }

  function findProxyCredential({ proxyId, endpoint, hostPort } = {}) {
    const map = saved.proxyCredentials;
    if (!map || typeof map !== "object") {
      return null;
    }
    if (proxyId && map[`id:${String(proxyId).trim()}`]) {
      return map[`id:${String(proxyId).trim()}`];
    }
    const hp = hostPort || (endpoint ? endpointHostPort(endpoint) : "");
    if (hp && map[`hp:${hp.toLowerCase()}`]) {
      return map[`hp:${hp.toLowerCase()}`];
    }
    return null;
  }

  function importProxyUrls(rawText) {
    const lines = String(rawText || "").split(/\r?\n/);
    let imported = 0;
    let skipped = 0;
    const errors = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line || line.startsWith("#")) continue;
      // Support optional "name|url" or "name url" or raw "url"
      let candidate = line;
      const urlMatch = line.match(/(?:socks5h?|https?):\/\/\S+/i);
      if (urlMatch) {
        candidate = urlMatch[0];
      }
      try {
        const parsed = parseProxyUrl(candidate);
        if (!parsed || !parsed.hasAuth) {
          skipped += 1;
          continue;
        }
        saveProxyCredential({
          hostPort: `${parsed.host.toLowerCase()}:${parsed.port}`,
          username: parsed.username,
          password: parsed.password,
        });
        imported += 1;
      } catch (err) {
        errors.push(`第 ${i + 1} 行: ${err.message}`);
      }
    }
    return { imported, skipped, errors };
  }

  function getEffective() {
    const cprApiUrl = saved.cprApiUrl !== undefined ? saved.cprApiUrl : envDefaults.cprApiUrl;
    const cprPublicUrl =
      saved.cprPublicUrl !== undefined
        ? saved.cprPublicUrl
        : (envDefaults.cprPublicUrl || cprApiUrl);
    const cprAdminKey = saved.cprAdminKey !== undefined ? saved.cprAdminKey : envDefaults.cprAdminKey;
    const cprProxyId = saved.cprProxyId !== undefined ? saved.cprProxyId : envDefaults.cprProxyId;
    const relayUri = saved.relayUri !== undefined ? saved.relayUri : envDefaults.relayUri;
    const relayEnabled =
      saved.relayEnabled !== undefined
        ? Boolean(saved.relayEnabled) && Boolean(relayUri)
        : Boolean(envDefaults.relayEnabled && relayUri);
    let relaySummary = null;
    if (relayUri) {
      try {
        relaySummary = publicRelay(parseRelayUri(relayUri));
      } catch {}
    }
    const defaultProxy = saved.defaultProxy !== undefined ? saved.defaultProxy : envDefaults.defaultProxy;
    const defaultPlatform = saved.defaultPlatform || envDefaults.defaultPlatform;
    const defaultBrand = saved.defaultBrand || envDefaults.defaultBrand;
    const macosDefaultVersion = saved.macosDefaultVersion || envDefaults.macosDefaultVersion;
    const defaultLocale = saved.defaultLocale || envDefaults.defaultLocale;
    const profileRetention =
      saved.profileRetention === "keep" || saved.profileRetention === "burn"
        ? saved.profileRetention
        : envDefaults.profileRetention;
    const jobTimeoutSec = Number(saved.jobTimeoutSec || envDefaults.jobTimeoutSec);
    const manualInputTimeoutSec = Number(saved.manualInputTimeoutSec || envDefaults.manualInputTimeoutSec);
    const maxConcurrency = Math.max(
      1,
      Math.min(20, Math.round(Number(saved.maxConcurrency || envDefaults.maxConcurrency || 5))),
    );
    const slowProxyMode =
      saved.slowProxyMode !== undefined ? Boolean(saved.slowProxyMode) : envDefaults.slowProxyMode;
    const imapDomainMap =
      saved.imapDomainMap !== undefined ? String(saved.imapDomainMap || "") : envDefaults.imapDomainMap;

    return {
      cprApiUrl,
      cprPublicUrl: cprPublicUrl || cprApiUrl,
      cprAdminKey,
      cprProxyId,
      cprConfigured: Boolean(cprApiUrl && cprAdminKey),
      relayEnabled,
      relayUri,
      relaySummary,
      defaultProxy,
      defaultPlatform,
      defaultBrand,
      macosDefaultVersion,
      defaultLocale,
      profileRetention,
      jobTimeoutSec,
      manualInputTimeoutSec,
      maxConcurrency,
      slowProxyMode,
      imapDomainMap,
      hasPassword: Boolean(saved.passwordHash),
      updatedAt: saved.updatedAt || null,
    };
  }

  function getPublicSettings() {
    const eff = getEffective();
    return {
      cprApiUrl: eff.cprApiUrl,
      cprPublicUrl: eff.cprPublicUrl,
      cprAdminKeySet: Boolean(eff.cprAdminKey),
      cprAdminKeyMasked: maskSecret(eff.cprAdminKey),
      cprProxyId: eff.cprProxyId,
      cprConfigured: eff.cprConfigured,
      relayEnabled: eff.relayEnabled,
      relaySet: Boolean(eff.relayUri),
      relaySummary: eff.relaySummary,
      defaultProxy: eff.defaultProxy,
      defaultPlatform: eff.defaultPlatform,
      defaultBrand: eff.defaultBrand,
      macosDefaultVersion: eff.macosDefaultVersion,
      defaultLocale: eff.defaultLocale,
      profileRetention: eff.profileRetention,
      jobTimeoutSec: eff.jobTimeoutSec,
      manualInputTimeoutSec: eff.manualInputTimeoutSec,
      maxConcurrency: eff.maxConcurrency,
      slowProxyMode: eff.slowProxyMode,
      imapDomainMap: eff.imapDomainMap,
      hasPassword: eff.hasPassword,
      updatedAt: eff.updatedAt,
    };
  }

  function hasPassword() {
    return Boolean(saved.passwordHash);
  }

  function verifyAccessPassword(password) {
    if (!saved.passwordHash) {
      return false;
    }
    return verifyPassword(password, saved.passwordHash);
  }

  function setAccessPassword(newPassword) {
    const pwd = String(newPassword || "");
    if (pwd.length < 4 || pwd.length > 128) {
      throw new Error("访问密码长度必须在 4-128 位之间");
    }
    saved.passwordHash = hashPassword(pwd);
    saved.passwordSource = "web";
    persist();
  }

  function updateSettings(patch = {}) {
    if (!patch || typeof patch !== "object") {
      throw new Error("配置参数无效");
    }

    if ("cprApiUrl" in patch) {
      saved.cprApiUrl = normalizeUrl(patch.cprApiUrl);
    }
    if ("cprPublicUrl" in patch) {
      saved.cprPublicUrl = normalizeUrl(patch.cprPublicUrl);
    }
    if ("clearCprAdminKey" in patch && patch.clearCprAdminKey) {
      saved.cprAdminKey = "";
    } else if ("cprAdminKey" in patch && String(patch.cprAdminKey || "").trim()) {
      saved.cprAdminKey = String(patch.cprAdminKey).trim();
    }
    if ("cprProxyId" in patch) {
      const id = String(patch.cprProxyId || "").trim();
      if (id && !/^[A-Za-z0-9_-]{3,96}$/.test(id)) {
        throw new Error("默认 CPR Proxy ID 格式无效");
      }
      saved.cprProxyId = id;
    }
    if ("clearRelayUri" in patch && patch.clearRelayUri) {
      saved.relayUri = "";
      saved.relayEnabled = false;
    } else if ("relayUri" in patch && String(patch.relayUri || "").trim()) {
      const uri = String(patch.relayUri).trim();
      parseRelayUri(uri);
      saved.relayUri = uri;
      if (!("relayEnabled" in patch)) {
        saved.relayEnabled = true;
      }
    }
    if ("relayEnabled" in patch && !("clearRelayUri" in patch && patch.clearRelayUri)) {
      saved.relayEnabled = Boolean(patch.relayEnabled);
    }
    if ("defaultProxy" in patch) {
      saved.defaultProxy = String(patch.defaultProxy || "").trim();
    }
    if ("defaultPlatform" in patch) {
      const p = String(patch.defaultPlatform || "").trim().toLowerCase();
      if (!SUPPORTED_PLATFORMS.includes(p)) {
        throw new Error("默认平台仅支持 macos / windows / linux");
      }
      saved.defaultPlatform = p;
    }
    if ("defaultBrand" in patch) {
      const b = String(patch.defaultBrand || "").trim();
      if (!SUPPORTED_BRANDS.includes(b)) {
        throw new Error("默认浏览器品牌无效");
      }
      saved.defaultBrand = b;
    }
    if ("macosDefaultVersion" in patch) {
      const v = String(patch.macosDefaultVersion || "").trim();
      if (v && !/^\d+(\.\d+){0,2}$/.test(v)) {
        throw new Error("macOS 版本号格式应类似 27.3.1");
      }
      saved.macosDefaultVersion = v || "27.3.1";
    }
    if ("defaultLocale" in patch) {
      const loc = String(patch.defaultLocale || "").trim() || "en-US";
      try {
        new Intl.DateTimeFormat(loc);
      } catch {
        throw new Error(`无效默认 Locale: ${loc}`);
      }
      saved.defaultLocale = loc;
    }
    if ("profileRetention" in patch) {
      const r = String(patch.profileRetention || "").trim().toLowerCase();
      if (!["burn", "keep"].includes(r)) {
        throw new Error("Profile 保留策略仅支持 burn 或 keep");
      }
      saved.profileRetention = r;
    }
    if ("jobTimeoutSec" in patch) {
      const sec = Number(patch.jobTimeoutSec);
      if (!Number.isInteger(sec) || sec < 60 || sec > 1800) {
        throw new Error("任务总超时必须在 60-1800 秒之间");
      }
      saved.jobTimeoutSec = sec;
    }
    if ("manualInputTimeoutSec" in patch) {
      const sec = Number(patch.manualInputTimeoutSec);
      if (!Number.isInteger(sec) || sec < 60 || sec > 1200) {
        throw new Error("人工输码等待超时必须在 60-1200 秒之间");
      }
      saved.manualInputTimeoutSec = sec;
    }
    if ("maxConcurrency" in patch) {
      const n = Number(patch.maxConcurrency);
      if (!Number.isInteger(n) || n < 1 || n > 20) {
        throw new Error("最大并发数必须是 1-20 之间的整数");
      }
      saved.maxConcurrency = n;
    }
    if ("slowProxyMode" in patch) {
      saved.slowProxyMode = Boolean(patch.slowProxyMode);
    }
    if ("imapDomainMap" in patch) {
      saved.imapDomainMap = String(patch.imapDomainMap || "").slice(0, 8000);
    }

    persist();
    return getPublicSettings();
  }

  return {
    findProxyCredential,
    getEffective,
    getPublicSettings,
    hasPassword,
    importProxyUrls,
    saveProxyCredential,
    setAccessPassword,
    updateSettings,
    verifyAccessPassword,
  };
}

module.exports = {
  SUPPORTED_BRANDS,
  SUPPORTED_PLATFORMS,
  createSettingsStore,
  hashPassword,
  verifyPassword,
};
