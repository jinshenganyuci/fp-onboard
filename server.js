const { execFile } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { promisify } = require("node:util");

const execFileAsync = promisify(execFile);

const {
  BROWSER_PATH,
  OnboardError,
  runOnboarding,
} = require("./lib/onboard");
const {
  RotateError,
  runRotation,
} = require("./lib/mfa-rotator");
const { buildExportLine } = require("./lib/account-format");
const { parseImapUrl } = require("./lib/imap");
const { isHttpUrl, sleep } = require("./lib/util");
const {
  publicProxy,
  parseProxyUrl,
} = require("./lib/proxy");
const {
  normalizeLocale,
  normalizeTimezone,
  parseIpinfo,
  parseIpwho,
} = require("./lib/geo");
const { normalizeBase32 } = require("./lib/totp");
const { CprClient, endpointHostPort } = require("./lib/cpr-client");
const {
  parseRelayUri,
  publicRelay,
  startSingBoxChain,
} = require("./lib/relay");
const {
  SUPPORTED_BRANDS,
  SUPPORTED_PLATFORMS,
  createSettingsStore,
} = require("./lib/settings");
const { createAuthManager } = require("./lib/auth");

const APP_DIR = __dirname;
const HOST = process.env.ONBOARD_HOST || "0.0.0.0";
const PORT = Number(process.env.ONBOARD_PORT || 18080);
const PUBLIC_DIR = path.join(APP_DIR, "public");
const DATA_DIR = process.env.DATA_DIR || path.join(APP_DIR, "data");
const JOBS_DIR = path.join(DATA_DIR, "jobs");
const LOG_DIR = process.env.LOG_DIR || path.join(DATA_DIR, "logs", "jobs");
const SCREENSHOT_DIR = path.join(DATA_DIR, "screenshots");
const PROFILE_DIR = path.join(DATA_DIR, "profiles");
const PROFILE_REGISTRY_PATH = path.join(DATA_DIR, "profiles.json");
const CALLBACK_URI =
  process.env.OAUTH_REDIRECT_URI || "http://localhost:1455/auth/callback";
const ACTIVE_STATUSES = new Set(["queued", "running", "waiting_input"]);

for (const dir of [DATA_DIR, JOBS_DIR, LOG_DIR, SCREENSHOT_DIR, PROFILE_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

const settingsStore = createSettingsStore({ dataDir: DATA_DIR });
const authManager = createAuthManager();

const jobs = new Map();
const jobQueue = [];
const activeEntries = new Map(); // jobId -> entry
const reservedCprProxyIds = new Map(); // proxyId -> jobId
let cprProxyLockChain = Promise.resolve();
let profiles = loadProfiles();

function withCprProxyLock(task) {
  const next = cprProxyLockChain.then(task, task);
  cprProxyLockChain = next.catch(() => {});
  return next;
}

function getActiveJobIds() {
  return [...activeEntries.keys()];
}

function getPrimaryActiveJobId() {
  for (const [id, entry] of activeEntries.entries()) {
    if (entry.job.status === "waiting_input") return id;
  }
  return activeEntries.keys().next().value || null;
}

function releaseReservedCprProxy(entry) {
  if (!entry?.reservedCprProxyId) return;
  if (reservedCprProxyIds.get(entry.reservedCprProxyId) === entry.job.id) {
    reservedCprProxyIds.delete(entry.reservedCprProxyId);
  }
  entry.reservedCprProxyId = null;
}

function httpError(status, code, message, details) {
  const error = new Error(message);
  error.status = status;
  error.code = code;
  error.details = details;
  return error;
}

function nowIso() {
  return new Date().toISOString();
}

function atomicWriteJson(filePath, value, mode = 0o600) {
  const tempPath = `${filePath}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(value, null, 2), { mode });
  fs.renameSync(tempPath, filePath);
  try {
    fs.chmodSync(filePath, mode);
  } catch {}
}

function parseMailField(rawValue, email) {
  const raw = String(rawValue || "").trim();
  if (!raw || ["-", "none", "null", "no", "无"].includes(raw.toLowerCase())) {
    return { mailType: null, mailUrl: null, mailImapUrl: null, mailPassword: null, mailRaw: null };
  }
  if (raw.length > 2048) {
    throw httpError(400, "INVALID_MAIL_FIELD", "邮箱取码地址/密码长度不能超过 2048");
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    if (isHttpUrl(raw)) {
      return { mailType: "http", mailUrl: raw, mailImapUrl: null, mailPassword: null, mailRaw: raw };
    }
    if (/^imaps?:\/\//i.test(raw)) {
      try {
        parseImapUrl(raw, email);
      } catch (error) {
        throw httpError(400, "INVALID_MAIL_FIELD", `IMAP 地址无效：${error.message}`);
      }
      return { mailType: "imap", mailUrl: null, mailImapUrl: raw, mailPassword: null, mailRaw: raw };
    }
    throw httpError(
      400,
      "INVALID_MAIL_FIELD",
      "邮箱取码 URL 仅支持 http://、https://、imap:// 或 imaps://（也可直接填写邮箱 IMAP 密码）",
    );
  }
  return { mailType: "imap", mailUrl: null, mailImapUrl: null, mailPassword: raw, mailRaw: raw };
}

function buildCprClient(override = {}) {
  const eff = settingsStore.getEffective();
  const apiUrl = String(override.cprApiUrl || eff.cprApiUrl || "").trim().replace(/\/+$/, "");
  const adminKey = String(override.cprAdminKey || eff.cprAdminKey || "").trim();
  const publicUrl = String(override.cprPublicUrl || eff.cprPublicUrl || apiUrl || "")
    .trim()
    .replace(/\/+$/, "");
  if (!apiUrl || !adminKey) {
    return null;
  }
  return new CprClient({ apiUrl, adminKey, publicUrl: publicUrl || apiUrl });
}

function formatCprLocation(item) {
  const loc =
    item?.location
    || item?.detectedLocation?.location
    || item?.lastTest?.location?.location
    || item?.detectedLocation
    || null;
  if (!loc || typeof loc !== "object") return "";
  return [loc.country, loc.city].filter(Boolean).join(" · ");
}

function normalizeCprProxyItem(item) {
  const endpoint = String(item?.endpoint || "").trim();
  const hostPort = endpointHostPort(endpoint);
  const hasAuth = Boolean(item?.hasAuthentication ?? item?.hasAuth);
  const cred = settingsStore.findProxyCredential({ proxyId: item?.id, endpoint, hostPort });
  const accountCount = Number.isFinite(Number(item?.accountCount)) ? Number(item.accountCount) : 0;
  const enabled = item?.enabled !== false;
  return {
    id: String(item?.id || ""),
    name: String(item?.name || hostPort || item?.id || "未命名"),
    endpoint,
    hostPort,
    enabled,
    accountCount,
    hasAuth,
    credentialsReady: !hasAuth || Boolean(cred),
    location: formatCprLocation(item),
    exitIp:
      item?.lastTest?.exitIpv4
      || item?.lastTest?.exitIp
      || item?.detectedLocation?.exitIpv4
      || item?.lastTest?.exitIpv6
      || "",
    latencyMs: Number.isFinite(Number(item?.lastTest?.latencyMs))
      ? Number(item.lastTest.latencyMs)
      : null,
  };
}

function sortCprProxies(items) {
  return [...items].sort((a, b) => {
    if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
    if (a.accountCount !== b.accountCount) return a.accountCount - b.accountCount;
    if (a.credentialsReady !== b.credentialsReady) return a.credentialsReady ? -1 : 1;
    return String(a.name).localeCompare(String(b.name), "zh-CN");
  });
}

function buildRuntimeProxyFromCprRecord(item, fallbackProxy = null) {
  const base = parseProxyUrl(item.endpoint);
  if (!base) {
    throw httpError(400, "INVALID_CPR_PROXY", `CPR 代理「${item.name}」的 endpoint 格式无效`);
  }
  if (fallbackProxy && fallbackProxy.hasAuth) {
    return {
      ...base,
      username: fallbackProxy.username,
      password: fallbackProxy.password,
      hasAuth: true,
    };
  }
  const cred = settingsStore.findProxyCredential({
    proxyId: item.id,
    endpoint: item.endpoint,
    hostPort: item.hostPort,
  });
  if (cred && (cred.username || cred.password)) {
    return {
      ...base,
      username: cred.username || undefined,
      password: cred.password || undefined,
      hasAuth: true,
    };
  }
  if (item.hasAuth) {
    throw httpError(
      400,
      "CPR_PROXY_CREDENTIALS_MISSING",
      `CPR 代理「${item.name}」(${item.endpoint}) 需要认证，但 CPR 接口不返回密码；请先点击「补录账密」填写一次该代理的完整链接`,
      { proxyId: item.id, proxyName: item.name, endpoint: item.endpoint, hostPort: item.hostPort },
    );
  }
  return base;
}

async function resolveCprProxyForJob(parsed) {
  if (!parsed.importToCpr && parsed.proxyMode !== "cpr") {
    return parsed;
  }
  const client = buildCprClient({ cprApiUrl: parsed.cprApiUrlOverride });
  if (!client) {
    throw httpError(400, "CPR_NOT_CONFIGURED", "请先在右上角「设置」中配置 CPR 地址和管理员 Key");
  }

  // Manual URL mode: user explicitly typed a proxy URL without selecting a specific CPR proxy mode.
  if (parsed.proxyMode === "manual") {
    if (!parsed.proxy) {
      throw httpError(400, "CPR_PROXY_REQUIRED", "手动代理模式下请填写落地代理 URL");
    }
    if (parsed.proxy.hasAuth) {
      settingsStore.saveProxyCredential({
        proxyId: parsed.cprProxyId || undefined,
        hostPort: `${parsed.proxy.host.toLowerCase()}:${parsed.proxy.port}`,
        username: parsed.proxy.username,
        password: parsed.proxy.password,
      });
    }
    return parsed;
  }

  const rawList = await client.listAllProxies().catch((error) => {
    throw httpError(502, "CPR_PROXY_LIST_FAILED", `获取 CPR 代理列表失败：${error.message}`);
  });
  const normalized = sortCprProxies(rawList.map(normalizeCprProxyItem));
  const enabledList = normalized.filter((item) => item.enabled);

  // Explicit CPR proxy selected by user
  if (parsed.cprProxyId) {
    const found = normalized.find((item) => item.id === parsed.cprProxyId);
    if (!found) {
      throw httpError(404, "CPR_PROXY_NOT_FOUND", `指定的 CPR 代理不存在: ${parsed.cprProxyId}`);
    }
    if (!found.enabled) {
      throw httpError(400, "CPR_PROXY_DISABLED", `指定的 CPR 代理「${found.name}」当前未启用`);
    }
    const runtimeProxy = buildRuntimeProxyFromCprRecord(found, parsed.proxy);
    return {
      ...parsed,
      proxy: runtimeProxy,
      cprProxyId: found.id,
      selectedCprProxy: found,
      cprProxyAutoPicked: false,
    };
  }

  // Auto-select unused (accountCount === 0) enabled CPR proxy that isn't already reserved by another concurrent job
  if (enabledList.length === 0) {
    throw httpError(400, "CPR_NO_ENABLED_PROXIES", "CPR 中暂无已启用的代理，请先在 CPR 添加代理或切换到「手动输入」");
  }
  const allZeroCount = enabledList.filter((item) => item.accountCount === 0);
  if (allZeroCount.length === 0) {
    throw httpError(
      409,
      "CPR_ALL_PROXIES_USED",
      `CPR 中全部 ${enabledList.length} 条已启用代理均已绑定账号，请在下拉列表中手动指定一条代理后再开始`,
      { enabledCount: enabledList.length },
    );
  }
  const unusedList = allZeroCount.filter((item) => !reservedCprProxyIds.has(item.id));
  if (unusedList.length === 0) {
    throw httpError(
      409,
      "CPR_ALL_PROXIES_RESERVED",
      `CPR 中全部 ${allZeroCount.length} 条空闲代理正被当前并发任务占用，请等待完成后重试或手动指定代理`,
      { enabledCount: enabledList.length, reservedCount: allZeroCount.length },
    );
  }
  // Prefer an unused proxy that is immediately usable (no auth or credentials saved)
  const picked = unusedList.find((item) => item.credentialsReady) || unusedList[0];
  const runtimeProxy = buildRuntimeProxyFromCprRecord(picked, parsed.proxy);
  return {
    ...parsed,
    proxy: runtimeProxy,
    cprProxyId: picked.id,
    selectedCprProxy: picked,
    cprProxyAutoPicked: true,
  };
}

function loadProfiles() {
  try {
    const parsed = JSON.parse(fs.readFileSync(PROFILE_REGISTRY_PATH, "utf8"));
    if (parsed && typeof parsed === "object" && parsed.profiles && typeof parsed.profiles === "object") {
      return parsed;
    }
  } catch {}
  return { profiles: {} };
}

function saveProfiles() {
  atomicWriteJson(PROFILE_REGISTRY_PATH, profiles);
}

function burnProfile(job, options = {}) {
  const profileId = job.profile?.id;
  if (!profileId) {
    return { removedDir: false, removedRegistry: false };
  }
  if (options.onlyIfLastJob) {
    const current = profiles.profiles[profileId];
    if (!current || current.lastJobId !== job.id) {
      return { removedDir: false, removedRegistry: false };
    }
  }
  const profileDir = path.join(PROFILE_DIR, profileId);
  let removedDir = false;
  let removedRegistry = false;
  try {
    if (fs.existsSync(profileDir)) {
      fs.rmSync(profileDir, { recursive: true, force: true });
      removedDir = true;
    }
  } catch {}
  if (profiles.profiles[profileId]) {
    delete profiles.profiles[profileId];
    saveProfiles();
    removedRegistry = true;
  }
  job.profile = {
    ...(job.profile || {}),
    burned: true,
    burnedAt: nowIso(),
    retention: "burned",
  };
  return { removedDir, removedRegistry };
}

function loadJobsFromDisk() {
  let entries = [];
  try {
    entries = fs.readdirSync(JOBS_DIR).filter((name) => name.endsWith(".json"));
  } catch {
    return;
  }
  for (const name of entries) {
    try {
      const job = JSON.parse(fs.readFileSync(path.join(JOBS_DIR, name), "utf8"));
      if (!job?.id) {
        continue;
      }
      if (ACTIVE_STATUSES.has(job.status)) {
        job.status = "failed";
        job.pendingInput = null;
        job.error = {
          code: "WORKER_RESTARTED",
          message: "worker 重启，原任务已中断；凭据不会落盘，请重新提交",
        };
        job.finishedAt = nowIso();
        job.updatedAt = nowIso();
        atomicWriteJson(path.join(JOBS_DIR, `${job.id}.json`), job);
      }
      jobs.set(job.id, {
        job,
        secrets: null,
        cancelRequested: false,
        context: null,
        pendingInput: null,
      });
    } catch {}
  }
}

function persistJob(job) {
  atomicWriteJson(path.join(JOBS_DIR, `${job.id}.json`), job);
}

function addJobLog(job, message, level = "info") {
  const entry = {
    ts: nowIso(),
    level: ["info", "success", "warn", "error"].includes(level) ? level : "info",
    message: String(message || "").slice(0, 1000),
  };
  job.logs.push(entry);
  if (job.logs.length > 400) {
    job.logs = job.logs.slice(-400);
  }
  job.updatedAt = nowIso();
  try {
    fs.appendFileSync(
      path.join(LOG_DIR, `${job.id}.log`),
      `${entry.ts} [${entry.level}] ${entry.message}\n`,
    );
  } catch {}
  persistJob(job);
}

function generateProfileId() {
  return `fp-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
}

function generateUniqueSeed(excludedSeeds) {
  const used = new Set(
    Object.values(profiles.profiles)
      .map((profile) => Number(profile.seed))
      .filter((seed) => Number.isInteger(seed)),
  );
  for (const seed of excludedSeeds) {
    used.add(seed);
  }
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const seed = crypto.randomInt(100000, 2147483647);
    if (!used.has(seed)) {
      return seed;
    }
  }
  throw new Error("无法生成唯一 fingerprint seed");
}

function extractOtpAuthUri(secretInput) {
  const value = String(secretInput || "").trim();
  if (!value.toLowerCase().startsWith("otpauth://")) {
    return { secret: value, digits: null, period: null };
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw httpError(400, "INVALID_TOTP_SECRET", "otpauth URI 格式无效");
  }
  const digits = Number(parsed.searchParams.get("digits") || 0) || null;
  const period = Number(parsed.searchParams.get("period") || 0) || null;
  return {
    secret: parsed.searchParams.get("secret") || "",
    digits,
    period,
  };
}

function validateAndParseInput(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw httpError(400, "INVALID_BODY", "请求体必须是 JSON 对象");
  }
  const eff = settingsStore.getEffective();
  const email = String(input.email || "").trim().toLowerCase();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw httpError(400, "INVALID_EMAIL", "请提供有效的邮箱地址");
  }
  const password = typeof input.password === "string" ? input.password : "";
  if (password.length > 1024) {
    throw httpError(400, "INVALID_PASSWORD", "密码长度异常");
  }

  const proxyInput = input.proxy ?? input.proxyUrl ?? "";
  let proxy;
  try {
    proxy = parseProxyUrl(proxyInput);
  } catch (error) {
    throw httpError(400, "INVALID_PROXY", error.message);
  }

  const platform = String(input.platform || eff.defaultPlatform || "macos").trim().toLowerCase();
  if (!SUPPORTED_PLATFORMS.includes(platform)) {
    throw httpError(400, "INVALID_PLATFORM", "platform 仅支持 windows / macos / linux");
  }
  const brand = String(input.brand || eff.defaultBrand || "Chrome").trim() || "Chrome";
  if (!/^[A-Za-z0-9][A-Za-z0-9 _-]{0,30}$/.test(brand)) {
    throw httpError(400, "INVALID_BRAND", "brand 参数无效");
  }
  let platformVersion = null;
  if (input.platformVersion !== undefined && input.platformVersion !== null && String(input.platformVersion).trim()) {
    platformVersion = String(input.platformVersion).trim();
    if (!/^\d+(\.\d+){0,2}$/.test(platformVersion)) {
      throw httpError(400, "INVALID_PLATFORM_VERSION", "platformVersion 格式应类似 27.3.1");
    }
  }
  if (!platformVersion && platform === "macos") {
    platformVersion = eff.macosDefaultVersion;
  }

  let timezone = null;
  if (input.timezone && String(input.timezone).trim()) {
    try {
      timezone = normalizeTimezone(input.timezone);
    } catch (error) {
      throw httpError(400, "INVALID_TIMEZONE", error.message);
    }
  }
  let locale = null;
  if (input.locale && String(input.locale).trim()) {
    try {
      locale = normalizeLocale(input.locale);
    } catch (error) {
      throw httpError(400, "INVALID_LOCALE", error.message);
    }
  }

  const rawTotpSecret =
    input.totpSecret ?? input.twoFactorSecret ?? input.totp_secret ?? "";
  const trimmedTotpRaw = String(rawTotpSecret || "").trim();
  const isPlaceholderTotp = ["-", "none", "null", "no", "无", "未开启"].includes(
    trimmedTotpRaw.toLowerCase(),
  );
  const otpAuth = isPlaceholderTotp ? { secret: "", digits: null, period: null } : extractOtpAuthUri(trimmedTotpRaw);
  let totpSecret = null;
  if (otpAuth.secret) {
    try {
      totpSecret = normalizeBase32(otpAuth.secret);
    } catch (error) {
      throw httpError(400, "INVALID_TOTP_SECRET", error.message);
    }
  }
  const firstLogin = Boolean(input.firstLogin);
  if (firstLogin && !password) {
    throw httpError(
      400,
      "FIRST_LOGIN_PASSWORD_REQUIRED",
      "勾选「新号首登」时必须填写账号密码（改 2FA 与导出完整新账密均需要密码）",
    );
  }
  const mailParsed = parseMailField(
    input.mailField ?? input.mailUrl ?? input.mailImapUrl ?? input.mailPassword ?? "",
    email,
  );
  const rawTwoFactorCode =
    input.twoFactorCode ?? input.totpCode ?? input.totp_code ?? "";
  const twoFactorCode = String(rawTwoFactorCode || "").replace(/\s+/g, "");
  if (twoFactorCode && !/^\d{6,10}$/.test(twoFactorCode)) {
    throw httpError(400, "INVALID_2FA_CODE", "twoFactorCode 必须是 6-10 位数字");
  }
  const emailOtp = String(input.emailOtp || "").replace(/\s+/g, "");
  if (emailOtp && !/^\d{4,10}$/.test(emailOtp)) {
    throw httpError(400, "INVALID_EMAIL_OTP", "emailOtp 必须是数字验证码");
  }
  const totpDigits = Number(input.totpDigits || otpAuth.digits || 6);
  if (!Number.isInteger(totpDigits) || totpDigits < 6 || totpDigits > 10) {
    throw httpError(400, "INVALID_TOTP_DIGITS", "totpDigits 必须是 6-10");
  }
  const totpPeriod = Number(input.totpPeriod || otpAuth.period || 30);
  if (!Number.isInteger(totpPeriod) || totpPeriod < 10 || totpPeriod > 120) {
    throw httpError(400, "INVALID_TOTP_PERIOD", "totpPeriod 必须是 10-120 秒");
  }

  let seed = null;
  if (input.seed !== undefined && input.seed !== null && input.seed !== "") {
    seed = Number(input.seed);
    if (!Number.isInteger(seed) || seed < 1 || seed > 2147483647) {
      throw httpError(400, "INVALID_SEED", "seed 必须是 1-2147483647 的整数");
    }
  }

  let profileId = null;
  if (input.profileId !== undefined && input.profileId !== null && String(input.profileId).trim()) {
    profileId = String(input.profileId).trim();
    if (!/^[A-Za-z0-9_-]{3,64}$/.test(profileId)) {
      throw httpError(400, "INVALID_PROFILE_ID", "profileId 仅允许字母、数字、下划线和连字符，长度 3-64");
    }
  }

  let cprApiUrlOverride = null;
  if (input.cprApiUrl !== undefined && input.cprApiUrl !== null && String(input.cprApiUrl).trim()) {
    const rawCpr = String(input.cprApiUrl).trim().replace(/\/+$/, "");
    try {
      const parsedCpr = new URL(rawCpr);
      if (!["http:", "https:"].includes(parsedCpr.protocol)) {
        throw new Error("invalid");
      }
      cprApiUrlOverride = parsedCpr.toString().replace(/\/+$/, "");
    } catch {
      throw httpError(400, "INVALID_CPR_URL", "自定义 CPR 地址格式无效");
    }
  }

  const activeCprClient = buildCprClient({ cprApiUrl: cprApiUrlOverride });
  const importToCpr =
    input.importToCpr === undefined ? Boolean(activeCprClient) : Boolean(input.importToCpr);
  if (importToCpr && !activeCprClient) {
    throw httpError(400, "CPR_NOT_CONFIGURED", "请先在右上角「设置」中配置 CPR 地址和管理员 Key");
  }

  let cprProxyId = null;
  if (input.cprProxyId !== undefined && input.cprProxyId !== null && String(input.cprProxyId).trim()) {
    cprProxyId = String(input.cprProxyId).trim();
    if (!/^[A-Za-z0-9_-]{3,96}$/.test(cprProxyId)) {
      throw httpError(400, "INVALID_CPR_PROXY_ID", "cprProxyId 参数无效");
    }
  }

  const rawProxyMode = String(input.proxyMode || "").trim().toLowerCase();
  let proxyMode = "manual";
  if (["auto", "cpr", "manual"].includes(rawProxyMode)) {
    proxyMode = rawProxyMode;
  } else if (importToCpr && (cprProxyId || !proxy)) {
    proxyMode = cprProxyId ? "cpr" : "auto";
  }

  if (importToCpr && proxyMode === "manual" && !proxy) {
    throw httpError(
      400,
      "CPR_PROXY_REQUIRED",
      "自动导入 CPR 时请选择一条 CPR 代理，或填写手动落地代理 URL",
    );
  }

  const useRelay =
    input.useRelay === undefined ? eff.relayEnabled : Boolean(input.useRelay);
  let relayUri = null;
  let relaySummary = null;
  if (useRelay) {
    const candidateRelay = String(input.relayUri || eff.relayUri || "").trim();
    if (candidateRelay) {
      try {
        relaySummary = publicRelay(parseRelayUri(candidateRelay));
        relayUri = candidateRelay;
      } catch (error) {
        throw httpError(400, "INVALID_RELAY_URI", error.message);
      }
    }
  }

  return {
    email,
    password,
    proxy,
    proxyMode,
    relayUri,
    relaySummary,
    platform,
    brand,
    platformVersion,
    timezone,
    locale,
    totpSecret,
    twoFactorCode,
    emailOtp,
    totpDigits,
    totpPeriod,
    seed,
    profileId,
    importToCpr,
    cprProxyId,
    cprApiUrlOverride,
    firstLogin,
    mailType: mailParsed.mailType,
    mailUrl: mailParsed.mailUrl,
    mailImapUrl: mailParsed.mailImapUrl,
    mailPassword: mailParsed.mailPassword,
    mailRaw: mailParsed.mailRaw,
  };
}

function resolveProfile(parsed) {
  const eff = settingsStore.getEffective();
  if (parsed.profileId) {
    if (eff.profileRetention !== "keep") {
      throw httpError(
        400,
        "PROFILE_REUSE_DISABLED",
        "当前为一次性 profile 模式（burn），请先在「设置」中切换为 keep 再复用 profileId",
      );
    }
    const existing = profiles.profiles[parsed.profileId];
    if (!existing) {
      throw httpError(404, "PROFILE_NOT_FOUND", `profileId 不存在: ${parsed.profileId}`);
    }
    if (String(existing.email || "").toLowerCase() !== parsed.email) {
      throw httpError(400, "PROFILE_EMAIL_MISMATCH", "复用 profile 时邮箱必须与原 profile 一致");
    }
    const nextProxyServer = parsed.proxy?.server || null;
    if ((existing.proxyServer || null) !== nextProxyServer) {
      throw httpError(
        400,
        "PROFILE_PROXY_MISMATCH",
        "复用 profile 时必须使用同一代理服务器，避免入口 IP 与浏览器身份不一致",
      );
    }
    return { meta: existing, reused: true };
  }

  const usedSeeds = new Set(
    Object.values(profiles.profiles).map((profile) => Number(profile.seed)),
  );
  if (parsed.seed !== null && usedSeeds.has(parsed.seed)) {
    throw httpError(400, "SEED_ALREADY_USED", "该 fingerprint seed 已被其它 profile 使用");
  }
  const seed = parsed.seed ?? generateUniqueSeed([]);
  const id = generateProfileId();
  const now = nowIso();
  const meta = {
    id,
    email: parsed.email,
    seed,
    platform: parsed.platform,
    brand: parsed.brand,
    platformVersion: parsed.platformVersion || null,
    proxyServer: parsed.proxy?.server || null,
    timezone: parsed.timezone || null,
    locale: parsed.locale || null,
    exitIp: null,
    countryCode: null,
    createdAt: now,
    lastJobId: null,
    lastUsedAt: now,
  };
  profiles.profiles[id] = meta;
  saveProfiles();
  return { meta, reused: false };
}

function jobSummary(job) {
  return {
    id: job.id,
    status: job.status,
    step: job.step,
    email: job.email,
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    callbackUrl: job.callbackUrl,
    cprStatus: job.cpr?.status || null,
    cprAccountId: job.cpr?.accountId || null,
    profileId: job.profile?.id,
    profileBurned: Boolean(job.profile?.burned),
    seed: job.fingerprint?.seed,
    pendingInputKind: job.pendingInput?.kind || null,
    firstLoginEnabled: Boolean(job.firstLogin?.enabled),
    firstLoginStatus: job.firstLogin?.status || null,
    hasNewExport: Boolean(job.firstLogin?.newTotpSecret && job.firstLogin?.exportLine3),
  };
}

function getFirstLoginExportableJobs({ includePartial = false, deduplicateByEmail = true } = {}) {
  let list = [...jobs.values()]
    .map((entry) => entry.job)
    .filter((job) => {
      const fl = job.firstLogin;
      if (!fl || !fl.enabled || !fl.newTotpSecret) return false;
      if (job.status === "succeeded" && fl.newTotpEnabled) return true;
      if (includePartial && fl.newTotpSecret) return true;
      return false;
    })
    .sort((a, b) =>
      String(a.finishedAt || a.firstLogin?.rotatedAt || a.createdAt || "").localeCompare(
        String(b.finishedAt || b.firstLogin?.rotatedAt || b.createdAt || ""),
      ),
    );
  if (deduplicateByEmail) {
    const latestByEmail = new Map();
    for (const job of list) {
      latestByEmail.set(String(job.email || "").toLowerCase(), job);
    }
    list = [...latestByEmail.values()].sort((a, b) =>
      String(a.finishedAt || a.firstLogin?.rotatedAt || a.createdAt || "").localeCompare(
        String(b.finishedAt || b.firstLogin?.rotatedAt || b.createdAt || ""),
      ),
    );
  }
  return list;
}

function formatFirstLoginExportLine(job, { includeFourth = true } = {}) {
  const fl = job.firstLogin;
  if (!fl) return "";
  if (includeFourth && fl.exportLine4) return fl.exportLine4;
  return fl.exportLine3 || fl.exportLine || "";
}

function buildFirstLoginExportPayload(options = {}) {
  const includeFourth = options.includeFourth !== false;
  const includePartial = Boolean(options.includePartial);
  const deduplicateByEmail = options.deduplicateByEmail !== false;
  const list = getFirstLoginExportableJobs({ includePartial, deduplicateByEmail });
  const lines = list
    .map((job) => formatFirstLoginExportLine(job, { includeFourth }))
    .filter(Boolean);
  const accounts = list.map((job) => {
    const fl = job.firstLogin || {};
    return {
      jobId: job.id,
      email: job.email,
      password: fl.password || "",
      newTotpSecret: fl.newTotpSecret || "",
      mailType: fl.mailType || null,
      mailRaw: fl.mailRaw || null,
      exportLine: formatFirstLoginExportLine(job, { includeFourth }),
      exportLine3: fl.exportLine3 || "",
      exportLine4: fl.exportLine4 || null,
      recoveryCodes: Array.isArray(fl.recoveryCodes) ? fl.recoveryCodes : [],
      oldTotpDisabled: Boolean(fl.oldTotpDisabled),
      newTotpEnabled: Boolean(fl.newTotpEnabled),
      linkedAppsDisconnected: Boolean(fl.linkedAppsDisconnected),
      loggedOutAll: Boolean(fl.loggedOutAll),
      cprStatus: job.cpr?.status || null,
      cprAccountId: job.cpr?.accountId || null,
      cprProxyName: job.cpr?.proxyName || null,
      cprProxyId: job.cpr?.proxyId || null,
      jobStatus: job.status,
      rotatedAt: fl.rotatedAt || fl.newTotpCapturedAt || null,
      finishedAt: job.finishedAt || null,
    };
  });
  return {
    generatedAt: nowIso(),
    count: lines.length,
    text: lines.length ? `${lines.join("\n")}\n` : "",
    accounts,
  };
}

async function executeEntry(entry) {
  const { job } = entry;
  if (entry.cancelRequested) {
    releaseReservedCprProxy(entry);
    activeEntries.delete(job.id);
    job.status = "cancelled";
    job.finishedAt = nowIso();
    job.updatedAt = job.finishedAt;
    job.error = { code: "CANCELLED", message: "任务已取消" };
    if (entry.secrets) {
      entry.secrets.password = "";
      entry.secrets.totpSecret = null;
      entry.secrets.twoFactorCode = null;
      entry.secrets.emailOtp = null;
      entry.secrets.relayUri = null;
      entry.secrets.mailUrl = null;
      entry.secrets.mailImapUrl = null;
      entry.secrets.mailPassword = null;
      entry.secrets.mailRaw = null;
      entry.secrets = null;
    }
    persistJob(job);
    setImmediate(drainQueue);
    return;
  }

  const eff = settingsStore.getEffective();
  activeEntries.set(job.id, entry);
  job.status = "running";
  job.startedAt = nowIso();
  job.updatedAt = job.startedAt;
  addJobLog(job, `任务已开始执行（当前并发 ${activeEntries.size}/${eff.maxConcurrency}）`);

  const activeCprClient = job.cpr?.enabled
    ? buildCprClient({ cprApiUrl: entry.secrets.cprApiUrlOverride })
    : null;

  const hooks = {
    log(message, level = "info") {
      addJobLog(job, message, level);
    },
    setStep(step) {
      job.step = step;
      job.updatedAt = nowIso();
      persistJob(job);
    },
    setFingerprint(patch) {
      job.fingerprint = { ...job.fingerprint, ...patch };
      const profile = profiles.profiles[job.profile.id];
      if (profile) {
        if (patch.timezone) profile.timezone = patch.timezone;
        if (patch.locale) profile.locale = patch.locale;
        if (patch.exitIp) profile.exitIp = patch.exitIp;
        if (patch.countryCode !== undefined) profile.countryCode = patch.countryCode;
        profile.lastUsedAt = nowIso();
        saveProfiles();
      }
      job.updatedAt = nowIso();
      persistJob(job);
    },
    setOAuthMeta(meta) {
      job.oauth = { ...(job.oauth || {}), ...meta };
      job.updatedAt = nowIso();
      persistJob(job);
    },
    setCallback(info) {
      job.callbackUrl = info.url;
      job.callback = {
        code: info.code || "",
        state: info.state || "",
        error: info.error || "",
        errorDescription: info.errorDescription || "",
      };
      job.updatedAt = nowIso();
      persistJob(job);
    },
    setContext(context) {
      entry.context = context;
    },
    clearContext() {
      entry.context = null;
    },
    notifyScreenshot() {
      job.hasScreenshot = fs.existsSync(path.join(SCREENSHOT_DIR, `${job.id}.png`));
      job.screenshotVersion = (job.screenshotVersion || 0) + 1;
      job.updatedAt = nowIso();
      persistJob(job);
    },
    waitForManualInput(request) {
      if (entry.cancelRequested) {
        return Promise.reject(new OnboardError("CANCELLED", "任务已取消"));
      }
      const timeoutMs = Number(
        request?.timeoutMs || settingsStore.getEffective().manualInputTimeoutSec * 1000,
      );
      const requestedAt = nowIso();
      const expiresAt = new Date(Date.now() + timeoutMs).toISOString();
      const allowedKinds = ["totp", "email_otp", "phone_number", "sms_otp", "workspace"];
      const kind = allowedKinds.includes(request?.kind) ? request.kind : "totp";
      const defaultTitles = {
        totp: "请输入 2FA 验证码",
        email_otp: "请输入邮箱验证码",
        phone_number: "请输入要绑定的手机号",
        sms_otp: "请输入手机短信验证码",
        workspace: "请选择要授权的工作区",
      };
      const waitLogMap = {
        totp: "等待人工输入 2FA 验证码…",
        email_otp: "等待人工输入邮箱验证码…",
        phone_number: "等待人工输入绑定手机号…",
        sms_otp: "等待人工输入手机短信验证码…",
        workspace: "检测到多个工作区，等待人工选择要导入 CPR 的工作区…",
      };
      const timeoutErrorMap = {
        totp: ["TOTP_INPUT_TIMEOUT", "等待人工输入 2FA 验证码超时"],
        email_otp: ["EMAIL_OTP_TIMEOUT", "等待人工输入邮箱验证码超时"],
        phone_number: ["PHONE_INPUT_TIMEOUT", "等待人工输入手机号超时"],
        sms_otp: ["SMS_OTP_TIMEOUT", "等待人工输入手机短信验证码超时"],
        workspace: ["WORKSPACE_SELECT_TIMEOUT", "等待人工选择工作区超时"],
      };
      job.status = "waiting_input";
      job.pendingInput = {
        kind,
        title: request?.title || defaultTitles[kind],
        prompt: request?.prompt || "",
        error: request?.error || null,
        options: Array.isArray(request?.options) ? request.options : undefined,
        requestedAt,
        expiresAt,
      };
      job.updatedAt = requestedAt;
      addJobLog(job, waitLogMap[kind], "warn");
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          if (entry.pendingInput) {
            entry.pendingInput = null;
          }
          job.pendingInput = null;
          job.status = "running";
          job.updatedAt = nowIso();
          persistJob(job);
          const [errCode, errMsg] = timeoutErrorMap[kind];
          reject(new OnboardError(errCode, errMsg));
        }, timeoutMs);
        entry.pendingInput = {
          kind,
          resolve(value) {
            clearTimeout(timer);
            entry.pendingInput = null;
            job.pendingInput = null;
            job.status = "running";
            job.updatedAt = nowIso();
            let receivedLog = "已收到人工提交的 2FA 验证码，继续登录";
            if (kind === "email_otp") {
              receivedLog = "已收到人工提交的邮箱验证码，继续登录";
            } else if (kind === "sms_otp") {
              receivedLog = "已收到人工提交的手机短信验证码，继续登录";
            } else if (kind === "phone_number") {
              const phoneStr = String(value?.phone || "");
              const tail = phoneStr.slice(-4) || "****";
              const ch = value?.channel === "whatsapp" ? "WhatsApp" : "SMS";
              receivedLog = `已收到人工提交的手机号（尾号 ****${tail}，渠道：${ch}），正在发送验证码`;
            } else if (kind === "workspace") {
              const wsLabel = typeof value === "string" ? value : String(value?.label || value?.choice || "所选工作区");
              receivedLog = `已手动选择工作区「${wsLabel}」，继续授权导入 CPR`;
            }
            addJobLog(job, receivedLog, "info");
            resolve(value);
          },
          reject(err) {
            clearTimeout(timer);
            entry.pendingInput = null;
            job.pendingInput = null;
            job.updatedAt = nowIso();
            persistJob(job);
            reject(err);
          },
        };
      });
    },
    isCancelRequested() {
      return entry.cancelRequested;
    },
  };

  try {
    // Deferred CPR proxy resolution at execution start under a mutex so
    // concurrent jobs pick distinct unused proxies without ever colliding.
    if (entry.secrets.needsDeferredCprProxy) {
      const resolved = await withCprProxyLock(async () => {
        const picked = await resolveCprProxyForJob({
          importToCpr: Boolean(job.cpr?.enabled),
          proxyMode: entry.secrets.proxyMode || "auto",
          proxy: entry.secrets.proxy,
          cprProxyId: entry.secrets.cprProxyId,
          cprApiUrlOverride: entry.secrets.cprApiUrlOverride,
        });
        if (picked.cprProxyAutoPicked && picked.cprProxyId) {
          reservedCprProxyIds.set(picked.cprProxyId, job.id);
          entry.reservedCprProxyId = picked.cprProxyId;
        }
        return picked;
      });
      entry.secrets.proxy = resolved.proxy;
      entry.secrets.cprProxyId = resolved.cprProxyId;
      entry.secrets.selectedCprProxy = resolved.selectedCprProxy || null;
      entry.secrets.cprProxyAutoPicked = Boolean(resolved.cprProxyAutoPicked);
      entry.secrets.needsDeferredCprProxy = false;
      job.proxy = publicProxy(resolved.proxy);
      const profile = profiles.profiles[job.profile.id];
      if (profile && resolved.proxy?.server) {
        profile.proxyServer = resolved.proxy.server;
        saveProfiles();
      }
      job.updatedAt = nowIso();
      persistJob(job);
    }

    if (job.cpr?.enabled) {
      if (!activeCprClient) {
        throw new OnboardError("CPR_NOT_CONFIGURED", "CPR 未配置");
      }
      job.cpr.status = "starting";
      job.updatedAt = nowIso();
      addJobLog(job, `准备 CPR 受管出站隧道（目标：${activeCprClient.apiUrl}）`);
      try {
        let managedProxy;
        if (entry.secrets.selectedCprProxy) {
          const picked = entry.secrets.selectedCprProxy;
          managedProxy = {
            id: picked.id,
            name: picked.name,
            reused: true,
            source: entry.secrets.cprProxyAutoPicked ? "cpr-auto-unused" : "cpr-selected",
          };
        } else {
          managedProxy = await activeCprClient.ensureManagedProxy(entry.secrets.proxy, {
            cprProxyId: entry.secrets.cprProxyId || eff.cprProxyId || undefined,
            log: (message) => addJobLog(job, message),
          });
        }
        job.cpr.proxyId = managedProxy.id;
        job.cpr.proxyName = managedProxy.name;
        job.cpr.proxyReused = managedProxy.reused;
        job.cpr.proxySource = managedProxy.source;
        const sourceTag =
          managedProxy.source === "cpr-auto-unused"
            ? "（自动选中空闲代理）"
            : managedProxy.source === "cpr-selected"
              ? "（手动指定 CPR 代理）"
              : managedProxy.reused
                ? "（复用）"
                : "（新建）";
        addJobLog(
          job,
          `CPR 出站隧道已锁定：${managedProxy.name || "(未命名)"} / ${managedProxy.id}${sourceTag}`,
        );
        if (entry.secrets.proxy?.hasAuth) {
          settingsStore.saveProxyCredential({
            proxyId: managedProxy.id,
            hostPort: `${entry.secrets.proxy.host.toLowerCase()}:${entry.secrets.proxy.port}`,
            username: entry.secrets.proxy.username,
            password: entry.secrets.proxy.password,
          });
        }
      } catch (error) {
        throw new OnboardError("CPR_START_FAILED", `CPR 代理隧道准备失败: ${error.message}`);
      }
      job.updatedAt = nowIso();
      persistJob(job);
    }

    // 阶段 1（勾选「新号首登」）：使用同一个已锁定代理登录 → 换绑新 2FA → 断连应用 → 退出所有设备
    if (job.firstLogin?.enabled) {
      job.firstLogin.status = "rotating";
      job.updatedAt = nowIso();
      persistJob(job);
      addJobLog(job, "═══ 阶段 1/2：新号首登 · 使用当前已选代理换绑 2FA 并退出所有设备 ═══");
      const rotationSecrets = {
        email: entry.secrets.email,
        password: entry.secrets.password,
        oldTotpSecret: entry.secrets.totpSecret,
        oldTotpDigits: entry.secrets.totpDigits || 6,
        oldTotpPeriod: entry.secrets.totpPeriod || 30,
        oldTotpAlgorithm: "sha1",
        mailType: entry.secrets.mailType || null,
        mailUrl: entry.secrets.mailUrl || null,
        mailImapUrl: entry.secrets.mailImapUrl || null,
        mailPassword: entry.secrets.mailPassword || null,
        mailRaw: entry.secrets.mailRaw || null,
        proxy: entry.secrets.proxy,
        relayUri: entry.secrets.relayUri || null,
        timezone: entry.secrets.timezone || null,
        locale: entry.secrets.locale || eff.defaultLocale || "en-US",
        dataDir: DATA_DIR,
        browserPath: BROWSER_PATH,
        env: {
          ...process.env,
          MFA_LOGIN_URL:
            process.env.MFA_LOGIN_URL || "https://chatgpt.com/auth/login?next=%2Fsecurity-settings",
        },
        profileSubId: `${job.profile.id}-mfa`,
        alwaysBurnProfile: true,
        stepPrefix: "mfa_",
        jobTimeoutMs: Math.max(420000, eff.jobTimeoutSec * 1000),
        settings: {
          defaultLocale: eff.defaultLocale || "en-US",
          profileRetention: "burn",
          jobTimeoutSec: Math.max(420, eff.jobTimeoutSec),
          slowProxyMode: Boolean(eff.slowProxyMode),
          imapDomainMap: eff.imapDomainMap || "",
          headless: false,
        },
      };
      const rotationHooks = {
        ...hooks,
        onCheckpoint(patch) {
          if (!patch || typeof patch !== "object") return;
          Object.assign(job.firstLogin, patch);
          if (patch.newTotpSecret) {
            const fourth = entry.secrets.mailRaw || null;
            const line3 = buildExportLine(job.email, entry.secrets.password, patch.newTotpSecret, null);
            const line4 = fourth
              ? buildExportLine(job.email, entry.secrets.password, patch.newTotpSecret, fourth)
              : null;
            job.firstLogin.password = entry.secrets.password;
            job.firstLogin.mailType = entry.secrets.mailType || null;
            job.firstLogin.mailRaw = fourth;
            job.firstLogin.exportLine3 = line3;
            job.firstLogin.exportLine4 = line4;
            job.firstLogin.exportLine = line4 || line3;
          }
          job.updatedAt = nowIso();
          persistJob(job);
        },
      };
      let rotResult;
      try {
        rotResult = await runRotation(job, rotationSecrets, rotationHooks);
      } catch (error) {
        job.firstLogin.status = "failed";
        job.firstLogin.error = {
          code: error.code || "FIRST_LOGIN_ROTATE_FAILED",
          message: String(error.message || error),
        };
        job.updatedAt = nowIso();
        persistJob(job);
        throw error;
      }

      const fourth = entry.secrets.mailRaw || null;
      const line3 = rotResult.exportLine3 || buildExportLine(job.email, entry.secrets.password, rotResult.newTotp.secret, null);
      const line4 = fourth
        ? (rotResult.exportLine4 || buildExportLine(job.email, entry.secrets.password, rotResult.newTotp.secret, fourth))
        : null;
      job.firstLogin = {
        ...job.firstLogin,
        status: "rotated",
        password: entry.secrets.password,
        mailType: entry.secrets.mailType || null,
        mailRaw: fourth,
        newTotpSecret: rotResult.newTotp.secret,
        newTotpDigits: rotResult.newTotp.digits || 6,
        newTotpPeriod: rotResult.newTotp.period || 30,
        newTotpAlgorithm: rotResult.newTotp.algorithm || "sha1",
        newTotpEnabled: true,
        recoveryCodes: Array.isArray(rotResult.recoveryCodes) ? rotResult.recoveryCodes : [],
        linkedAppsDisconnected: true,
        linkedAppsDisconnectedCount: Number(rotResult.linkedAppsDisconnected || 0),
        loggedOutAll: true,
        loggedOutAllAt: rotResult.logoutConfirmedAt || nowIso(),
        rotatedAt: rotResult.completedAt || nowIso(),
        exportLine3: line3,
        exportLine4: line4,
        exportLine: line4 || line3,
        error: null,
      };
      job.updatedAt = nowIso();
      persistJob(job);

      // 用改好的新 2FA + 同代理接力进入阶段 2（Codex OAuth 上号 & 推送 CPR）
      entry.secrets.totpSecret = rotResult.newTotp.secret;
      entry.secrets.totpDigits = rotResult.newTotp.digits || 6;
      entry.secrets.totpPeriod = rotResult.newTotp.period || 30;
      entry.secrets.twoFactorCode = null;
      entry.secrets.phase2 = true;
      entry.secrets.imapDomainMap = eff.imapDomainMap || "";
      if (rotResult.geo?.timezone && !entry.secrets.timezone) {
        entry.secrets.timezone = rotResult.geo.timezone;
      }
      addJobLog(
        job,
        "═══ 阶段 2/2：新 2FA 已生效并全设备登出，使用同代理 + 新 2FA 开始上号并推送 CPR ═══",
        "success",
      );
      await sleep(2000);
    }

    if (job.cpr?.enabled) {
      try {
        const flow = await activeCprClient.startOpenAiOAuth({
          outboundProxyId: job.cpr.proxyId,
          name: "",
        });
        entry.secrets.externalAuthorizationUrl = flow.authorizationUrl;
        job.cpr.flowId = flow.flowId;
        job.cpr.flowExpiresAt = flow.expiresAt;
        job.cpr.status = "waiting_auth";
        addJobLog(job, `CPR OAuth 流程已创建（flowId=${flow.flowId.slice(0, 8)}…，绑定代理 ${job.cpr.proxyName || job.cpr.proxyId}）`);
      } catch (error) {
        throw new OnboardError("CPR_START_FAILED", `CPR OAuth 启动失败: ${error.message}`);
      }
      job.updatedAt = nowIso();
      persistJob(job);
    }

    entry.secrets.imapDomainMap = eff.imapDomainMap || "";
    const result = await runOnboarding(job, entry.secrets, hooks);
    job.callbackUrl = result.callbackUrl;
    job.callback = result.callback;
    job.oauth = { ...(job.oauth || {}), ...result.oauth };
    if (job.cpr?.enabled) {
      job.cpr.status = "completing";
      job.updatedAt = nowIso();
      persistJob(job);
      addJobLog(job, "回调已捕获，提交给 CPR 完成 token 交换和账号保存");
      try {
        const completed = await activeCprClient.completeOpenAiOAuth({
          flowId: job.cpr.flowId,
          callbackUrl: result.callbackUrl,
        });
        job.cpr.accountId = completed.accountId;
        job.cpr.status = "imported";
        job.cpr.importedAt = nowIso();
        job.oauth = {
          ...(job.oauth || {}),
          tokenExchangeAttempted: true,
          tokenExchangeHandledBy: "cpr",
        };
        addJobLog(job, `CPR 账号已导入：${completed.accountId}`, "success");
      } catch (error) {
        throw new OnboardError(
          "CPR_COMPLETE_FAILED",
          `CPR 导入失败: ${error.message}`,
          { flowId: job.cpr.flowId, status: error.status },
        );
      }
    }
    job.status = "succeeded";
    job.step = "done";
    job.finishedAt = nowIso();
    job.updatedAt = job.finishedAt;
    job.error = null;
    job.hasScreenshot = true;
    job.screenshotVersion = (job.screenshotVersion || 0) + 1;
    const profile = profiles.profiles[job.profile.id];
    if (profile) {
      profile.lastJobId = job.id;
      profile.lastUsedAt = job.finishedAt;
      profile.lastSucceededAt = job.finishedAt;
      saveProfiles();
    }
    addJobLog(
      job,
      job.cpr?.accountId
        ? "上号成功：OAuth 回调已捕获并导入 CPR"
        : "上号成功：OAuth 回调地址已完整获取（未自动兑换 token）",
      "success",
    );
  } catch (error) {
    const code =
      error instanceof OnboardError || error instanceof RotateError
        ? error.code
        : (error.code || "INTERNAL_ERROR");
    const cancelled = code === "CANCELLED" || entry.cancelRequested;
    if (job.cpr?.enabled && job.cpr.status !== "imported") {
      job.cpr.status = "failed";
      job.cpr.error = {
        code: cancelled ? "CANCELLED" : code,
        message: cancelled ? "任务已取消" : String(error.message || error),
      };
    }
    job.status = cancelled ? "cancelled" : "failed";
    job.finishedAt = nowIso();
    job.updatedAt = job.finishedAt;
    job.error = {
      code: cancelled ? "CANCELLED" : code,
      message: cancelled ? "任务已取消" : String(error.message || error),
      details: error.details && typeof error.details === "object" ? error.details : undefined,
    };
    job.hasScreenshot = fs.existsSync(path.join(SCREENSHOT_DIR, `${job.id}.png`));
    job.screenshotVersion = (job.screenshotVersion || 0) + 1;
    addJobLog(
      job,
      `任务${cancelled ? "已取消" : "失败"}：${job.error.message}`,
      cancelled ? "warn" : "error",
    );
  } finally {
    if (entry.secrets) {
      entry.secrets.password = "";
      entry.secrets.totpSecret = null;
      entry.secrets.twoFactorCode = null;
      entry.secrets.emailOtp = null;
      entry.secrets.relayUri = null;
      entry.secrets.mailUrl = null;
      entry.secrets.mailImapUrl = null;
      entry.secrets.mailPassword = null;
      entry.secrets.mailRaw = null;
      entry.secrets = null;
    }
    entry.context = null;
    if (entry.pendingInput) {
      entry.pendingInput.reject(new OnboardError("CANCELLED", "任务已结束"));
      entry.pendingInput = null;
    }
    job.pendingInput = null;
    if (settingsStore.getEffective().profileRetention === "burn") {
      const burn = burnProfile(job);
      addJobLog(
        job,
        burn.removedDir
          ? "一次性浏览器 profile 已销毁（Cookie / LocalStorage / 缓存已删除）"
          : "一次性浏览器 profile 已清理",
        "info",
      );
    } else {
      job.profile = { ...(job.profile || {}), retention: "kept" };
    }
    releaseReservedCprProxy(entry);
    activeEntries.delete(job.id);
    persistJob(job);
    setImmediate(drainQueue);
  }
}

function drainQueue() {
  const maxConc = Math.max(1, Number(settingsStore.getEffective().maxConcurrency || 5));
  while (activeEntries.size < maxConc && jobQueue.length > 0) {
    const next = jobQueue.shift();
    if (!next || next.cancelRequested || next.job.status !== "queued") {
      continue;
    }
    activeEntries.set(next.job.id, next);
    executeEntry(next).catch((error) => {
      console.error("executeEntry fatal:", error);
      releaseReservedCprProxy(next);
      activeEntries.delete(next.job.id);
      setImmediate(drainQueue);
    });
  }
}

function cancelQueuedEntry(entry) {
  const idx = jobQueue.indexOf(entry);
  if (idx >= 0) {
    jobQueue.splice(idx, 1);
  }
  entry.cancelRequested = true;
  releaseReservedCprProxy(entry);
  if (entry.secrets) {
    entry.secrets.password = "";
    entry.secrets.totpSecret = null;
    entry.secrets.twoFactorCode = null;
    entry.secrets.emailOtp = null;
    entry.secrets.relayUri = null;
    entry.secrets.mailUrl = null;
    entry.secrets.mailImapUrl = null;
    entry.secrets.mailPassword = null;
    entry.secrets.mailRaw = null;
    entry.secrets = null;
  }
  entry.job.status = "cancelled";
  entry.job.finishedAt = nowIso();
  entry.job.updatedAt = entry.job.finishedAt;
  entry.job.error = { code: "CANCELLED", message: "任务已从队列取消" };
  if (settingsStore.getEffective().profileRetention === "burn") {
    burnProfile(entry.job);
  }
  addJobLog(entry.job, "任务在排队阶段已取消", "warn");
}

function createJob(parsed, options = {}) {
  const eff = settingsStore.getEffective();
  const { meta, reused } = resolveProfile(parsed);
  const jobId = `job-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
  const now = nowIso();
  const targetCprUrl = parsed.cprApiUrlOverride || eff.cprApiUrl || null;
  const targetCprPublicUrl = parsed.cprApiUrlOverride || eff.cprPublicUrl || targetCprUrl || null;
  const deferCprProxy = Boolean(options.deferCprProxy);
  const job = {
    id: jobId,
    status: "queued",
    step: "queued",
    email: parsed.email,
    loginMode: parsed.password ? "password" : "email_otp",
    pendingInput: null,
    proxy: publicProxy(parsed.proxy),
    relay: parsed.relaySummary || null,
    profile: {
      id: meta.id,
      reused,
      dir: path.join("data", "profiles", meta.id),
    },
    fingerprint: {
      seed: meta.seed,
      platform: meta.platform,
      brand: meta.brand,
      platformVersion:
        meta.platformVersion
        || parsed.platformVersion
        || (meta.platform === "macos" ? eff.macosDefaultVersion : null),
      timezone: parsed.timezone || meta.timezone || null,
      locale: parsed.locale || meta.locale || null,
      exitIp: null,
      countryCode: meta.countryCode || null,
      userAgent: null,
      languages: null,
      webdriver: null,
      webrtcIps: [],
    },
    oauth: null,
    firstLogin: parsed.firstLogin
      ? {
          enabled: true,
          status: "pending",
          mailType: parsed.mailType || null,
          mailConfigured: Boolean(parsed.mailRaw),
          oldTotpProvided: Boolean(parsed.totpSecret),
          oldTotpDisabled: false,
          oldTotpSkipped: false,
          newTotpSecret: null,
          newTotpDigits: 6,
          newTotpPeriod: 30,
          newTotpAlgorithm: "sha1",
          newTotpEnabled: false,
          newTotpCapturedAt: null,
          recoveryCodes: [],
          linkedAppsDisconnected: false,
          linkedAppsDisconnectedCount: 0,
          loggedOutAll: false,
          loggedOutAllAt: null,
          rotatedAt: null,
          exportLine: null,
          exportLine3: null,
          exportLine4: null,
          error: null,
        }
      : { enabled: false },
    cpr: parsed.importToCpr
      ? {
        enabled: true,
        status: "pending",
        apiUrl: targetCprUrl,
        publicUrl: targetCprPublicUrl,
        proxyId: null,
        proxyName: null,
        proxyReused: null,
        proxySource: null,
        flowId: null,
        flowExpiresAt: null,
        accountId: null,
        importedAt: null,
        error: null,
      }
      : { enabled: false, status: "disabled", publicUrl: targetCprPublicUrl },
    callbackUrl: null,
    callback: null,
    error: null,
    logs: [],
    createdAt: now,
    updatedAt: now,
    startedAt: null,
    finishedAt: null,
    hasScreenshot: false,
    screenshotVersion: 0,
  };
  const secrets = {
    email: parsed.email,
    password: parsed.password,
    totpSecret: parsed.totpSecret,
    twoFactorCode: parsed.twoFactorCode || null,
    emailOtp: parsed.emailOtp || null,
    totpDigits: parsed.totpDigits,
    totpPeriod: parsed.totpPeriod,
    proxy: parsed.proxy,
    proxyMode: parsed.proxyMode || "manual",
    needsDeferredCprProxy: deferCprProxy,
    relayUri: parsed.relayUri || null,
    timezone: parsed.timezone,
    locale: parsed.locale,
    defaultLocale: eff.defaultLocale,
    jobTimeoutMs: eff.jobTimeoutSec * 1000,
    profileMeta: { ...meta },
    cprProxyId: parsed.cprProxyId || null,
    selectedCprProxy: parsed.selectedCprProxy || null,
    cprProxyAutoPicked: Boolean(parsed.cprProxyAutoPicked),
    cprApiUrlOverride: parsed.cprApiUrlOverride || null,
    externalAuthorizationUrl: null,
    firstLogin: Boolean(parsed.firstLogin),
    mailType: parsed.mailType || null,
    mailUrl: parsed.mailUrl || null,
    mailImapUrl: parsed.mailImapUrl || null,
    mailPassword: parsed.mailPassword || null,
    mailRaw: parsed.mailRaw || null,
  };
  const entry = {
    job,
    secrets,
    cancelRequested: false,
    context: null,
    pendingInput: null,
    reservedCprProxyId: null,
  };
  if (parsed.cprProxyAutoPicked && parsed.cprProxyId) {
    reservedCprProxyIds.set(parsed.cprProxyId, job.id);
    entry.reservedCprProxyId = parsed.cprProxyId;
  }
  jobs.set(job.id, entry);
  meta.lastJobId = job.id;
  meta.lastUsedAt = now;
  saveProfiles();
  if (activeEntries.size >= eff.maxConcurrency || jobQueue.length > 0) {
    addJobLog(job, `已加入并发队列（当前排第 ${jobQueue.length + 1} 位 · 最大 ${eff.maxConcurrency} 并发）`);
  } else {
    persistJob(job);
  }
  jobQueue.push(entry);
  if (!options.deferStart) {
    setImmediate(drainQueue);
  }
  return job;
}

async function readJsonBody(req, limitBytes = 128 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > limitBytes) {
      throw httpError(413, "BODY_TOO_LARGE", "请求体过大");
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  if (!raw.trim()) {
    throw httpError(400, "EMPTY_BODY", "请求体为空");
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw httpError(400, "INVALID_JSON", "请求体不是合法 JSON");
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload, null, 2));
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, contentType, body) {
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(String(body));
  res.writeHead(status, {
    "Content-Type": contentType,
    "Content-Length": buffer.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy":
      "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  });
  res.end(buffer);
}

function sendError(res, error) {
  const status = Number(error.status) || 500;
  sendJson(res, status, {
    ok: false,
    error: {
      code: error.code || "INTERNAL_ERROR",
      message: status === 500 ? "服务内部错误" : String(error.message || error),
      details: error.details,
    },
  });
}

function requireAuth(req) {
  if (!settingsStore.hasPassword()) {
    throw httpError(401, "SETUP_REQUIRED", "请先初始化设置访问密码");
  }
  if (!authManager.isAuthenticated(req)) {
    throw httpError(401, "AUTH_REQUIRED", "请先输入访问密码登录");
  }
}

async function handleRequest(req, res) {
  const url = new URL(req.url, "http://127.0.0.1");
  const pathname = url.pathname;
  const method = req.method || "GET";

  // 静态页面始终放行（未登录时前端自动展示锁屏/初始化界面）
  if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
    sendText(res, 200, "text/html; charset=utf-8", fs.readFileSync(path.join(PUBLIC_DIR, "index.html")));
    return;
  }
  if (method === "GET" && pathname === "/app.js") {
    sendText(res, 200, "application/javascript; charset=utf-8", fs.readFileSync(path.join(PUBLIC_DIR, "app.js")));
    return;
  }
  if (method === "GET" && pathname === "/styles.css") {
    sendText(res, 200, "text/css; charset=utf-8", fs.readFileSync(path.join(PUBLIC_DIR, "styles.css")));
    return;
  }

  // 鉴权相关公开路由
  if (method === "GET" && pathname === "/api/auth/status") {
    const initialized = settingsStore.hasPassword();
    const authenticated = initialized && authManager.isAuthenticated(req);
    sendJson(res, 200, { ok: true, initialized, authenticated });
    return;
  }

  if (method === "POST" && pathname === "/api/auth/setup") {
    if (settingsStore.hasPassword()) {
      throw httpError(409, "ALREADY_INITIALIZED", "访问密码已设置，请直接登录");
    }
    const body = await readJsonBody(req);
    const password = String(body?.password || "");
    try {
      settingsStore.setAccessPassword(password);
      // 可选：初始化时一并保存 CPR 地址与 Key
      const initialSettings = {};
      if (body?.cprApiUrl) initialSettings.cprApiUrl = body.cprApiUrl;
      if (body?.cprPublicUrl) initialSettings.cprPublicUrl = body.cprPublicUrl;
      if (body?.cprAdminKey) initialSettings.cprAdminKey = body.cprAdminKey;
      if (Object.keys(initialSettings).length > 0) {
        settingsStore.updateSettings(initialSettings);
      }
    } catch (error) {
      throw httpError(400, "INVALID_SETUP", error.message);
    }
    const token = authManager.createSession();
    sendJson(
      res,
      200,
      { ok: true, initialized: true, authenticated: true },
      { "Set-Cookie": authManager.buildSetCookieHeader(token, req) },
    );
    return;
  }

  if (method === "POST" && pathname === "/api/auth/login") {
    if (!settingsStore.hasPassword()) {
      throw httpError(400, "SETUP_REQUIRED", "请先设置初始访问密码");
    }
    const limit = authManager.checkRateLimit(req);
    if (limit.blocked) {
      throw httpError(429, "TOO_MANY_ATTEMPTS", `密码错误次数过多，请 ${limit.retryAfterSec} 秒后重试`);
    }
    const body = await readJsonBody(req);
    const password = String(body?.password || "");
    if (!settingsStore.verifyAccessPassword(password)) {
      authManager.recordFailure(req);
      throw httpError(401, "INVALID_PASSWORD", "访问密码不正确");
    }
    authManager.clearFailures(req);
    const token = authManager.createSession();
    sendJson(
      res,
      200,
      { ok: true, authenticated: true },
      { "Set-Cookie": authManager.buildSetCookieHeader(token, req) },
    );
    return;
  }

  if (method === "POST" && pathname === "/api/auth/logout") {
    authManager.invalidateRequest(req);
    sendJson(
      res,
      200,
      { ok: true },
      { "Set-Cookie": authManager.buildClearCookieHeader() },
    );
    return;
  }

  // 健康检查：未登录时返回最小探针供 Docker HEALTHCHECK 使用；已登录后返回详情
  if (method === "GET" && pathname === "/api/health") {
    const initialized = settingsStore.hasPassword();
    const authenticated = initialized && authManager.isAuthenticated(req);
    if (!authenticated) {
      sendJson(res, 200, {
        ok: true,
        browserExists: fs.existsSync(BROWSER_PATH),
        initialized,
        authenticated: false,
        now: nowIso(),
      });
      return;
    }
    const eff = settingsStore.getEffective();
    const activeJobIds = getActiveJobIds();
    sendJson(res, 200, {
      ok: true,
      initialized,
      authenticated: true,
      browser: BROWSER_PATH,
      browserExists: fs.existsSync(BROWSER_PATH),
      activeJobId: getPrimaryActiveJobId(),
      activeJobIds,
      activeCount: activeJobIds.length,
      maxConcurrency: eff.maxConcurrency,
      queuedCount: jobQueue.length,
      callbackUri: CALLBACK_URI,
      supportedProxySchemes: ["http", "socks5", "socks5h"],
      profileRetention: eff.profileRetention,
      cprConfigured: eff.cprConfigured,
      cprApiUrl: eff.cprApiUrl || null,
      cprPublicUrl: eff.cprPublicUrl || null,
      macosDefaultVersion: eff.macosDefaultVersion,
      singleConcurrency: eff.maxConcurrency <= 1,
      now: nowIso(),
    });
    return;
  }

  // 以下全部 API 均要求已登录
  requireAuth(req);

  if (method === "POST" && pathname === "/api/auth/password") {
    const body = await readJsonBody(req);
    const currentPassword = String(body?.currentPassword || "");
    const newPassword = String(body?.newPassword || "");
    if (!settingsStore.verifyAccessPassword(currentPassword)) {
      throw httpError(400, "INVALID_PASSWORD", "当前密码不正确");
    }
    try {
      settingsStore.setAccessPassword(newPassword);
    } catch (error) {
      throw httpError(400, "INVALID_PASSWORD", error.message);
    }
    authManager.invalidateAll();
    const token = authManager.createSession();
    sendJson(
      res,
      200,
      { ok: true },
      { "Set-Cookie": authManager.buildSetCookieHeader(token, req) },
    );
    return;
  }

  if (method === "GET" && pathname === "/api/settings") {
    sendJson(res, 200, { ok: true, settings: settingsStore.getPublicSettings() });
    return;
  }

  if (method === "PUT" && pathname === "/api/settings") {
    const body = await readJsonBody(req);
    let updated;
    try {
      updated = settingsStore.updateSettings(body);
    } catch (error) {
      throw httpError(400, "INVALID_SETTINGS", error.message);
    }
    setImmediate(drainQueue);
    sendJson(res, 200, { ok: true, settings: updated });
    return;
  }

  if (method === "POST" && pathname === "/api/settings/test-cpr") {
    const body = await readJsonBody(req).catch(() => ({}));
    const eff = settingsStore.getEffective();
    const apiUrl = String(body?.cprApiUrl ?? eff.cprApiUrl ?? "").trim().replace(/\/+$/, "");
    const adminKey = String(body?.cprAdminKey || eff.cprAdminKey || "").trim();
    const publicUrl = String(body?.cprPublicUrl ?? eff.cprPublicUrl ?? apiUrl).trim().replace(/\/+$/, "");
    if (!apiUrl || !adminKey) {
      throw httpError(400, "CPR_NOT_CONFIGURED", "请先填写 CPR 接口地址和管理员 API Key");
    }
    try {
      const client = new CprClient({ apiUrl, adminKey, publicUrl: publicUrl || apiUrl });
      const proxies = await client.listAllProxies();
      sendJson(res, 200, {
        ok: true,
        apiUrl,
        proxyCount: proxies.length,
        sampleProxies: proxies.slice(0, 5).map((p) => ({
          id: p.id,
          name: p.name,
          enabled: p.enabled !== false,
        })),
      });
    } catch (error) {
      throw httpError(502, "CPR_TEST_FAILED", `连接 CPR 失败：${error.message}`);
    }
    return;
  }

  if (method === "POST" && pathname === "/api/settings/test-relay") {
    const body = await readJsonBody(req).catch(() => ({}));
    const eff = settingsStore.getEffective();
    const relayUri = String(body?.relayUri || eff.relayUri || "").trim();
    if (!relayUri) {
      throw httpError(400, "RELAY_NOT_CONFIGURED", "请先填写前置节点链接（如 anytls://...）");
    }
    let landingProxy = null;
    const rawLanding = String(body?.landingProxy ?? "").trim();
    if (rawLanding) {
      try {
        landingProxy = parseProxyUrl(rawLanding);
      } catch (error) {
        throw httpError(400, "INVALID_PROXY", error.message);
      }
    }
    let chain = null;
    try {
      chain = await startSingBoxChain({ relayUri, landingProxy });
      const sources = [
        { url: "https://ipwho.is/", parse: parseIpwho },
        { url: "https://ipinfo.io/json", parse: parseIpinfo },
      ];
      let geo = null;
      let lastErr = "";
      for (const src of sources) {
        try {
          const { stdout } = await execFileAsync(
            "curl",
            ["-fsS", "--max-time", "18", "-x", chain.server, src.url],
            { timeout: 22000, env: { ...process.env, NO_PROXY: "", no_proxy: "" } },
          );
          const parsedGeo = src.parse(JSON.parse(stdout));
          if (parsedGeo?.ip) {
            geo = parsedGeo;
            break;
          }
        } catch (err) {
          lastErr = err.stderr ? String(err.stderr).trim().slice(0, 180) : err.message;
        }
      }
      if (!geo) {
        throw new Error(lastErr || "无法通过该代理链路获取出口 IP");
      }
      sendJson(res, 200, {
        ok: true,
        mode: landingProxy ? "chained" : "relay-only",
        relay: chain.relay,
        landing: publicProxy(landingProxy),
        exitIp: geo.ip,
        countryCode: geo.countryCode || "",
        timezone: geo.timezone || "",
        source: geo.source,
      });
    } catch (error) {
      if (error.status) throw error;
      throw httpError(502, "RELAY_TEST_FAILED", `前置链路测试失败：${error.message}`);
    } finally {
      if (chain) {
        await chain.close().catch(() => {});
      }
    }
    return;
  }

  if (method === "GET" && pathname === "/api/config") {
    const eff = settingsStore.getEffective();
    sendJson(res, 200, {
      ok: true,
      platforms: SUPPORTED_PLATFORMS,
      brands: SUPPORTED_BRANDS,
      defaultPlatform: eff.defaultPlatform,
      defaultBrand: eff.defaultBrand,
      defaultProxy: eff.defaultProxy,
      defaultLocale: eff.defaultLocale,
      relayEnabled: eff.relayEnabled,
      relaySummary: eff.relaySummary,
      callbackUri: CALLBACK_URI,
      profileRetention: eff.profileRetention,
      cprConfigured: eff.cprConfigured,
      cprApiUrl: eff.cprApiUrl || null,
      cprPublicUrl: eff.cprPublicUrl || null,
      macosDefaultVersion: eff.macosDefaultVersion,
      maxConcurrency: eff.maxConcurrency,
      singleConcurrency: eff.maxConcurrency <= 1,
      browser: BROWSER_PATH,
    });
    return;
  }

  if (method === "GET" && pathname === "/api/first-login/export") {
    const format = String(url.searchParams.get("format") || "preview").toLowerCase();
    const includeFourth = url.searchParams.get("includeFourth") !== "0";
    const includePartial = url.searchParams.get("includePartial") === "1";
    const deduplicateByEmail = url.searchParams.get("dedup") !== "0";
    const download = url.searchParams.get("download") === "1";
    const payload = buildFirstLoginExportPayload({
      includeFourth,
      includePartial,
      deduplicateByEmail,
    });
    const stamp = nowIso().replace(/[:.]/g, "-").slice(0, 19);
    if (format === "txt") {
      const body = Buffer.from(payload.text, "utf8");
      res.writeHead(200, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Length": body.length,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        ...(download
          ? { "Content-Disposition": `attachment; filename="fp-onboard-rotated-${stamp}.txt"` }
          : {}),
      });
      res.end(body);
      return;
    }
    if (format === "json") {
      const body = Buffer.from(JSON.stringify(payload, null, 2), "utf8");
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": body.length,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        ...(download
          ? { "Content-Disposition": `attachment; filename="fp-onboard-rotated-${stamp}.json"` }
          : {}),
      });
      res.end(body);
      return;
    }
    sendJson(res, 200, { ok: true, ...payload });
    return;
  }

  if (method === "GET" && pathname === "/api/jobs") {
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 30)));
    const items = [...jobs.values()]
      .map((entry) => entry.job)
      .sort((left, right) => String(right.createdAt).localeCompare(String(left.createdAt)))
      .slice(0, limit)
      .map(jobSummary);
    const firstLoginExportCount = getFirstLoginExportableJobs({
      includePartial: true,
      deduplicateByEmail: true,
    }).length;
    const eff = settingsStore.getEffective();
    const activeJobIds = getActiveJobIds();
    sendJson(res, 200, {
      ok: true,
      items,
      activeJobId: getPrimaryActiveJobId(),
      activeJobIds,
      activeCount: activeJobIds.length,
      maxConcurrency: eff.maxConcurrency,
      queuedCount: jobQueue.length,
      queueIds: jobQueue.map((e) => e.job.id),
      firstLoginExportCount,
    });
    return;
  }

  if (method === "DELETE" && pathname === "/api/jobs") {
    let deletedCount = 0;
    for (const [jobId, entry] of [...jobs.entries()]) {
      if (activeEntries.has(jobId) || entry.job.status === "queued") {
        continue;
      }
      burnProfile(entry.job, { onlyIfLastJob: true });
      jobs.delete(jobId);
      for (const filePath of [
        path.join(JOBS_DIR, `${jobId}.json`),
        path.join(SCREENSHOT_DIR, `${jobId}.png`),
        path.join(LOG_DIR, `${jobId}.log`),
      ]) {
        try {
          fs.rmSync(filePath, { force: true });
        } catch {}
      }
      deletedCount += 1;
    }
    sendJson(res, 200, {
      ok: true,
      deletedCount,
      skippedActive: activeEntries.size > 0,
      remainingQueued: jobQueue.length,
    });
    return;
  }

  if (method === "POST" && pathname === "/api/jobs/queue/clear") {
    const body = await readJsonBody(req).catch(() => ({}));
    let cancelledQueued = 0;
    for (const entry of [...jobQueue]) {
      cancelQueuedEntry(entry);
      cancelledQueued += 1;
    }
    let cancelledActive = 0;
    if (body?.cancelActive && activeEntries.size > 0) {
      for (const entry of [...activeEntries.values()]) {
        entry.cancelRequested = true;
        addJobLog(entry.job, "收到急停请求，正在关闭当前浏览器", "warn");
        if (entry.pendingInput) {
          entry.pendingInput.reject(new OnboardError("CANCELLED", "任务已取消"));
        }
        if (entry.context) {
          await entry.context.close().catch(() => {});
        }
        cancelledActive += 1;
      }
    }
    sendJson(res, 200, { ok: true, cancelledQueued, cancelledActive });
    return;
  }

  if (method === "GET" && pathname === "/api/cpr/proxies") {
    const cprApiUrlOverride = String(url.searchParams.get("cprApiUrl") || "").trim() || undefined;
    const client = buildCprClient({ cprApiUrl: cprApiUrlOverride });
    if (!client) {
      sendJson(res, 200, {
        ok: true,
        configured: false,
        items: [],
        enabledCount: 0,
        unusedCount: 0,
        allUsed: false,
        autoSelectedId: null,
      });
      return;
    }
    try {
      const raw = await client.listAllProxies();
      const items = sortCprProxies(raw.map(normalizeCprProxyItem)).map((item) => ({
        ...item,
        inFlight: reservedCprProxyIds.has(item.id),
      }));
      const enabledItems = items.filter((item) => item.enabled);
      const unusedItems = enabledItems.filter((item) => item.accountCount === 0);
      const freeUnusedItems = unusedItems.filter((item) => !item.inFlight);
      const autoPick =
        freeUnusedItems.find((item) => item.credentialsReady)
        || freeUnusedItems[0]
        || unusedItems.find((item) => item.credentialsReady)
        || unusedItems[0]
        || null;
      sendJson(res, 200, {
        ok: true,
        configured: true,
        apiUrl: client.apiUrl,
        items,
        totalCount: items.length,
        enabledCount: enabledItems.length,
        unusedCount: unusedItems.length,
        allUsed: enabledItems.length > 0 && unusedItems.length === 0,
        autoSelectedId: autoPick ? autoPick.id : null,
      });
    } catch (error) {
      throw httpError(502, "CPR_PROXY_LIST_FAILED", `拉取 CPR 代理列表失败：${error.message}`);
    }
    return;
  }

  if (method === "POST" && pathname === "/api/cpr/proxies/credentials") {
    const body = await readJsonBody(req);
    if (body?.rawText && String(body.rawText).trim()) {
      const result = settingsStore.importProxyUrls(body.rawText);
      sendJson(res, 200, { ok: true, mode: "batch", ...result });
      return;
    }
    const proxyId = String(body?.proxyId || "").trim() || undefined;
    let endpoint = String(body?.endpoint || "").trim();
    let username = String(body?.username || "");
    let password = String(body?.password || "");
    if (body?.proxyUrl && String(body.proxyUrl).trim()) {
      let parsedUrl;
      try {
        parsedUrl = parseProxyUrl(body.proxyUrl);
      } catch (error) {
        throw httpError(400, "INVALID_PROXY", error.message);
      }
      if (!parsedUrl || !parsedUrl.hasAuth) {
        throw httpError(400, "INVALID_PROXY", "提供的代理 URL 不包含用户名和密码");
      }
      endpoint = endpoint || parsedUrl.server;
      username = parsedUrl.username || "";
      password = parsedUrl.password || "";
    }
    if (!username && !password) {
      throw httpError(400, "INVALID_CREDENTIALS", "请填写代理用户名或密码（或直接粘贴含账密的完整代理 URL）");
    }
    const savedOk = settingsStore.saveProxyCredential({ proxyId, endpoint, username, password });
    if (!savedOk) {
      throw httpError(400, "INVALID_TARGET", "缺少有效的代理 ID 或代理地址");
    }
    sendJson(res, 200, { ok: true, mode: "single", proxyId: proxyId || null });
    return;
  }

  if (method === "POST" && pathname === "/api/jobs/batch") {
    const body = await readJsonBody(req, 512 * 1024);
    const accounts = Array.isArray(body?.accounts) ? body.accounts : [];
    if (accounts.length === 0) {
      throw httpError(400, "EMPTY_BATCH", "请至少提供一个账号");
    }
    if (accounts.length > 50) {
      throw httpError(400, "BATCH_TOO_LARGE", "单次批量排队最多支持 50 个账号");
    }
    const common = { ...body };
    delete common.accounts;

    const parsedList = [];
    for (let i = 0; i < accounts.length; i += 1) {
      const acc = accounts[i];
      try {
        const parsed = validateAndParseInput({ ...common, ...acc });
        parsedList.push(parsed);
      } catch (error) {
        throw httpError(
          error.status || 400,
          error.code || "INVALID_BATCH_ITEM",
          `第 ${i + 1} 个账号（${acc?.email || "未知"}）参数有误：${error.message}`,
        );
      }
    }

    const first = parsedList[0];
    if (first.importToCpr && first.proxyMode === "auto" && activeEntries.size === 0 && jobQueue.length === 0) {
      const precheck = await withCprProxyLock(() => resolveCprProxyForJob(first));
      parsedList[0] = precheck;
    } else if (first.proxyMode === "cpr" && first.cprProxyId) {
      const resolvedSingle = await resolveCprProxyForJob(first);
      for (let i = 0; i < parsedList.length; i += 1) {
        parsedList[i] = {
          ...parsedList[i],
          proxy: resolvedSingle.proxy,
          cprProxyId: resolvedSingle.cprProxyId,
          selectedCprProxy: resolvedSingle.selectedCprProxy,
          cprProxyAutoPicked: false,
        };
      }
    }

    const createdJobs = [];
    for (let i = 0; i < parsedList.length; i += 1) {
      const item = parsedList[i];
      const deferCprProxy =
        item.proxyMode === "auto" && Boolean(item.importToCpr) && !item.selectedCprProxy;
      const job = createJob(item, { deferCprProxy, deferStart: true });
      createdJobs.push(job);
    }
    setImmediate(drainQueue);
    sendJson(res, 202, {
      ok: true,
      count: createdJobs.length,
      jobId: createdJobs[0]?.id,
      jobs: createdJobs,
      activeCount: activeEntries.size,
      maxConcurrency: settingsStore.getEffective().maxConcurrency,
      queuedCount: jobQueue.length,
    });
    return;
  }

  if (method === "POST" && pathname === "/api/jobs") {
    const input = await readJsonBody(req);
    const parsed = validateAndParseInput(input);
    const shouldDefer =
      Boolean(activeEntries.size > 0 || jobQueue.length > 0)
      && parsed.proxyMode === "auto"
      && Boolean(parsed.importToCpr);
    const ready = shouldDefer
      ? parsed
      : await withCprProxyLock(() => resolveCprProxyForJob(parsed));
    const job = createJob(ready, { deferCprProxy: shouldDefer });
    sendJson(res, 202, {
      ok: true,
      jobId: job.id,
      job,
      activeCount: activeEntries.size,
      maxConcurrency: settingsStore.getEffective().maxConcurrency,
      queuedCount: jobQueue.length,
    });
    return;
  }

  const jobMatch = pathname.match(/^\/api\/jobs\/([A-Za-z0-9_-]+)(?:\/(screenshot|cancel|input))?$/);
  if (jobMatch) {
    const [, jobId, action] = jobMatch;
    const entry = jobs.get(jobId);
    if (!entry) {
      throw httpError(404, "JOB_NOT_FOUND", "任务不存在");
    }
    if (method === "GET" && !action) {
      const eff = settingsStore.getEffective();
      const activeJobIds = getActiveJobIds();
      sendJson(res, 200, {
        ok: true,
        job: entry.job,
        activeJobId: getPrimaryActiveJobId(),
        activeJobIds,
        activeCount: activeJobIds.length,
        maxConcurrency: eff.maxConcurrency,
        queuedCount: jobQueue.length,
        queuePosition: entry.job.status === "queued" ? jobQueue.indexOf(entry) + 1 : 0,
      });
      return;
    }
    if (method === "GET" && action === "screenshot") {
      const filePath = path.join(SCREENSHOT_DIR, `${jobId}.png`);
      if (!fs.existsSync(filePath)) {
        throw httpError(404, "SCREENSHOT_NOT_FOUND", "暂无截图");
      }
      sendText(res, 200, "image/png", fs.readFileSync(filePath));
      return;
    }
    if (method === "POST" && action === "input") {
      if (!activeEntries.has(jobId) || !entry.pendingInput) {
        throw httpError(409, "NO_PENDING_INPUT", "当前任务未处于等待输入状态");
      }
      const body = await readJsonBody(req);
      if (entry.pendingInput.kind === "workspace") {
        const index =
          body?.index !== undefined && body?.index !== null && Number.isInteger(Number(body.index))
            ? Number(body.index)
            : null;
        const label = String(body?.label ?? body?.choice ?? "").trim();
        if (index === null && !label) {
          throw httpError(400, "INVALID_WORKSPACE_CHOICE", "请选择一个工作区");
        }
        entry.pendingInput.resolve({ index, label });
        sendJson(res, 200, { ok: true, jobId, status: "running" });
        return;
      }
      if (entry.pendingInput.kind === "phone_number") {
        const rawPhone = String(body?.phone ?? body?.code ?? "").replace(/[\s\-().]+/g, "");
        if (!/^\+\d{7,15}$/.test(rawPhone)) {
          throw httpError(
            400,
            "INVALID_PHONE",
            "请输入带国家区号的完整国际手机号（以 + 开头，例如 +14155550123 或 +8613800138000）",
          );
        }
        const channel = String(body?.channel || "sms").toLowerCase() === "whatsapp" ? "whatsapp" : "sms";
        entry.pendingInput.resolve({ phone: rawPhone, channel });
        sendJson(res, 200, { ok: true, jobId, status: "running" });
        return;
      }
      const code = String(body?.code ?? "").replace(/\s+/g, "");
      if (!/^\d{4,10}$/.test(code)) {
        throw httpError(400, "INVALID_CODE", "验证码必须是 4-10 位数字");
      }
      entry.pendingInput.resolve(code);
      sendJson(res, 200, { ok: true, jobId, status: "running" });
      return;
    }
    if (method === "POST" && action === "cancel") {
      if (entry.job.status === "queued") {
        cancelQueuedEntry(entry);
        sendJson(res, 200, { ok: true, jobId, status: "cancelled", queuedCount: jobQueue.length });
        return;
      }
      if (!activeEntries.has(jobId)) {
        throw httpError(409, "JOB_NOT_ACTIVE", "任务当前不在运行或排队中");
      }
      entry.cancelRequested = true;
      addJobLog(entry.job, "收到取消请求，正在关闭浏览器", "warn");
      if (entry.pendingInput) {
        entry.pendingInput.reject(new OnboardError("CANCELLED", "任务已取消"));
      }
      if (entry.context) {
        await entry.context.close().catch(() => {});
      }
      sendJson(res, 202, { ok: true, jobId, status: "cancelling" });
      return;
    }
    if (method === "DELETE" && !action) {
      if (activeEntries.has(jobId) || entry.job.status === "queued") {
        throw httpError(409, "JOB_ACTIVE", "任务运行或排队中，请先取消再删除");
      }
      const burn = burnProfile(entry.job, { onlyIfLastJob: true });
      jobs.delete(jobId);
      for (const filePath of [
        path.join(JOBS_DIR, `${jobId}.json`),
        path.join(SCREENSHOT_DIR, `${jobId}.png`),
        path.join(LOG_DIR, `${jobId}.log`),
      ]) {
        try {
          fs.rmSync(filePath, { force: true });
        } catch {}
      }
      sendJson(res, 200, {
        ok: true,
        deleted: jobId,
        removedProfileDir: burn.removedDir,
      });
      return;
    }
  }

  throw httpError(404, "NOT_FOUND", "未找到该路由");
}

loadJobsFromDisk();

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((error) => {
    if (res.headersSent) {
      res.end();
      return;
    }
    if (!error.status) {
      console.error("request error:", error);
    }
    sendError(res, error);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`[fp-onboard] listening on http://${HOST}:${PORT}`);
  console.log(`[fp-onboard] data=${DATA_DIR}`);
  console.log(`[fp-onboard] browser=${BROWSER_PATH}`);
  console.log(`[fp-onboard] callback=${CALLBACK_URI}`);
  console.log(`[fp-onboard] authInitialized=${settingsStore.hasPassword()}`);
});

process.on("SIGTERM", () => {
  for (const entry of activeEntries.values()) {
    entry.cancelRequested = true;
    if (entry.context) {
      entry.context.close().catch(() => {});
    }
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
});
