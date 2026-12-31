const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const path = require("node:path");
const { chromium } = require("playwright-core");

const { generateTotp, totpRemainingSeconds } = require("./totp");
const { toPlaywrightProxy } = require("./proxy");
const { startSocks5Bridge } = require("./socks-bridge");
const { startSingBoxChain } = require("./relay");
const { registerCallbackListener } = require("./callback-mux");
const { resolveImapConfig } = require("./imap");
const { MailCodeWatcher } = require("./mail");
const {
  acceptLanguageFor,
  detectGeoViaBrowser,
  normalizeLocale,
  normalizeTimezone,
} = require("./geo");

const APP_DIR = path.resolve(__dirname, "..");
const DATA_DIR = process.env.DATA_DIR || path.join(APP_DIR, "data");
const DEFAULT_BROWSER_PATH = path.join(
  APP_DIR,
  "browser",
  "ungoogled-chromium-158.0.8127.107-1-x86_64_linux",
  "chrome",
);
const BROWSER_PATH = process.env.FP_BROWSER || DEFAULT_BROWSER_PATH;
const SCREENSHOT_DIR = path.join(DATA_DIR, "screenshots");
const OAUTH_ISSUER = String(process.env.OAUTH_ISSUER || "https://auth.openai.com").replace(/\/+$/, "");
const OAUTH_CLIENT_ID = process.env.OAUTH_CLIENT_ID || "app_EMoamEEZ73f0CkXaXp7hrann";
const OAUTH_REDIRECT_URI =
  process.env.OAUTH_REDIRECT_URI || "http://localhost:1455/auth/callback";
const OAUTH_SCOPE =
  process.env.OAUTH_SCOPE
  || "openid profile email offline_access api.connectors.read api.connectors.invoke";
const CODEX_DESKTOP_VERSION = process.env.CODEX_DESKTOP_VERSION || "26.803.81509";
const CODEX_DESKTOP_ORIGINATOR = process.env.CODEX_DESKTOP_ORIGINATOR || "Codex Desktop";
const JOB_TIMEOUT_MS = Number(process.env.JOB_TIMEOUT_MS || 420000);
const INACTIVITY_TIMEOUT_MS = Number(process.env.INACTIVITY_TIMEOUT_MS || 120000);
const SLOW_MO_MS = Number(process.env.SLOW_MO_MS || 25);

const EMAIL_SELECTORS =
  'input[type="email"], input[name="email"], input[autocomplete="email"]';
const PASSWORD_SELECTORS =
  'input[type="password"], input[name="password"], input[autocomplete="current-password"]';
const OTP_SELECTORS =
  'input[autocomplete="one-time-code"], input[name="code"], input[name="otp"], input[name="verification_code"], input[aria-label*="code" i], input[placeholder*="code" i], input[inputmode="numeric"][maxlength="1"], input[type="tel"][maxlength="1"], input[type="text"][maxlength="1"]';

class OnboardError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "OnboardError";
    this.code = code;
    this.details = details;
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeText(value) {
  return String(value || "").replace(/\s+/g, " ").trim();
}

function deriveCodexStableId(uuid) {
  const bytes = Buffer.from(String(uuid).replace(/-/g, ""), "hex");
  const digest = crypto
    .createHash("sha256")
    .update("openai/codex-desktop/surface-stable-id/v1\0")
    .update(bytes)
    .digest()
    .subarray(0, 16);
  digest[6] = (digest[6] & 0x0f) | 0x40;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function buildOAuthStart() {
  const state = crypto.randomBytes(32).toString("base64url");
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier)
    .digest("base64url");
  const stableId = deriveCodexStableId(crypto.randomUUID());
  const authorizeParams = new URLSearchParams({
    response_type: "code",
    client_id: OAUTH_CLIENT_ID,
    redirect_uri: OAUTH_REDIRECT_URI,
    scope: OAUTH_SCOPE,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    id_token_add_organizations: "true",
    codex_cli_simplified_flow: "true",
    state,
    originator: CODEX_DESKTOP_ORIGINATOR,
    codex_app_version: CODEX_DESKTOP_VERSION,
    source_surface_stable_id: stableId,
    codex_origin_stable_id: stableId,
    codex_streamlined_login: "true",
  });
  const authorizeUrl = `${OAUTH_ISSUER}/oauth/authorize?${authorizeParams.toString()}`;
  const desktopParams = new URLSearchParams({
    authorize_url: authorizeUrl,
    codex_streamlined_login: "true",
    no_universal_links: "1",
  });
  return {
    authUrl: `https://chatgpt.com/codex/desktop-auth?${desktopParams.toString()}`,
    authorizeUrl,
    state,
    codeVerifier,
    redirectUri: OAUTH_REDIRECT_URI,
    tokenEndpoint: `${OAUTH_ISSUER}/oauth/token`,
    clientId: OAUTH_CLIENT_ID,
  };
}

function parseExternalOAuthStart(authUrl) {
  let outer;
  try {
    outer = new URL(authUrl);
  } catch {
    throw new OnboardError("INVALID_CPR_AUTH_URL", "CPR 返回的授权链接格式无效");
  }
  if (
    outer.protocol !== "https:"
    || outer.hostname !== "chatgpt.com"
    || outer.pathname !== "/codex/desktop-auth"
  ) {
    throw new OnboardError("INVALID_CPR_AUTH_URL", "CPR 授权链接不是预期的 Codex Desktop 入口");
  }
  const authorizeRaw = outer.searchParams.get("authorize_url");
  if (!authorizeRaw) {
    throw new OnboardError("INVALID_CPR_AUTH_URL", "CPR 授权链接缺少 authorize_url 参数");
  }
  let inner;
  try {
    inner = new URL(authorizeRaw);
  } catch {
    throw new OnboardError("INVALID_CPR_AUTH_URL", "CPR 授权链接内层 URL 无效");
  }
  if (
    inner.protocol !== "https:"
    || inner.hostname !== "auth.openai.com"
    || inner.pathname !== "/oauth/authorize"
  ) {
    throw new OnboardError("INVALID_CPR_AUTH_URL", "CPR 授权链接内层不是 OpenAI OAuth 授权页");
  }
  const state = inner.searchParams.get("state") || "";
  const redirectUri = inner.searchParams.get("redirect_uri") || "";
  const clientId = inner.searchParams.get("client_id") || "";
  if (!state || !redirectUri || !clientId) {
    throw new OnboardError("INVALID_CPR_AUTH_URL", "CPR 授权链接缺少 state、redirect_uri 或 client_id");
  }
  parseCallbackTarget(redirectUri);
  return {
    authUrl,
    state,
    redirectUri,
    clientId,
    tokenEndpoint: `${inner.origin}/oauth/token`,
    codeVerifier: null,
    external: true,
  };
}

function parseCallbackTarget(redirectUri) {
  const parsed = new URL(redirectUri);
  if (parsed.protocol !== "http:") {
    throw new OnboardError("UNSUPPORTED_REDIRECT_URI", "当前 worker 只支持 http:// 本地回调");
  }
  if (!["localhost", "127.0.0.1", "::1"].includes(parsed.hostname)) {
    throw new OnboardError("UNSUPPORTED_REDIRECT_URI", "当前 worker 只支持 localhost/127.0.0.1 回调");
  }
  return {
    origin: `${parsed.protocol}//${parsed.host}`,
    bindHost: parsed.hostname === "::1" ? "::1" : "127.0.0.1",
    port: Number(parsed.port || 80),
    pathname: parsed.pathname || "/auth/callback",
  };
}

function parseCallbackParams(urlString) {
  try {
    const url = new URL(urlString);
    return {
      code: url.searchParams.get("code") || "",
      state: url.searchParams.get("state") || "",
      error: url.searchParams.get("error") || "",
      errorDescription: url.searchParams.get("error_description") || "",
    };
  } catch {
    return { code: "", state: "", error: "", errorDescription: "" };
  }
}

function startCallbackListener({ redirectUri, state, onCallback, log }) {
  return registerCallbackListener({ redirectUri, state, onCallback, log }).catch((error) => {
    if (error.code === "CALLBACK_PORT_IN_USE") {
      throw new OnboardError("CALLBACK_PORT_IN_USE", error.message);
    }
    throw error;
  });
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = address && typeof address === "object" ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

async function launchFingerprintContext({
  profileDir,
  seed,
  platform,
  brand,
  platformVersion,
  timezone,
  locale,
  proxy,
}) {
  fs.mkdirSync(profileDir, { recursive: true });
  const debugPort = await getFreePort();
  const acceptLanguage = acceptLanguageFor(locale);
  const args = [
    "--fingerprint=" + seed,
    "--fingerprint-platform=" + platform,
    "--fingerprint-brand=" + brand,
    ...(platformVersion ? ["--fingerprint-platform-version=" + platformVersion] : []),
    "--lang=" + locale,
    "--accept-lang=" + acceptLanguage,
    "--timezone=" + timezone,
    "--disable-non-proxied-udp",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-dev-shm-usage",
    "--hide-crash-restore-bubble",
    "--password-store=basic",
    "--remote-debugging-address=127.0.0.1",
    "--remote-debugging-port=" + debugPort,
    "--window-position=0,0",
    "--window-size=1440,900",
  ];
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    args.push("--no-sandbox");
  }
  const context = await chromium.launchPersistentContext(profileDir, {
    executablePath: BROWSER_PATH,
    headless: false,
    viewport: null,
    ignoreDefaultArgs: ["--enable-automation"],
    proxy: toPlaywrightProxy(proxy),
    slowMo: SLOW_MO_MS,
    args,
  });
  context.__debugPort = debugPort;
  return context;
}

async function firstVisible(page, selector) {
  const locator = page.locator(selector);
  const count = await locator.count().catch(() => 0);
  for (let i = 0; i < count; i += 1) {
    const item = locator.nth(i);
    if (await item.isVisible().catch(() => false)) {
      return item;
    }
  }
  return null;
}

async function collectVisibleOtpFields(page) {
  const locator = page.locator(OTP_SELECTORS);
  const count = await locator.count().catch(() => 0);
  const fields = [];
  for (let i = 0; i < count; i += 1) {
    const item = locator.nth(i);
    if (await item.isVisible().catch(() => false)) {
      fields.push(item);
    }
  }
  return fields;
}

async function visibleClickables(page) {
  const locator = page.locator('button, [role="button"], a, input[type="submit"], input[type="button"]');
  const count = await locator.count().catch(() => 0);
  const items = [];
  for (let i = 0; i < count; i += 1) {
    const el = locator.nth(i);
    if (!(await el.isVisible().catch(() => false))) {
      continue;
    }
    const label = normalizeText(
      await el
        .evaluate((node) => {
          if (node.tagName === "INPUT") {
            return node.value || node.getAttribute("aria-label") || "";
          }
          return node.innerText || node.getAttribute("aria-label") || "";
        })
        .catch(() => ""),
    );
    if (label) {
      items.push({ el, label });
    }
  }
  return items;
}

async function clickFirstMatching(page, regexes) {
  const items = await visibleClickables(page);
  for (const regex of regexes) {
    for (const item of items) {
      if (regex.test(item.label)) {
        await item.el.click({ timeout: 7000 });
        return item.label;
      }
    }
  }
  return null;
}

async function clickVisibleSubmit(page) {
  const submitButtons = page.locator('button[type="submit"], input[type="submit"]');
  const count = await submitButtons.count().catch(() => 0);
  for (let i = 0; i < count; i += 1) {
    const button = submitButtons.nth(i);
    if (!(await button.isVisible().catch(() => false))) {
      continue;
    }
    const label = normalizeText(
      await button
        .evaluate((node) => node.value || node.innerText || node.getAttribute("aria-label") || "")
        .catch(() => ""),
    );
    if (/cancel|deny|reject|back|取消|拒绝|返回/i.test(label)) {
      continue;
    }
    await button.click({ timeout: 7000 });
    return true;
  }
  return false;
}

async function pageSnapshot(page) {
  let text = "";
  for (let i = 0; i < 2; i += 1) {
    text = await page.locator("body").innerText({ timeout: 7000 }).catch(() => "");
    if (text && text.trim()) {
      break;
    }
    await sleep(400);
  }
  return {
    url: page.url(),
    text: normalizeText(text),
  };
}

function isOtpRejectedText(text) {
  const lower = String(text || "").toLowerCase();
  return /incorrect code|invalid code|code is incorrect|code has expired|verification code.*(invalid|incorrect)|check the code and try again|验证码不正确|驗證碼不正確|验证码已过期|コードが正しくありません/.test(lower);
}

function isPhoneRejectedText(text) {
  const lower = String(text || "").toLowerCase();
  return /phone number.*(invalid|not supported|not allowed|already|linked|maximum|too many|cannot|voip|virtual|landline|premium)|not a valid phone|invalid phone|try a different (phone )?number|couldn'?t send|unable to send|failed to send|maximum number of accounts|unsupported phone|手机号.*(无效|不支持|已达到|过多)|无法发送验证码/.test(lower);
}

function isSmsOtpChallenge(text, url, state) {
  if (/authenticator app|authentication app|身份验证器|驗證器|認証アプリ/i.test(text)) {
    return false;
  }
  if (state.phoneSubmitted && !state.smsOtpSubmitted) {
    return true;
  }
  if (/add-phone|verify-phone|phone-verification|sms/i.test(url)) {
    return true;
  }
  return /text message|sent via sms|whatsapp|sent.*to \+\d|code.*phone|sms code|短信验证码|手机验证码/i.test(text);
}

function detectKnownError(text, state) {
  const lower = text.toLowerCase();
  if (/incorrect email or password|incorrect password|wrong password|invalid email or password|email or password is incorrect|邮箱或密码不正确|密碼不正確|密码错误|メールアドレスまたはパスワードが正しくありません/.test(lower)) {
    return new OnboardError("INVALID_CREDENTIALS", "邮箱或密码不正确");
  }
  if (/too many (failed )?(login )?attempts|too many requests|try again later|尝试次数过多|嘗試次數過多|試行回数が多すぎます/.test(lower)) {
    return new OnboardError("RATE_LIMITED", "OpenAI 返回尝试次数过多/稍后再试");
  }
  if (/account (has been )?deactivated|your account has been disabled|account_deactivated|账号已停用|帳號已停用|アカウントが無効/.test(lower)) {
    return new OnboardError("ACCOUNT_DEACTIVATED", "账号已停用");
  }
  if (/not available in your country|unsupported_country_region_territory|unsupported country|country, region, or territory not supported|country.*not supported|所在国家.*不可用|不支援的國家|お住まいの国では利用できません/.test(lower)) {
    return new OnboardError("UNSUPPORTED_COUNTRY", "当前出口地区不受支持");
  }
  if (/session (has )?expired|invalid_state|invalid state|会话已失效|工作階段已失效|セッションの有効期限が切れ/.test(lower)) {
    return new OnboardError("SESSION_INVALID", "OAuth 会话已失效，请重新提交任务");
  }
  if (state.otpSubmitted && isOtpRejectedText(text)) {
    return new OnboardError("TOTP_REJECTED", "验证码被拒绝或已过期");
  }
  return null;
}

function looksLikeCloudflare(url, text) {
  const lower = text.toLowerCase();
  return (
    /challenges\.cloudflare\.com|cdn-cgi\/challenge/.test(url)
    || /just a moment|verify you are human|checking your browser|verifying you are human|cloudflare/.test(lower) && /verify|checking|wait/.test(lower)
  );
}

function isConsentUrl(url) {
  return /sign-in-with-chatgpt|\/codex\/consent/i.test(url);
}

function isWorkspaceSelectionPage(url, text) {
  if (/\/workspace|select-workspace|choose-workspace/i.test(url)) {
    return true;
  }
  return /select a workspace|choose a workspace|select an organization|choose an organization|switch workspace|which workspace|选择工作区|選擇工作區|选择组织|ワークスペースを選択/i.test(text);
}

async function collectWorkspaceOptions(page) {
  return page
    .evaluate(() => {
      document.querySelectorAll("[data-fp-ws-idx]").forEach((el) => el.removeAttribute("data-fp-ws-idx"));
      const isVisible = (el) => {
        if (!el || !(el instanceof Element)) return false;
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        return (
          rect.width >= 80 &&
          rect.height >= 28 &&
          style.display !== "none" &&
          style.visibility !== "hidden" &&
          style.opacity !== "0"
        );
      };
      const ignoreRx =
        /^(?:log out|sign out|cancel|back|help|terms|terms of use|privacy|privacy policy|continue|next|confirm|chatgpt|choose a workspace|select a workspace|退出|取消|返回|继续|使用条款|隐私政策)$/i;
      const candidates = [
        ...document.querySelectorAll('button, [role="button"], [role="option"], [role="radio"], a'),
      ].filter(isVisible);
      const results = [];
      const seenLabels = new Set();
      for (const el of candidates) {
        if (el.closest("header, footer, nav")) continue;
        const rawLines = String(el.innerText || el.getAttribute("aria-label") || "")
          .split(/\r?\n/)
          .map((s) => s.replace(/\s+/g, " ").trim())
          .filter(Boolean);
        if (!rawLines.length) continue;
        // Strip leading 1-2 character avatar initial row (e.g. "r\nPersonal account")
        const meaningful =
          rawLines.length >= 2 && rawLines[0].length <= 2 ? rawLines.slice(1) : rawLines;
        const label = meaningful.join(" · ").slice(0, 120);
        if (!label || label.length < 2 || ignoreRx.test(label)) continue;
        if (seenLabels.has(label.toLowerCase())) continue;
        seenLabels.add(label.toLowerCase());
        const idx = results.length;
        el.setAttribute("data-fp-ws-idx", String(idx));
        results.push({ index: idx, label });
      }
      return results;
    })
    .catch(() => []);
}

function isEmailOtpChallenge(text, email = "", passwordlessPending = false) {
  if (/authenticator app|authentication app|身份验证器|驗證器|認証アプリ|two-factor|2-step/i.test(text)) {
    return false;
  }
  if (/check your (email|inbox)|verify your email|email verification code|one[- ]time code|temporary code|we('| ha)ve sent.*(email|inbox|code)|sent a code to|code.*sent to your email|enter the code (we|that) (just )?(sent|emailed)|检查您的收件箱|檢查您的收件匣|验证您的电子邮件|驗證您的電子郵件|一次性验证码|メールを確認|受信箱を確認/i.test(text)) {
    return true;
  }
  if (email && text.toLowerCase().includes(String(email).toLowerCase())) {
    return true;
  }
  return Boolean(passwordlessPending);
}

function looksLikeSignupCompletion(text) {
  return /to create your account|to establish your account|建立你的帐|建立你的帳|アカウントを作成するため|创建你的账户|建立帳戶/i.test(text);
}

async function fillOtpFields(page, fields, code) {
  if (!fields.length) {
    return;
  }
  if (fields.length === 1) {
    await fields[0].click();
    await fields[0].fill("");
    await fields[0].fill(code);
    return;
  }
  for (const field of fields) {
    await field.fill("").catch(() => {});
  }
  await fields[0].click();
  await page.keyboard.type(code, { delay: 110 });
}

async function screenshot(page, jobId, label) {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  const filePath = path.join(SCREENSHOT_DIR, jobId + ".png");
  const tmpPath = `${filePath}.${process.pid}.tmp.png`;
  try {
    await page?.screenshot({ path: tmpPath, fullPage: false });
    if (fs.existsSync(tmpPath)) {
      fs.renameSync(tmpPath, filePath);
    }
  } catch {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
  }
  return filePath;
}

async function probeWebRtc(page) {
  try {
    return await page.evaluate(
      () =>
        new Promise((resolve) => {
          const candidates = new Set();
          let pc;
          const finish = () => {
            try {
              pc?.close();
            } catch {}
            resolve([...candidates]);
          };
          const timer = setTimeout(finish, 2500);
          try {
            pc = new RTCPeerConnection({
              iceServers: [{ urls: "stun:stun.l.google.com:19302" }],
            });
            pc.createDataChannel("probe");
            pc.onicecandidate = (event) => {
              const text = event.candidate?.candidate || "";
              if (!text) {
                return;
              }
              const ips = text.match(
                /(?:\d{1,3}\.){3}\d{1,3}|[a-f0-9]{1,4}(?::[a-f0-9]{0,4}){2,7}/gi,
              );
              for (const ip of ips || []) {
                if (!ip.endsWith(".local")) {
                  candidates.add(ip);
                }
              }
            };
            pc.createOffer()
              .then((offer) => pc.setLocalDescription(offer))
              .catch(() => {
                clearTimeout(timer);
                finish();
              });
          } catch {
            clearTimeout(timer);
            finish();
          }
        }),
    );
  } catch {
    return [];
  }
}

function isPublicIp(ip) {
  return !(
    ip === "0.0.0.0"
    || ip.startsWith("10.")
    || ip.startsWith("127.")
    || ip.startsWith("169.254.")
    || ip.startsWith("192.168.")
    || /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)
    || /^f[cd]/i.test(ip)
    || /^fe80:/i.test(ip)
  );
}

async function runOnboarding(job, secrets, hooks, testHooks = {}) {
  const jobId = job.id;
  const log = (message, level = "info") => hooks.log(message, level);
  const setStep = (step) => hooks.setStep(step);
  const checkCancel = () => {
    if (hooks.isCancelRequested?.()) {
      throw new OnboardError("CANCELLED", "任务已取消");
    }
  };
  const start = secrets.externalAuthorizationUrl
    ? parseExternalOAuthStart(secrets.externalAuthorizationUrl)
    : buildOAuthStart();
  let callbackInfo = null;
  let callbackServer = null;
  let context = null;
  let socksBridge = null;
  let relayChain = null;
  let browserProxy = secrets.proxy || null;
  let activePage = null;
  let progressAt = Date.now();
  let lastCloudflareLogAt = 0;
  let lastRuntimeErrorLogAt = 0;
  let lastLiveShotAt = 0;
  let mailWatcher = null;
  if (secrets.mailUrl || secrets.mailImapUrl || secrets.mailPassword) {
    let imapConfig = null;
    if (secrets.mailImapUrl || secrets.mailPassword) {
      try {
        imapConfig = resolveImapConfig({
          email: secrets.email,
          mailImapUrl: secrets.mailImapUrl || null,
          mailPassword: secrets.mailPassword || null,
          customMapText: secrets.imapDomainMap || "",
        });
      } catch (err) {
        log(`IMAP 配置解析失败（将回退人工输入）：${err.message}`, "warn");
      }
    }
    mailWatcher = new MailCodeWatcher({
      url: secrets.mailUrl || null,
      imap: imapConfig,
      log,
      checkCancel,
      pollIntervalMs: 2500,
    });
  }

  async function captureLiveShot(label, force = false) {
    if (!activePage || activePage.isClosed()) {
      return;
    }
    const now = Date.now();
    if (!force && now - lastLiveShotAt < 7000) {
      return;
    }
    lastLiveShotAt = now;
    await screenshot(activePage, jobId, label);
    hooks.notifyScreenshot?.();
  }

  const oauthMeta = {
    redirectUri: start.redirectUri,
    tokenEndpoint: start.tokenEndpoint,
    clientId: start.clientId,
    state: start.state,
    external: Boolean(start.external),
    managedByCpr: Boolean(start.external),
  };
  if (start.codeVerifier) {
    oauthMeta.codeVerifier = start.codeVerifier;
  }
  if (!start.external) {
    oauthMeta.scope = OAUTH_SCOPE;
  }
  hooks.setOAuthMeta(oauthMeta);

  try {
    setStep(secrets.phase2 ? "phase2_launch" : "launching");
    if (!fs.existsSync(BROWSER_PATH)) {
      throw new OnboardError("BROWSER_NOT_FOUND", `Fingerprint Chromium 不存在: ${BROWSER_PATH}`);
    }
    if (secrets.relayUri) {
      relayChain = await startSingBoxChain({
        relayUri: secrets.relayUri,
        landingProxy: secrets.proxy || null,
        log: (message) => log(message, "warn"),
      });
      browserProxy = {
        protocol: "http",
        host: "127.0.0.1",
        port: relayChain.port,
        server: relayChain.server,
        username: undefined,
        password: undefined,
        hasAuth: false,
      };
      const relayLabel = `${String(relayChain.relay?.protocol || "").toUpperCase()} (${relayChain.relay?.name || relayChain.relay?.host})`;
      log(
        secrets.proxy
          ? `链式代理已就绪：127.0.0.1:${relayChain.port} -> 前置 ${relayLabel} -> 落地 ${secrets.proxy.server}`
          : `前置代理已就绪：127.0.0.1:${relayChain.port} -> ${relayLabel}`,
      );
    } else if (secrets.proxy?.protocol === "socks5" && secrets.proxy.hasAuth) {
      socksBridge = await startSocks5Bridge({
        proxy: secrets.proxy,
        log: (message) => log(message, "warn"),
      });
      browserProxy = {
        protocol: "http",
        host: "127.0.0.1",
        port: socksBridge.port,
        server: `http://127.0.0.1:${socksBridge.port}`,
        username: undefined,
        password: undefined,
        hasAuth: false,
      };
      log(
        `SOCKS5 认证通过本地桥接：127.0.0.1:${socksBridge.port} -> ${secrets.proxy.server}`,
      );
    } else if (secrets.proxy?.protocol === "socks5") {
      log(`无认证 SOCKS5 代理直连浏览器：${secrets.proxy.server}`);
    }
    callbackServer = await startCallbackListener({
      redirectUri: start.redirectUri,
      state: start.state,
      onCallback: (info) => {
        if (!callbackInfo) {
          callbackInfo = info;
          hooks.setCallback(info);
        }
      },
      log,
    });
    const callbackTarget = parseCallbackTarget(start.redirectUri);
    log(`OAuth 回调监听已启动：${callbackTarget.bindHost}:${callbackTarget.port}`);

    const explicitTimezone = secrets.timezone
      ? normalizeTimezone(secrets.timezone)
      : null;
    const explicitLocale = secrets.locale
      ? normalizeLocale(secrets.locale)
      : null;
    const existingTimezone = secrets.profileMeta?.timezone
      ? normalizeTimezone(secrets.profileMeta.timezone)
      : null;
    const existingLocale = secrets.profileMeta?.locale
      ? normalizeLocale(secrets.profileMeta.locale)
      : null;
    let desiredTimezone = explicitTimezone || existingTimezone;
    let desiredLocale = explicitLocale || existingLocale;

    const profileDir = path.join(DATA_DIR, "profiles", job.profile.id);
    const defaultLocale = secrets.defaultLocale ? normalizeLocale(secrets.defaultLocale) : "en-US";
    let launchTimezone = desiredTimezone || "UTC";
    let launchLocale = desiredLocale || defaultLocale;
    log(
      `启动浏览器：profile=${job.profile.id} seed=${job.fingerprint.seed} `
      + `platform=${job.fingerprint.platform} brand=${job.fingerprint.brand} `
      + `proxy=${job.proxy?.server || "direct"}`,
    );
    context = await launchFingerprintContext({
      profileDir,
      seed: job.fingerprint.seed,
      platform: job.fingerprint.platform,
      brand: job.fingerprint.brand,
      platformVersion: job.fingerprint.platformVersion || null,
      timezone: launchTimezone,
      locale: launchLocale,
      proxy: browserProxy,
    });
    hooks.setContext(context);
    context.on("page", (page) => {
      activePage = page;
    });
    activePage = context.pages()[0] || (await context.newPage());

    if (!secrets.phase2) {
      setStep("geo");
    }
    log("通过浏览器实际出口探测代理地区");
    const geo = await detectGeoViaBrowser(context, (message) => log(message, "warn"));
    const geoTimezone = geo.timezone ? normalizeTimezone(geo.timezone) : desiredTimezone || "UTC";
    if (existingTimezone && geo.timezone && normalizeTimezone(geo.timezone) !== existingTimezone) {
      throw new OnboardError(
        "PROXY_GEO_MISMATCH",
        `复用 profile 时代理地区时区发生变化：原 ${existingTimezone}，现 ${geo.timezone}`,
      );
    }
    const finalTimezone = desiredTimezone || geoTimezone;
    // Keep the OpenAI UI in the configured default locale (en-US by default)
    // so the deterministic DOM state machine is not at the mercy of proxy translations.
    const finalLocale = desiredLocale || defaultLocale;
    log(
      `出口信息：ip=${geo.ip} country=${geo.countryCode || "?"} `
      + `timezone=${geo.timezone || "?"} source=${geo.source}`,
    );
    hooks.setFingerprint({
      exitIp: geo.ip,
      countryCode: geo.countryCode || "",
      timezone: finalTimezone,
      locale: finalLocale,
    });

    if (finalTimezone !== launchTimezone || finalLocale !== launchLocale) {
      log(
        `按代理地区重启浏览器：timezone=${finalTimezone} locale=${finalLocale}`,
      );
      await context.close().catch(() => {});
      context = null;
      activePage = null;
      launchTimezone = finalTimezone;
      launchLocale = finalLocale;
      context = await launchFingerprintContext({
        profileDir,
        seed: job.fingerprint.seed,
        platform: job.fingerprint.platform,
        brand: job.fingerprint.brand,
        platformVersion: job.fingerprint.platformVersion || null,
        timezone: finalTimezone,
        locale: finalLocale,
        proxy: browserProxy,
      });
      hooks.setContext(context);
      context.on("page", (page) => {
        activePage = page;
      });
      activePage = context.pages()[0] || (await context.newPage());
    }

    // Geo detection opens and closes its own probe page, which may have been
    // recorded as activePage by the context "page" listener. Always pick a
    // live page before running the final preflight.
    if (!activePage || activePage.isClosed()) {
      activePage = context.pages().find((page) => !page.isClosed()) || (await context.newPage());
    }

    await activePage.goto("about:blank").catch(() => {});
    const preflight = await activePage.evaluate(() => ({
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      language: navigator.language,
      languages: [...navigator.languages],
      webdriver: navigator.webdriver,
      userAgent: navigator.userAgent,
      platform: navigator.platform,
    }));
    if (preflight.timezone !== finalTimezone) {
      throw new OnboardError(
        "PREFLIGHT_TIMEZONE_MISMATCH",
        `浏览器时区 ${preflight.timezone} 与预期 ${finalTimezone} 不一致`,
      );
    }
    if (String(preflight.language).toLowerCase() !== finalLocale.toLowerCase()) {
      throw new OnboardError(
        "PREFLIGHT_LOCALE_MISMATCH",
        `浏览器语言 ${preflight.language} 与预期 ${finalLocale} 不一致`,
      );
    }
    if (preflight.webdriver !== false) {
      throw new OnboardError("PREFLIGHT_WEBDRIVER", "navigator.webdriver 不是 false");
    }
    const expectedUaToken =
      job.fingerprint.platform === "windows"
        ? "Windows NT"
        : job.fingerprint.platform === "macos"
          ? "Macintosh"
          : "X11";
    if (!preflight.userAgent.includes(expectedUaToken)) {
      throw new OnboardError(
        "PREFLIGHT_UA_MISMATCH",
        `UA 平台标识与 fingerprint-platform=${job.fingerprint.platform} 不一致`,
      );
    }
    const webrtcIps = await probeWebRtc(activePage);
    const suspicious = webrtcIps.filter((ip) => isPublicIp(ip) && ip !== geo.ip);
    if (suspicious.length > 0) {
      log(`WebRTC 探测到非代理公网候选地址：${suspicious.join(", ")}（请人工复核）`, "warn");
    } else {
      log("WebRTC 探测未发现非代理公网候选地址");
    }
    hooks.setFingerprint({
      timezone: finalTimezone,
      locale: finalLocale,
      userAgent: preflight.userAgent,
      languages: preflight.languages,
      webdriver: preflight.webdriver,
      webrtcIps,
    });
    log(
      `指纹预检通过：timezone=${preflight.timezone} locale=${preflight.language} `
      + `webdriver=${preflight.webdriver}`,
    );

    if (typeof testHooks.installRoutes === "function") {
      await testHooks.installRoutes(context, { oauth: start, job });
      log("测试路由已安装");
    }

    if (mailWatcher?.configured) {
      await mailWatcher.primeBaseline();
    }

    setStep("login");
    log("打开 Codex OAuth 授权入口");
    progressAt = Date.now();
    try {
      await activePage.goto(start.authUrl, {
        waitUntil: "domcontentloaded",
        timeout: 60000,
      });
    } catch (error) {
      log(`授权入口导航提示：${error.message.slice(0, 160)}`, "warn");
    }
    await activePage.waitForTimeout(1200);
    await captureLiveShot("login-entry", true);

    const hasPassword = Boolean(secrets.password);
    const state = {
      emailSubmitted: false,
      passwordSubmitted: false,
      passwordLinkClicked: false,
      oneTimeCodeLinkClicked: false,
      authenticatorLinkClicked: false,
      otpSubmitted: false,
      emailOtpSubmitted: false,
      totpSubmitted: false,
      smsOtpSubmitted: false,
      phoneSubmitted: false,
      phoneSubmittedAt: 0,
      phoneRetries: 0,
      lastPhoneError: null,
      lastOtpKind: null,
      lastOtpSubmittedAt: 0,
      otpRetries: 0,
      lastOtpError: null,
      usedPresetTwoFactor: false,
      usedPresetEmailOtp: false,
      workspaceSelectedAt: 0,
      consentClickedAt: 0,
    };
    let lastStep = "";
    let lastEmptyBodyLogAt = 0;
    const jobTimeoutMs = Number(secrets.jobTimeoutMs || JOB_TIMEOUT_MS);
    let deadline = Date.now() + jobTimeoutMs;
    let lastPasswordAttemptAt = 0;
    let lastEmailAttemptAt = Date.now();
    let passwordPageSeenAt = 0;

    while (Date.now() < deadline) {
      checkCancel();
      if (callbackInfo) {
        break;
      }
      if (!activePage || activePage.isClosed()) {
        const pages = context.pages().filter((page) => !page.isClosed());
        activePage = pages[pages.length - 1] || null;
        if (!activePage) {
          await sleep(500);
          continue;
        }
      }

      let snap;
      try {
        snap = await pageSnapshot(activePage);
      } catch (error) {
        if (Date.now() - lastRuntimeErrorLogAt > 5000) {
          lastRuntimeErrorLogAt = Date.now();
          log(`读取页面状态失败：${String(error.message || error).slice(0, 120)}`, "warn");
        }
        await sleep(500);
        continue;
      }
      const { url, text } = snap;
      const lower = text.toLowerCase();
      const callbackFromUrl = /localhost:\d+\/auth\/callback|\/auth\/callback\?/.test(url)
        ? parseCallbackParams(url)
        : null;
      if (callbackFromUrl?.code && callbackFromUrl.state) {
        if (!callbackInfo) {
          callbackInfo = {
            url,
            code: callbackFromUrl.code,
            state: callbackFromUrl.state,
            error: "",
            errorDescription: "",
          };
          hooks.setCallback(callbackInfo);
        }
        break;
      }

      if (
        state.otpSubmitted
        && isOtpRejectedText(text)
        && Date.now() - state.lastOtpSubmittedAt > 1200
        && typeof hooks.waitForManualInput === "function"
        && state.otpRetries < 3
      ) {
        state.otpRetries += 1;
        state.lastOtpError =
          state.lastOtpKind === "email_otp"
            ? "邮箱验证码不正确或已过期，请重新输入"
            : state.lastOtpKind === "sms_otp"
              ? "手机短信验证码不正确或已过期，请重新输入"
              : "2FA 验证码不正确或已过期，请重新输入最新 6 位码";
        state.otpSubmitted = false;
        if (state.lastOtpKind === "email_otp") {
          state.emailOtpSubmitted = false;
        } else if (state.lastOtpKind === "sms_otp") {
          state.smsOtpSubmitted = false;
        } else {
          state.totpSubmitted = false;
        }
        progressAt = Date.now();
        log(`${state.lastOtpError}（第 ${state.otpRetries}/3 次重试）`, "warn");
      }

      const knownError = detectKnownError(text, state);
      if (knownError) {
        throw knownError;
      }
      if (looksLikeCloudflare(url, text)) {
        await captureLiveShot("cloudflare", false);
        if (Date.now() - lastCloudflareLogAt > 10000) {
          lastCloudflareLogAt = Date.now();
          log("等待 Cloudflare 人机验证通过");
        }
        if (Date.now() - progressAt > INACTIVITY_TIMEOUT_MS) {
          throw new OnboardError("CLOUDFLARE_TIMEOUT", "Cloudflare 验证长时间未通过", { url });
        }
        await sleep(1000);
        continue;
      }

      if (!text && Date.now() - lastEmptyBodyLogAt > 10000) {
        lastEmptyBodyLogAt = Date.now();
        log("页面正文为空，等待页面完成加载");
      }

      if (looksLikeSignupCompletion(text)) {
        throw new OnboardError(
          "SIGNUP_REQUIRED",
          "当前邮箱进入新建账号的邮箱验证流程，不是已有账号登录",
          { url },
        );
      }

      const emailInput = await firstVisible(activePage, EMAIL_SELECTORS);
      if (emailInput && !state.emailSubmitted) {
        if (lastStep !== "email") {
          lastStep = "email";
          setStep("email");
          log("填写邮箱地址");
          await captureLiveShot("email", true);
        }
        await emailInput.click();
        await emailInput.fill(secrets.email);
        await activePage.waitForTimeout(200);
        const intentButton = await firstVisible(
          activePage,
          'button[name="intent"][value="email"]',
        );
        if (intentButton) {
          await intentButton.click({ timeout: 7000 });
        } else {
          const clicked = await clickFirstMatching(activePage, [
            /^continue$/i,
            /^next$/i,
            /^log in$/i,
          ]);
          if (!clicked) {
            await activePage.keyboard.press("Enter").catch(() => {});
          }
        }
        state.emailSubmitted = true;
        lastEmailAttemptAt = Date.now();
        progressAt = Date.now();
        log("邮箱已提交，等待密码或下一步");
        await activePage.waitForTimeout(1800);
        continue;
      }
      if (
        emailInput
        && state.emailSubmitted
        && !state.passwordSubmitted
        && Date.now() - lastEmailAttemptAt > 12000
      ) {
        // SPA may ignore a click that happened before hydration; retry once
        // if the email field is still on screen with no error message.
        const intentButton = await firstVisible(
          activePage,
          'button[name="intent"][value="email"]',
        );
        if (intentButton) {
          await intentButton.click({ timeout: 7000 }).catch(() => {});
          lastEmailAttemptAt = Date.now();
          await activePage.waitForTimeout(1500);
          continue;
        }
      }

      const passwordInput = await firstVisible(activePage, PASSWORD_SELECTORS);
      if (
        hasPassword
        && !passwordInput
        && state.emailSubmitted
        && !state.passwordSubmitted
        && !state.passwordLinkClicked
      ) {
        const clicked = await clickFirstMatching(activePage, [
          /^log in with (a )?password( instead)?$/i,
          /^use (a )?password( instead)?$/i,
          /^continue with password$/i,
          /^sign in with password$/i,
        ]);
        if (clicked) {
          state.passwordLinkClicked = true;
          progressAt = Date.now();
          log("切换到密码登录方式");
          await activePage.waitForTimeout(1200);
          continue;
        }
      }

      if (!hasPassword && passwordInput && state.emailSubmitted) {
        if (!passwordPageSeenAt) {
          passwordPageSeenAt = Date.now();
        }
        if (!state.oneTimeCodeLinkClicked) {
          const clicked = await clickFirstMatching(activePage, [
            /log in with (a )?one[- ]time code/i,
            /sign in with (a )?one[- ]time code/i,
            /use (a )?one[- ]time code/i,
            /email (a )?(one[- ]time )?code/i,
            /send (a )?(login |verification |one[- ]time )?code/i,
            /continue with (a )?one[- ]time code/i,
            /one[- ]time code/i,
            /使用一次性验证码|发送验证码|邮箱验证码|透過一次性驗證碼/i,
          ]);
          if (clicked) {
            state.oneTimeCodeLinkClicked = true;
            progressAt = Date.now();
            log(`无密码模式：已切换为邮箱验证码登录（${clicked}）`);
            await activePage.waitForTimeout(1800);
            continue;
          }
        }
        if (Date.now() - passwordPageSeenAt > 15000) {
          throw new OnboardError(
            "PASSWORD_REQUIRED",
            "该账号登录页要求输入密码，且未找到邮箱一次性验证码入口；请填写密码后重试",
            { url },
          );
        }
      }

      if (hasPassword && passwordInput && state.emailSubmitted && !state.passwordSubmitted) {
        if (lastStep !== "password") {
          lastStep = "password";
          setStep("password");
          log("填写密码");
          await captureLiveShot("password", true);
        }
        await passwordInput.click();
        await passwordInput.fill(secrets.password);
        await activePage.waitForTimeout(200);
        const clicked = await clickFirstMatching(activePage, [
          /^continue$/i,
          /^log in$/i,
          /^sign in$/i,
          /^next$/i,
        ]);
        if (!clicked && !(await clickVisibleSubmit(activePage))) {
          await activePage.keyboard.press("Enter").catch(() => {});
        }
        state.passwordSubmitted = true;
        lastPasswordAttemptAt = Date.now();
        progressAt = Date.now();
        log("密码已提交，等待 2FA 或授权确认");
        await activePage.waitForTimeout(2000);
        continue;
      }
      if (
        hasPassword
        && passwordInput
        && state.passwordSubmitted
        && Date.now() - lastPasswordAttemptAt > 12000
      ) {
        const clicked = await clickFirstMatching(activePage, [
          /^continue$/i,
          /^log in$/i,
          /^sign in$/i,
        ]);
        if (clicked) {
          lastPasswordAttemptAt = Date.now();
          await activePage.waitForTimeout(1500);
          continue;
        }
      }

      const readyForOtp =
        state.passwordSubmitted
        || (!hasPassword && state.emailSubmitted)
        || state.phoneSubmitted;

      const otpFields = await collectVisibleOtpFields(activePage);
      const phoneInput = await firstVisible(
        activePage,
        'input[type="tel"]:not([maxlength="1"])',
      );
      if (phoneInput && otpFields.length === 0) {
        if (
          state.phoneSubmitted
          && isPhoneRejectedText(text)
          && Date.now() - state.phoneSubmittedAt > 1500
        ) {
          if (typeof hooks.waitForManualInput === "function" && state.phoneRetries < 5) {
            state.phoneRetries += 1;
            state.phoneSubmitted = false;
            state.lastPhoneError = `OpenAI 拒绝了刚才的手机号，请更换其他号码重试（页面提示：${text.slice(0, 140)}）`;
            progressAt = Date.now();
            log(`手机号被拒绝，准备换号重试（第 ${state.phoneRetries}/5 次）`, "warn");
          } else {
            throw new OnboardError("PHONE_REJECTED", "手机号多次被 OpenAI 拒绝，请换号重试", { url });
          }
        }
        if (!state.phoneSubmitted) {
          if (typeof hooks.waitForManualInput !== "function") {
            throw new OnboardError("PHONE_REQUIRED", "登录流程要求填写手机号", { url });
          }
          setStep("2fa");
          await captureLiveShot("phone-required", true);
          const waitStart = Date.now();
          const phoneRes = await hooks.waitForManualInput({
            kind: "phone_number",
            title: "请输入要绑定的手机号",
            prompt: "OpenAI 要求验证手机号，请输入带国家区号的完整国际号码（例如 +14155550123、+8613800138000）。",
            error: state.lastPhoneError,
          });
          const waitedMs = Date.now() - waitStart;
          deadline += waitedMs;
          progressAt = Date.now();
          checkCancel();

          const phoneValue = typeof phoneRes === "string" ? phoneRes : String(phoneRes?.phone || "");
          const channel = typeof phoneRes === "object" && phoneRes?.channel === "whatsapp" ? "whatsapp" : "sms";

          const currentPhoneInput = await firstVisible(
            activePage,
            'input[type="tel"]:not([maxlength="1"])',
          );
          if (!currentPhoneInput) {
            throw new OnboardError("PHONE_INPUT_LOST", "手机号输入框已消失，请重试", { url });
          }
          await currentPhoneInput.click();
          await activePage.keyboard.press("Control+A").catch(() => {});
          await activePage.keyboard.press("Meta+A").catch(() => {});
          await activePage.keyboard.press("Backspace").catch(() => {});
          await currentPhoneInput.fill("").catch(() => {});
          await activePage.keyboard.type(phoneValue, { delay: 35 });
          await activePage.waitForTimeout(400);

          const enteredVal = (await currentPhoneInput.inputValue().catch(() => "")).replace(/[\s\-().]+/g, "");
          if (!enteredVal.endsWith(phoneValue.slice(-6))) {
            await currentPhoneInput.fill(phoneValue).catch(() => {});
            await activePage.waitForTimeout(300);
          }

          if (channel === "whatsapp") {
            await clickFirstMatching(activePage, [/^whatsapp$/i, /whatsapp/i]).catch(() => {});
            await activePage.waitForTimeout(250);
          } else {
            await clickFirstMatching(activePage, [/^text message$/i, /^sms$/i]).catch(() => {});
            await activePage.waitForTimeout(250);
          }

          const clicked = await clickFirstMatching(activePage, [
            /^continue$/i,
            /^send code$/i,
            /^verify$/i,
            /^next$/i,
          ]);
          if (!clicked && !(await clickVisibleSubmit(activePage))) {
            await activePage.keyboard.press("Enter").catch(() => {});
          }
          state.phoneSubmitted = true;
          state.phoneSubmittedAt = Date.now();
          state.lastPhoneError = null;
          progressAt = Date.now();
          log("手机号已提交，等待跳转手机验证码输入页");
          await activePage.waitForTimeout(2200);
          continue;
        }
      }

      if (
        readyForOtp
        && !state.totpSubmitted
        && !state.authenticatorLinkClicked
        && (hasPassword || state.emailOtpSubmitted)
        && !(state.phoneSubmitted && !state.smsOtpSubmitted)
      ) {
        const clicked = await clickFirstMatching(activePage, [
          /^use (an? )?authenticator app$/i,
          /^enter (a )?code from (your )?authenticator app$/i,
          /^authenticator app$/i,
          /^use (an? )?authentication app$/i,
        ]);
        if (clicked) {
          state.authenticatorLinkClicked = true;
          progressAt = Date.now();
          log("切换到验证器 App 2FA");
          await activePage.waitForTimeout(1200);
          continue;
        }
      }

      if (readyForOtp && otpFields.length > 0) {
        if (text.length < 40) {
          if (Date.now() - lastEmptyBodyLogAt > 5000) {
            lastEmptyBodyLogAt = Date.now();
            log("验证码表单已出现但正文尚未渲染，等待页面文案完成加载");
          }
          await sleep(700);
          continue;
        }
        const smsChallenge = isSmsOtpChallenge(text, url, state);
        const emailChallenge =
          !smsChallenge
          && isEmailOtpChallenge(
            text,
            secrets.email,
            !hasPassword && !state.emailOtpSubmitted,
          );
        const alreadySubmittedThisKind = smsChallenge
          ? state.smsOtpSubmitted
          : emailChallenge
            ? state.emailOtpSubmitted
            : state.totpSubmitted;

        if (!alreadySubmittedThisKind) {
          setStep("2fa");
          let code;
          if (smsChallenge) {
            if (typeof hooks.waitForManualInput === "function") {
              await captureLiveShot("waiting-sms-otp", true);
              const waitStart = Date.now();
              code = await hooks.waitForManualInput({
                kind: "sms_otp",
                title: "请输入手机短信验证码",
                prompt: "OpenAI 已向你提交的手机号发送验证码，请填入收到的 6 位数字。",
                error: state.lastOtpError,
              });
              const waitedMs = Date.now() - waitStart;
              deadline += waitedMs;
              progressAt = Date.now();
            } else {
              throw new OnboardError("SMS_OTP_REQUIRED", "登录需要手机短信验证码");
            }
          } else if (emailChallenge) {
            if (secrets.emailOtp && !state.usedPresetEmailOtp) {
              code = String(secrets.emailOtp).replace(/\s+/g, "");
              state.usedPresetEmailOtp = true;
              log("填写预设的邮箱验证码");
            } else if (mailWatcher?.configured && !state.autoMailExhausted) {
              log(`正在通过${mailWatcher.modeLabel}自动获取邮箱验证码…`);
              try {
                const autoCode = await mailWatcher.waitForCode({
                  timeoutMs: Math.min(75000, Math.max(15000, deadline - Date.now())),
                });
                if (autoCode && /^\d{4,10}$/.test(autoCode)) {
                  code = autoCode;
                  log(`已从${mailWatcher.modeLabel}自动获取邮箱验证码（${code.length} 位）`, "success");
                }
              } catch (err) {
                if (err.code === "CANCELLED") throw err;
                log(`自动取码失败，转为人工输入：${String(err.message || err).slice(0, 140)}`, "warn");
              }
              if (!code) {
                state.autoMailExhausted = true;
              }
            }
            if (!code) {
              if (typeof hooks.waitForManualInput === "function") {
                await captureLiveShot("waiting-email-otp", true);
                const waitStart = Date.now();
                code = await hooks.waitForManualInput({
                  kind: "email_otp",
                  title: "请输入邮箱验证码",
                  prompt: `OpenAI 已向 ${secrets.email} 发送一次性验证码，请查收邮件并输入。`,
                  error: state.lastOtpError,
                });
                const waitedMs = Date.now() - waitStart;
                deadline += waitedMs;
                progressAt = Date.now();
              } else {
                throw new OnboardError(
                  "EMAIL_OTP_REQUIRED",
                  "该账号当前要求邮箱验证码；请提供 emailOtp 或在页面手动输入",
                );
              }
            }
          } else if (secrets.twoFactorCode && !state.usedPresetTwoFactor && !state.lastOtpError) {
            code = String(secrets.twoFactorCode).replace(/\s+/g, "");
            state.usedPresetTwoFactor = true;
            log("填写用户提供的 2FA 验证码");
          } else if (secrets.totpSecret && state.otpRetries === 0) {
            const period = secrets.totpPeriod || 30;
            const remaining = totpRemainingSeconds({ period });
            if (remaining < 8) {
              log(`等待新的 TOTP 时间窗（${remaining + 2} 秒）`);
              await sleep((remaining + 2) * 1000);
            }
            code = generateTotp(secrets.totpSecret, {
              digits: secrets.totpDigits || 6,
              period,
            });
            log("已自动生成并填写 2FA 验证码");
          } else if (typeof hooks.waitForManualInput === "function") {
            await captureLiveShot("waiting-totp", true);
            const waitStart = Date.now();
            code = await hooks.waitForManualInput({
              kind: "totp",
              title: "请输入 2FA 验证码",
              prompt: "请打开 Google Authenticator（或验证器 App），输入当前 6 位验证码。",
              error: state.lastOtpError,
            });
            const waitedMs = Date.now() - waitStart;
            deadline += waitedMs;
            progressAt = Date.now();
          } else {
            throw new OnboardError(
              "TOTP_REQUIRED",
              "登录需要 2FA，请提供 totpSecret / twoFactorCode 或在页面手动输入",
            );
          }
          if (!/^\d{4,10}$/.test(code)) {
            throw new OnboardError("INVALID_2FA_INPUT", "验证码必须是 4-10 位数字");
          }
          checkCancel();
          const currentFields = await collectVisibleOtpFields(activePage);
          await fillOtpFields(activePage, currentFields, code);
          await activePage.waitForTimeout(800);
          const stillVisible = await collectVisibleOtpFields(activePage);
          if (stillVisible.length > 0) {
            const clicked = await clickFirstMatching(activePage, [
              /^continue$/i,
              /^verify$/i,
              /^submit$/i,
              /^log in$/i,
              /^next$/i,
            ]);
            if (!clicked && !(await clickVisibleSubmit(activePage))) {
              await activePage.keyboard.press("Enter").catch(() => {});
            }
          }
          state.otpSubmitted = true;
          state.lastOtpKind = smsChallenge ? "sms_otp" : emailChallenge ? "email_otp" : "totp";
          state.lastOtpSubmittedAt = Date.now();
          state.lastOtpError = null;
          if (smsChallenge) {
            state.smsOtpSubmitted = true;
            log("手机短信验证码已提交");
          } else if (emailChallenge) {
            state.emailOtpSubmitted = true;
            log("邮箱验证码已提交");
          } else {
            state.totpSubmitted = true;
            log("2FA 验证码已提交");
          }
          progressAt = Date.now();
          await activePage.waitForTimeout(2200);
          continue;
        }
      }

      const consentButtons = (await visibleClickables(activePage)).map((item) => item.label);
      if (
        !emailInput
        && !passwordInput
        && otpFields.length === 0
        && isWorkspaceSelectionPage(url, text)
        && (!state.workspaceSelectedAt || Date.now() - state.workspaceSelectedAt > 8000)
      ) {
        setStep("consent");
        await captureLiveShot("workspace", true);
        let picked = null;
        const wsOptions = await collectWorkspaceOptions(activePage);
        if (typeof hooks.waitForManualInput === "function" && wsOptions.length > 0) {
          const waitStart = Date.now();
          const chosen = await hooks.waitForManualInput({
            kind: "workspace",
            title: "请选择要导入 CPR 的工作区",
            prompt: "检测到该账号包含多个工作区，请点击选择本次要授权并推送至 CPR 的工作区：",
            options: wsOptions,
          });
          const waitedMs = Date.now() - waitStart;
          deadline += waitedMs;
          progressAt = Date.now();
          checkCancel();

          const chosenIndex =
            typeof chosen === "object" && chosen !== null && Number.isInteger(Number(chosen.index))
              ? Number(chosen.index)
              : null;
          const chosenLabel =
            typeof chosen === "string"
              ? chosen
              : String(chosen?.label || chosen?.choice || "").trim();

          if (chosenIndex !== null) {
            const target = activePage.locator(`[data-fp-ws-idx="${chosenIndex}"]`).first();
            if (await target.isVisible().catch(() => false)) {
              await target.click({ timeout: 7000 }).catch(() => {});
              picked = chosenLabel || wsOptions.find((o) => o.index === chosenIndex)?.label || `选项 #${chosenIndex + 1}`;
            }
          }
          if (!picked && chosenLabel) {
            const freshOptions = await collectWorkspaceOptions(activePage);
            const matched =
              freshOptions.find((o) => o.label.toLowerCase() === chosenLabel.toLowerCase()) ||
              freshOptions.find((o) => o.label.toLowerCase().includes(chosenLabel.toLowerCase()));
            if (matched) {
              await activePage.locator(`[data-fp-ws-idx="${matched.index}"]`).first().click({ timeout: 7000 }).catch(() => {});
              picked = matched.label;
            } else {
              const escaped = chosenLabel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
              picked = await clickFirstMatching(activePage, [new RegExp(escaped, "i")]);
            }
          }
        } else {
          picked = await clickFirstMatching(activePage, [
            /personal account/i,
            /^personal$/i,
            /个人账|個人帳|个人工作区/i,
          ]);
          if (!picked) {
            const items = await visibleClickables(activePage);
            const candidate = items.find(
              (item) =>
                item.label.length >= 2
                && !/^(log out|sign out|cancel|back|help|terms|terms of use|privacy|privacy policy|continue|next|退出|取消|返回|继续)$/i.test(item.label),
            );
            if (candidate) {
              await candidate.el.click({ timeout: 7000 }).catch(() => {});
              picked = candidate.label;
            }
          }
        }
        if (picked) {
          await activePage.waitForTimeout(600);
          await clickFirstMatching(activePage, [/^continue$/i, /^confirm$/i, /^next$/i, /^继续$/]).catch(() => {});
          state.workspaceSelectedAt = Date.now();
          progressAt = Date.now();
          log(`已选择工作区（${picked}）`);
          await activePage.waitForTimeout(1600);
          continue;
        }
      }

      const consentActive =
        isConsentUrl(url)
        || (
          url.includes("auth.openai.com")
          && consentButtons.some((label) => /^(allow|authorize|approve|accept)$/i.test(label))
        );
      if (
        consentActive
        && (!state.consentClickedAt || Date.now() - state.consentClickedAt > 8000)
      ) {
        setStep("consent");
        await captureLiveShot("consent", true);
        const checkboxes = activePage.locator('input[type="checkbox"]');
        const checkboxCount = await checkboxes.count().catch(() => 0);
        for (let i = 0; i < checkboxCount; i += 1) {
          const box = checkboxes.nth(i);
          if (
            (await box.isVisible().catch(() => false))
            && !(await box.isChecked().catch(() => true))
          ) {
            await box.check({ timeout: 3000 }).catch(() => {});
          }
        }
        const clicked = await clickFirstMatching(activePage, [
          /^allow$/i,
          /^authorize$/i,
          /^approve$/i,
          /^accept$/i,
          /^allow all$/i,
          /^yes,? allow$/i,
          /^continue$/i,
          /^confirm$/i,
        ]);
        const confirmed = clicked || (await clickVisibleSubmit(activePage));
        if (confirmed) {
          state.consentClickedAt = Date.now();
          progressAt = Date.now();
          log(`已确认 OAuth 授权（${clicked || "submit"}）`);
          await activePage.waitForTimeout(1800);
          continue;
        }
      }

      if (
        /\/create-account|\/signup/i.test(url)
        || /\bcreate an account\b|\bsign up for chatgpt\b/i.test(text)
      ) {
        throw new OnboardError(
          "SIGNUP_REQUIRED",
          "当前邮箱进入注册流程，不能作为已有账号登录",
          { url },
        );
      }
      if (/\/about-you|tell us about yourself/i.test(url + " " + text)) {
        throw new OnboardError("UNEXPECTED_ONBOARDING", "登录后进入资料完善引导页，非现有账号授权流程", { url });
      }
      if (/\/create-account\/verify-email/i.test(url)) {
        throw new OnboardError("EMAIL_VERIFICATION_REQUIRED", "登录要求邮箱验证");
      }
      if (/passkey|security key/i.test(text) && /verify|authenticate|sign in/i.test(text) && !otpFields.length) {
        if (Date.now() - progressAt > 45000) {
          throw new OnboardError("UNSUPPORTED_2FA_METHOD", "当前账号要求 Passkey/安全密钥，未提供 TOTP", { url });
        }
      }

      await captureLiveShot("progress", false);
      if (Date.now() - progressAt > INACTIVITY_TIMEOUT_MS) {
        throw new OnboardError(
          "UNEXPECTED_PAGE",
          "登录流程在较长时间内没有可识别的进展",
          { url, text: text.slice(0, 260) },
        );
      }
      await sleep(900);
    }

    checkCancel();
    if (!callbackInfo) {
      throw new OnboardError("JOB_TIMEOUT", "等待 OAuth 回调超时");
    }
    if (callbackInfo.error) {
      throw new OnboardError(
        "OAUTH_ERROR",
        `${callbackInfo.error}${callbackInfo.errorDescription ? ": " + callbackInfo.errorDescription : ""}`,
        { callbackUrl: callbackInfo.url },
      );
    }
    if (callbackInfo.state !== start.state) {
      throw new OnboardError("CALLBACK_STATE_MISMATCH", "回调 state 与本次 OAuth 请求不匹配", {
        callbackUrl: callbackInfo.url,
      });
    }
    if (!callbackInfo.code) {
      throw new OnboardError("CALLBACK_NO_CODE", "回调缺少 authorization code", {
        callbackUrl: callbackInfo.url,
      });
    }

    setStep("callback");
    progressAt = Date.now();
    log("OAuth 回调已完整捕获，等待页面收尾");
    await activePage.waitForTimeout(1000);
    await screenshot(activePage, jobId, "callback");
    hooks.setStep("done");

    const oauthResult = {
      redirectUri: start.redirectUri,
      tokenEndpoint: start.tokenEndpoint,
      clientId: start.clientId,
      state: start.state,
      external: Boolean(start.external),
      managedByCpr: Boolean(start.external),
      authorizationCodeCaptured: true,
      tokenExchangeAttempted: false,
    };
    if (start.codeVerifier) {
      oauthResult.codeVerifier = start.codeVerifier;
      oauthResult.scope = OAUTH_SCOPE;
    }
    return {
      callbackUrl: callbackInfo.url,
      callback: {
        code: callbackInfo.code,
        state: callbackInfo.state,
      },
      oauth: oauthResult,
    };
  } catch (error) {
    if (activePage && !activePage.isClosed()) {
      await screenshot(activePage, jobId, "failed");
    }
    throw error;
  } finally {
    hooks.clearContext();
    if (context) {
      await context.close().catch(() => {});
    }
    if (callbackServer) {
      await new Promise((resolve) => callbackServer.close(resolve));
    }
    if (socksBridge) {
      await socksBridge.close().catch(() => {});
    }
    if (relayChain) {
      await relayChain.close().catch(() => {});
    }
  }
}

module.exports = {
  BROWSER_PATH,
  OnboardError,
  buildOAuthStart,
  parseCallbackTarget,
  parseExternalOAuthStart,
  runOnboarding,
  screenshot,
};
