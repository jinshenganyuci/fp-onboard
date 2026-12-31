const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright-core");

const { acceptLanguageFor, detectGeoViaBrowser, normalizeLocale, normalizeTimezone } = require("./geo");
const { buildExportLine } = require("./account-format");
const { buildCodexOAuthStart, startCodexCallbackListener } = require("./codex-oauth");
const { resolveImapConfig } = require("./imap");
const { MailCodeWatcher } = require("./mail");
const { decodeQrDataUrl, decodeQrPng } = require("./qr");
const { startSingBoxChain } = require("./relay");
const { startSocks5Bridge } = require("./socks-bridge");
const { generateTotp, parseOtpAuthUri, totpRemainingSeconds } = require("./totp");
const {
  maskSecret,
  normalizeText,
  nowIso,
  sleep,
} = require("./util");

const APP_DIR = path.resolve(__dirname, "..");
const DEFAULT_BROWSER_PATH = path.join(
  APP_DIR,
  "browser",
  "ungoogled-chromium-158.0.8127.107-1-x86_64_linux",
  "chrome",
);
const SLOW_MO_MS = Number(process.env.SLOW_MO_MS || 18);

const EMAIL_SELECTORS =
  'input[type="email"], input[name="email"], input[autocomplete="email"], input[autocomplete="username"]';
const PASSWORD_SELECTORS =
  'input[type="password"], input[name="password"], input[autocomplete="current-password"]';
const OTP_SELECTORS =
  'input[autocomplete="one-time-code"], input[name="verification-code"], input[name="verification_code"], input[name="code"], input[name="otp"], input[aria-label*="code" i], input[aria-label*="验证码"], input[placeholder*="code" i], input[placeholder*="验证码"], input[inputmode="numeric"][maxlength="1"], input[type="tel"][maxlength="1"], input[type="text"][maxlength="1"]';

const AUTH_SECTION_PATTERN = "Authenticator app|Authenticator|身份验证器|验证器应用|認證器|認証アプリ";
const DISABLE_ACTIONS = [
  "\\bturn off\\b",
  "\\bdisable\\b",
  "\\bremove\\b",
  "\\bdelete\\b",
  "关闭",
  "停用",
  "移除",
  "删除",
];
const ENABLE_ACTIONS = [
  "\\buse an authenticator code\\b",
  "\\buse an authenticator\\b",
  "\\buse authenticator\\b",
  "\\bset up\\b",
  "\\badd\\b",
  "\\benable\\b",
  "\\bturn on\\b",
  "\\bconfigure\\b",
  "\\bget started\\b",
  "\\bstart setup\\b",
  "设置",
  "添加",
  "启用",
  "开启",
  "使用.*(?:身份)?验证器",
];
const STRICT_ENABLE_ACTIONS = [
  "\\buse an authenticator code\\b",
  "\\buse an authenticator\\b",
  "\\buse authenticator\\b",
  "\\bset up\\b",
  "\\badd\\b",
  "\\benable\\b",
  "\\bturn on\\b",
  "设置",
  "添加",
  "启用",
  "开启",
  "使用.*(?:身份)?验证器",
];
const MANAGE_ACTIONS = [
  "authenticator app actions",
  "remove authenticator app",
  "^authenticator app$",
  "^authenticator$",
  "\\bmanage\\b",
  "\\bconfigure\\b",
  "\\bedit\\b",
  "\\boptions\\b",
  "\\breview\\b",
  "管理",
  "配置",
  "编辑",
  "更多操作",
  "验证器.*操作",
  "^操作$",
];

class RotateError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "RotateError";
    this.code = code;
    this.details = details && typeof details === "object" ? details : {};
  }
}

function resolveBrowserPath(env = process.env) {
  const candidates = [
    env.FP_BROWSER,
    process.env.FP_BROWSER,
    path.join(APP_DIR, "browser", "macos", "Chromium.app", "Contents", "MacOS", "Chromium"),
    DEFAULT_BROWSER_PATH,
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    } catch {}
  }
  return DEFAULT_BROWSER_PATH;
}

function resolveEndpoints(env = process.env) {
  const trimSlash = (value) => String(value || "").replace(/\/+$/, "");
  const explicitLoginUrl = String(env.MFA_LOGIN_URL || "").trim();
  let loginUrl = explicitLoginUrl;
  let oauth = null;
  if (!loginUrl) {
    oauth = buildCodexOAuthStart(env);
    loginUrl = oauth.authUrl;
  }
  const appUrl = String(env.MFA_APP_URL || "https://chatgpt.com/").trim();
  const securityUrl = String(env.MFA_SECURITY_URL || "https://chatgpt.com/security-settings").trim();
  return {
    loginUrl,
    oauth,
    appUrl,
    securityUrl,
    appOrigin: new URL(appUrl).origin,
    loginOrigin: new URL(loginUrl).origin,
    appTrimmed: trimSlash(appUrl),
  };
}

async function getFreePort() {
  const net = require("node:net");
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
  headless = false,
  browserPath,
}) {
  fs.mkdirSync(profileDir, { recursive: true });
  const debugPort = await getFreePort();
  const acceptLanguage = acceptLanguageFor(locale);
  const args = [
    `--fingerprint=${seed}`,
    `--fingerprint-platform=${platform}`,
    `--fingerprint-brand=${brand}`,
    ...(platformVersion ? [`--fingerprint-platform-version=${platformVersion}`] : []),
    `--lang=${locale}`,
    `--accept-lang=${acceptLanguage}`,
    `--timezone=${timezone}`,
    "--disable-non-proxied-udp",
    "--disable-blink-features=AutomationControlled",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-dev-shm-usage",
    "--hide-crash-restore-bubble",
    "--password-store=basic",
    "--remote-debugging-address=127.0.0.1",
    `--remote-debugging-port=${debugPort}`,
    "--window-position=0,0",
    "--window-size=1440,900",
  ];
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    args.push("--no-sandbox");
  }
  const context = await chromium.launchPersistentContext(profileDir, {
    executablePath: browserPath,
    headless,
    viewport: null,
    locale,
    timezoneId: timezone,
    ignoreDefaultArgs: ["--enable-automation"],
    proxy: proxy
      ? {
          server: proxy.server,
          username: proxy.username || undefined,
          password: proxy.password || undefined,
          bypass: "localhost,127.0.0.1,::1",
        }
      : undefined,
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
  const locator = page.locator(
    'button, [role="button"], [role="menuitem"], [role="option"], [role="radio"], [role="tab"], [role="switch"], a, input[type="submit"], input[type="button"], summary',
  );
  const count = await locator.count().catch(() => 0);
  const items = [];
  for (let i = 0; i < count; i += 1) {
    const el = locator.nth(i);
    if (!(await el.isVisible().catch(() => false))) continue;
    const label = normalizeText(
      await el
        .evaluate((node) => {
          if (node.tagName === "INPUT") {
            return node.value || node.getAttribute("aria-label") || "";
          }
          return node.innerText || node.getAttribute("aria-label") || node.getAttribute("title") || "";
        })
        .catch(() => ""),
    );
    if (label) {
      items.push({ el, label: label.slice(0, 500) });
    }
  }
  return items;
}

async function clickFirstMatching(page, regexes, options = {}) {
  const exclude = options.exclude || null;
  const items = await visibleClickables(page);
  for (const regex of regexes) {
    for (const item of items) {
      if (exclude && exclude.test(item.label)) continue;
      if (!regex.test(item.label)) continue;
      try {
        await item.el.click({ timeout: options.timeoutMs || 6000 });
        return item.label;
      } catch {
        // The element may be detached after an SPA re-render. Try the next match.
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
    if (!(await button.isVisible().catch(() => false))) continue;
    const label = normalizeText(
      await button
        .evaluate((node) => node.value || node.innerText || node.getAttribute("aria-label") || "")
        .catch(() => ""),
    );
    if (/cancel|deny|reject|back|取消|拒绝|返回/i.test(label)) continue;
    try {
      await button.click({ timeout: 6000 });
      return true;
    } catch {}
  }
  return false;
}

function regexSource(regex) {
  return regex instanceof RegExp ? regex.source : String(regex);
}

async function findScopedAction(page, sectionPattern, actionPatterns) {
  const sectionSource = regexSource(sectionPattern);
  const actionSources = actionPatterns.map(regexSource);
  const hit = await page
    .evaluate(
      ({ sectionSource: secSrc, actionSources: actSrcs }) => {
        document.querySelectorAll("[data-fpmfa-hit]").forEach((node) => {
          node.removeAttribute("data-fpmfa-hit");
        });
        const section = new RegExp(secSrc, "i");
        const actions = actSrcs.map((source) => new RegExp(source, "i"));
        const clean = (value) => String(value || "").replace(/\s+/g, " ").trim();
        const isVisible = (el) => {
          if (!el || !(el instanceof Element)) return false;
          const rect = el.getBoundingClientRect();
          const style = window.getComputedStyle(el);
          return (
            rect.width > 0 &&
            rect.height > 0 &&
            style.display !== "none" &&
            style.visibility !== "hidden" &&
            style.opacity !== "0"
          );
        };
        // Only short action labels (or explicit aria-label / title) participate
        // in action matching. Large navigation cards often contain descriptive
        // words such as "remove trusted devices" and must never be mistaken
        // for a destructive security button.
        const buttons = [
          ...document.querySelectorAll(
            'button, [role="button"], [role="menuitem"], [role="option"], [role="radio"], [role="tab"], [role="switch"], a, input[type="button"], input[type="submit"]',
          ),
        ]
          .filter(isVisible)
          .map((btn) => {
            const aria = clean(btn.getAttribute("aria-label"));
            const title = clean(btn.getAttribute("title"));
            const rawText = clean(btn.tagName === "INPUT" ? btn.value : btn.innerText || "");
            let matchLabel = "";
            let displayLabel = "";
            if (aria && aria.length <= 120) {
              matchLabel = rawText && rawText.length <= 40 && rawText !== aria ? `${rawText} ${aria}` : aria;
              displayLabel = aria;
            } else if (rawText && rawText.length <= 80) {
              matchLabel = title && title.length <= 80 && title !== rawText ? `${rawText} ${title}` : rawText;
              displayLabel = rawText;
            } else if (title && title.length <= 80) {
              matchLabel = title;
              displayLabel = title;
            }
            return { btn, label: matchLabel, displayLabel };
          })
          .filter((item) => item.label);
        let best = null;
        for (let actionIndex = 0; actionIndex < actions.length; actionIndex += 1) {
          const action = actions[actionIndex];
          for (const item of buttons) {
            if (!action.test(item.label)) continue;
            let node = item.btn.parentElement;
            let hops = 0;
            while (node && hops < 12) {
              const text = clean(node.innerText);
              if (text && text.length <= 4500 && section.test(text)) {
                const score = text.length + actionIndex * 5;
                if (!best || score < best.score) {
                  best = {
                    btn: item.btn,
                    label: item.displayLabel.slice(0, 120),
                    score,
                    sectionText: text.slice(0, 260),
                  };
                }
                break;
              }
              node = node.parentElement;
              hops += 1;
            }
          }
        }
        if (!best) return null;
        best.btn.setAttribute("data-fpmfa-hit", "1");
        return { label: best.label, score: best.score, sectionText: best.sectionText };
      },
      { sectionSource, actionSources },
    )
    .catch(() => null);
  return hit;
}

async function clickScopedHit(page, hit) {
  const locator = page.locator('[data-fpmfa-hit="1"]').first();
  await locator.click({ timeout: 8000 });
  await page
    .evaluate(() => document.querySelectorAll("[data-fpmfa-hit]").forEach((node) => node.removeAttribute("data-fpmfa-hit")))
    .catch(() => {});
  return hit.label;
}

async function pageSnapshot(page) {
  let text = "";
  for (let i = 0; i < 2; i += 1) {
    text = await page.locator("body").innerText({ timeout: 7000 }).catch(() => "");
    if (text && text.trim()) break;
    await sleep(350);
  }
  return { url: page.url(), text: normalizeText(text) };
}

function isOtpRejectedText(text) {
  const lower = String(text || "").toLowerCase();
  return /incorrect code|invalid code|code is incorrect|code has expired|code has been used|invalid verification code|verification code.*(invalid|incorrect|expired)|check the code and try again|wrong code|couldn['’]?t verify (?:the |that )?code|could not verify (?:the |that )?code|code\. try again|验证码不正确|驗證碼不正確|验证码已过期|验证码错误|コードが正しくありません|コードが無効/.test(
    lower,
  );
}

function isPhoneRejectedText(text) {
  const lower = String(text || "").toLowerCase();
  return /phone number.*(invalid|not supported|not allowed|already|linked|maximum|too many|cannot|voip|virtual|landline|premium)|not a valid phone|invalid phone|try a different (phone )?number|couldn'?t send|unable to send|failed to send|maximum number of accounts|unsupported phone|手机号.*(无效|不支持|已达到|过多)|无法发送验证码/.test(
    lower,
  );
}

function isSmsOtpChallenge(text, url, state) {
  if (/authenticator app|authentication app|身份验证器|驗證器|認証アプリ/i.test(text)) {
    return false;
  }
  if (state?.phoneSubmitted && !state?.smsOtpSubmitted) {
    return true;
  }
  if (/add-phone|verify-phone|phone-verification|sms/i.test(String(url || ""))) {
    return true;
  }
  return /text message|sent via sms|whatsapp|sent.*to \+\d|code.*phone|sms code|短信验证码|手机验证码/i.test(
    String(text || ""),
  );
}

function looksLikeCloudflare(url, text) {
  const lower = String(text || "").toLowerCase();
  return (
    /challenges\.cloudflare\.com|cdn-cgi\/challenge/i.test(String(url || "")) ||
    /just a moment|verify you are human|checking your browser|verifying you are human|performing security verification|checking if the site connection is secure/i.test(
      lower,
    )
  );
}

function isAppPage(url, endpoints) {
  try {
    const parsed = new URL(url);
    const app = new URL(endpoints.appUrl);
    if (parsed.origin !== app.origin) return false;
    const pathName = parsed.pathname.toLowerCase();
    if (
      /^\/(?:codex\/desktop-auth|log-?in|log-?out|sign-?in|sign-?out|auth|sign-?up|create-account|verify|email-verification|mfa)/.test(
        pathName,
      )
    ) {
      return false;
    }
    if (/log-?in|sign-?in/i.test(parsed.hash)) return false;
    return true;
  } catch {
    return false;
  }
}

function looksLikeLoginPage(text) {
  return /log in to chatgpt|welcome back|enter your password|check your email|verify your email|verify your identity|enter the code|continue with email|sign in to continue|choose a workspace|select a workspace|选择工作区|登录|登入/i.test(
    text,
  );
}

function isWorkspaceSelectionPage(url, text) {
  if (/\/workspace|select-workspace|choose-workspace/i.test(String(url || ""))) {
    return true;
  }
  return /choose a workspace|select a workspace|choose an organization|select an organization|选择工作区|選擇工作區|选择组织|ワークスペースを選択/i.test(
    String(text || ""),
  );
}

async function pickPersonalWorkspace(page) {
  const picked = await clickFirstMatching(
    page,
    [/personal account/i, /^personal$/i, /个人账|個人帳|个人工作区/i],
    { exclude: /terms|privacy|log out|sign out|cancel|back|help|退出|取消|返回/i },
  );
  if (picked) return picked;
  const items = await visibleClickables(page);
  const candidate = items.find(
    (item) =>
      item.label.length >= 2 &&
      !/^(log out|sign out|cancel|back|help|terms|terms of use|privacy|privacy policy|continue|next|退出|取消|返回|继续)$/i.test(
        item.label,
      ),
  );
  if (candidate) {
    try {
      await candidate.el.click({ timeout: 6000 });
      return candidate.label;
    } catch {}
  }
  return null;
}

function looksLikeSecurityPage(url, text) {
  const haystack = String(text || "");
  // "Security and login" also appears in the generic settings sidebar, so
  // require actual MFA/session content before treating a page as loaded.
  if (/multi-factor authentication|multi factor authentication|multi-factor authentication \(mfa\)|多因素身份验证|多重要素驗證|多要素認証/i.test(haystack)) return true;
  if (/security-settings/i.test(String(url || "")) && /active sessions|authenticator app|two-factor authentication|安全/i.test(haystack)) return true;
  return false;
}

function classifyChallenge(text, url = "") {
  const haystack = String(text || "");
  const URL = String(url || "").toLowerCase();
  const emailExplicit =
    /check your (?:email|inbox)|we(?:'ve| have) (?:sent|emailed) (?:a |an )?(?:verification |login |one[- ]time )?code|(?:sent|emailed) (?:a |an )?(?:verification |login |one[- ]time )?code to (?:your )?(?:email|inbox)|verification code (?:was )?sent to (?:your )?email|email verification code|verify your email address|enter the (?:verification )?code (?:we |that we )?(?:sent|emailed).{0,36}email|temporary verification code|邮箱验证码|验证码已发送.*邮箱|检查您的收件箱|查看您的邮箱|驗證碼.*(?:電郵|電子信箱)|メールを確認|受信箱を確認/i.test(
      haystack,
    ) || /email-verification|email-otp|email_code|email-code/i.test(URL);
  const authenticatorExplicit =
    /enter (?:the )?(?:\d[- ]?digit )?code (?:from|in) (?:your )?authenticator|code from (?:your )?authenticator|authenticator app code|open (?:your )?authenticator|from the authenticator app|use (?:an? )?authenticator app|在(?:您的)?验证器(?:应用)?中?(?:输入|查看)|验证器(?:应用)?(?:显示|生成)的验证码|認証アプリ(?:の|で).*コード/i.test(
      haystack,
    );
  if (emailExplicit && !authenticatorExplicit) return "email_otp";
  if (authenticatorExplicit) return "totp";
  const authenticator =
    /authenticator app|authentication app|from your authenticator|身份验证器|驗證器|認証アプリ/i.test(haystack);
  const emailLoose =
    /check your email|sent .*code.*email|emailed.*code|验证码.*邮箱|邮箱.*验证码|メール.*コード/i.test(haystack);
  if (emailLoose && !authenticator) return "email_otp";
  if (authenticator) return "totp";
  if (emailLoose) return "email_otp";
  if (/authenticator|totp|\/mfa\/|mfa-challenge|two-factor/i.test(URL)) return "totp";
  return "unknown";
}

function newProofState() {
  return {
    otpKind: null,
    submitted: false,
    submittedAt: 0,
    retries: 0,
    lastError: null,
    passwordSubmittedAt: 0,
    confirmClickedAt: 0,
    triedAnotherMethod: false,
    forceManual: false,
  };
}

async function fillOtpFields(page, fields, code) {
  if (!fields.length) return;
  if (fields.length === 1) {
    await fields[0].fill("");
    await fields[0].fill(code);
    return;
  }
  for (const field of fields) {
    await field.fill("").catch(() => {});
  }
  await fields[0].click();
  await page.keyboard.type(code, { delay: 105 });
}

async function submitOtpCode(page, fields, code) {
  await fillOtpFields(page, fields, code);
  await page.waitForTimeout(700);
  const stillVisible = await collectVisibleOtpFields(page);
  if (stillVisible.length > 0) {
    const clicked = await clickFirstMatching(
      page,
      [/^continue$/i, /^verify$/i, /^submit$/i, /^log in$/i, /^sign in$/i, /^next$/i, /^confirm$/i, /验证$/, /继续/, /确认/],
      { exclude: /cancel|back|取消|返回/i },
    );
    if (!clicked && !(await clickVisibleSubmit(page))) {
      await page.keyboard.press("Enter").catch(() => {});
    }
  }
}

async function scrollToSection(page, pattern) {
  const source = regexSource(pattern);
  return page
    .evaluate((secSrc) => {
      const rx = new RegExp(secSrc, "i");
      const candidates = [
        ...document.querySelectorAll("h1,h2,h3,h4,section,div,span,p,button,legend"),
      ].filter((el) => {
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        return rect.width > 0 && rect.height > 0 && style.display !== "none" && style.visibility !== "hidden";
      });
      const matches = candidates
        .filter((el) => {
          const text = (el.innerText || "").replace(/\s+/g, " ").trim();
          return text && text.length < 1600 && rx.test(text);
        })
        .sort((a, b) => (a.innerText || "").length - (b.innerText || "").length);
      const target = matches[0];
      if (!target) return false;
      target.scrollIntoView({ block: "center", behavior: "instant" });
      return true;
    }, source)
    .catch(() => false);
}

async function pageHasSetupUi(page) {
  const text = await page.locator("body").innerText({ timeout: 5000 }).catch(() => "");
  if (
    /can['’]?t scan|enter (?:this|the) (?:setup )?key|enter (?:the )?code manually|manual (?:entry|setup)|setup key|setup method|add your account to the app|scan (?:the|this) qr|scan the qr code|qr code|setup code|无法扫描|设置密钥|扫描二维码|掃描 QR/i.test(
      text,
    )
  ) {
    return true;
  }
  return false;
}

async function hasVisibleAuthDialog(page) {
  return page
    .evaluate(() => {
      const isVisible = (el) => {
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          style.display !== "none" &&
          style.visibility !== "hidden" &&
          style.opacity !== "0"
        );
      };
      const dialogs = [
        ...document.querySelectorAll('[role="dialog"], dialog[open], [aria-modal="true"]'),
      ].filter(isVisible);
      return dialogs.some((dialog) =>
        /authenticator|authentication method|two-factor authentication|\bmfa\b|verification code/i.test(
          dialog.innerText || "",
        ),
      );
    })
    .catch(() => false);
}

async function scanDomForTotp(page) {
  const found = await page
    .evaluate(() => {
      const out = [];
      const push = (type, value, source) => {
        if (value) out.push({ type, value: String(value), source });
      };
      const html = document.documentElement?.innerHTML || "";
      for (const match of html.matchAll(/otpauth:\/\/totp\/[^\s"'<>\\]+/gi)) {
        push("uri", match[0].replace(/&amp;/g, "&"), "html");
      }
      const inputs = [...document.querySelectorAll("input, textarea")];
      for (const input of inputs) {
        const value = String(input.value || "");
        const meta = `${input.name || ""} ${input.id || ""} ${input.getAttribute("aria-label") || ""} ${input.placeholder || ""}`;
        if (/otpauth:\/\//i.test(value)) {
          push("uri", value, `input:${meta}`);
        } else if (
          /secret|setup|manual|totp|authenticator|key|密钥|金鑰|密鑰/i.test(meta) &&
          value.length >= 16 &&
          /^[A-Za-z2-7 =\\-]+$/.test(value)
        ) {
          push("secret", value, `input:${meta}`);
        }
      }
      // Current guided setup renders the setup key in a selectable span such as
      // <span dir="ltr" class="... break-all select-text">SECRET</span>.
      for (const el of document.querySelectorAll('[dir="ltr"], [class*="break-all"], [data-testid*="secret"]')) {
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        if (rect.width <= 0 || rect.height <= 0 || style.display === "none" || style.visibility === "hidden") {
          continue;
        }
        const text = String(el.innerText || "").trim();
        if (
          text.length >= 20 &&
          text.length <= 80 &&
          (/^(?:[A-Z2-7]{4}[ -]?){5,16}$/.test(text) || /^[A-Z2-7]{20,64}$/.test(text)) &&
          !text.includes("\n")
        ) {
          push("secret", text, "setup-key-element");
        }
      }
      const bodyText = document.body?.innerText || "";
      const grouped = /(?:^|[^A-Z2-7])((?:[A-Z2-7]{4}[ -]?){5,12}[A-Z2-7]{0,4})(?=$|[^A-Z2-7])/g;
      for (const match of bodyText.matchAll(grouped)) {
        push("secret", match[1], "body");
      }
      return out;
    })
    .catch(() => []);
  for (const item of found) {
    try {
      if (item.type === "uri") {
        const parsed = parseOtpAuthUri(item.value);
        return { ...parsed, source: item.source };
      }
      const compact = String(item.value).toUpperCase().replace(/[\s-]+/g, "");
      if (compact.length < 16 || compact.length > 64) continue;
      if (["RECOVERYCODES", "BACKUPCODES", "AUTHENTICATOR", "VERIFICATION"].includes(compact)) continue;
      const parsed = parseOtpAuthUri(compact);
      return { ...parsed, source: item.source };
    } catch {}
  }
  return null;
}

async function decodeQrFromPage(page) {
  const candidates = await page
    .evaluate(() => {
      document.querySelectorAll("[data-fpmfa-qr]").forEach((node) => node.removeAttribute("data-fpmfa-qr"));
      return [...document.querySelectorAll("img, canvas, svg")]
        .filter((el) => {
          const rect = el.getBoundingClientRect();
          const style = window.getComputedStyle(el);
          return (
            rect.width >= 110 &&
            rect.height >= 110 &&
            rect.width <= 760 &&
            rect.height <= 760 &&
            Math.abs(rect.width - rect.height) <= 90 &&
            style.display !== "none" &&
            style.visibility !== "hidden"
          );
        })
        .slice(0, 8)
        .map((el, index) => {
          el.setAttribute("data-fpmfa-qr", String(index));
          return {
            index,
            tag: el.tagName.toLowerCase(),
            src: el.tagName.toLowerCase() === "img" ? String(el.currentSrc || el.src || "") : "",
          };
        });
    })
    .catch(() => []);
  for (const candidate of candidates) {
    let data = null;
    if (candidate.src.startsWith("data:image/")) {
      data = decodeQrDataUrl(candidate.src);
    }
    if (!data) {
      try {
        const buffer = await page
          .locator(`[data-fpmfa-qr="${candidate.index}"]`)
          .first()
          .screenshot({ timeout: 4000 });
        data = decodeQrPng(buffer);
      } catch {}
    }
    if (!data) continue;
    const uriMatch = data.match(/otpauth:\/\/totp\/\S+/i);
    if (uriMatch) {
      try {
        return { ...parseOtpAuthUri(uriMatch[0]), source: "qr" };
      } catch {}
    }
    const compact = data.toUpperCase().replace(/[\s-]+/g, "");
    if (/^[A-Z2-7]{16,64}$/.test(compact)) {
      try {
        return { ...parseOtpAuthUri(compact), source: "qr" };
      } catch {}
    }
  }
  return null;
}

async function clickKeySetupOption(page) {
  const clicked = await clickFirstMatching(
    page,
    [/^key$/i, /^use key$/i, /^setup key$/i, /^enter key$/i, /^密钥$/, /^金鑰$/, /^金钥$/],
    { exclude: /copy|复制/i, timeoutMs: 3500 },
  );
  if (clicked) return clicked;
  for (const role of ["radio", "tab", "button"]) {
    try {
      const locator = page.getByRole(role, { name: /^Key$/i }).first();
      if ((await locator.count()) > 0 && (await locator.isVisible())) {
        await locator.click({ timeout: 3500 });
        return "Key";
      }
    } catch {}
  }
  try {
    const locator = page.getByText(/^Key$/i, { exact: true }).first();
    if ((await locator.count()) > 0 && (await locator.isVisible())) {
      await locator.click({ timeout: 3500 });
      return "Key";
    }
  } catch {}
  return null;
}

async function extractSetupTotp(page, log) {
  let found = await scanDomForTotp(page);
  if (found) return found;

  // Current ChatGPT guided setup defaults desktop users to the QR tab and
  // exposes a "Setup method" segmented control with a "Key" option. Selecting
  // Key renders the setup key as selectable text, which is deterministic.
  if (await pageHasSetupUi(page)) {
    const keyTab = await clickKeySetupOption(page);
    if (keyTab) {
      log?.("已切换到 Key 设置方式");
      await page.waitForTimeout(450);
      found = await scanDomForTotp(page);
      if (found) return found;
    }
  }

  const clicked = await clickFirstMatching(page, [
    /can['’]?t scan/i,
    /enter (?:the )?code manually/i,
    /enter (?:this|the|setup) key/i,
    /manual (?:entry|setup)/i,
    /show (?:setup )?key/i,
    /无法扫描/,
    /手动(?:输入)?(?:设置)?密钥/,
    /手動.*(?:金鑰|密鑰)/,
  ]);
  if (clicked) {
    log?.(`已展开手动设置密钥（${clicked}）`);
    await page.waitForTimeout(600);
    found = await scanDomForTotp(page);
    if (found) return found;
  }
  found = await decodeQrFromPage(page);
  if (found) {
    log?.("已从设置二维码解码出新 TOTP 密钥");
    return found;
  }
  return null;
}

async function extractRecoveryCodes(page) {
  return page
    .evaluate(() => {
      const text = document.body?.innerText || "";
      const matches = text.match(/\b[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/gi) || [];
      const unique = [];
      for (const raw of matches) {
        const code = raw.toLowerCase();
        if (!unique.includes(code)) unique.push(code);
      }
      if (unique.length >= 4) return unique;
      const candidates = [...document.querySelectorAll("code, pre, li, span, div, p")]
        .map((el) => (el.innerText || "").trim())
        .filter((value) => value.length >= 11 && value.length <= 600);
      for (const value of candidates) {
        for (const match of value.matchAll(/\b[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/gi)) {
          const code = match[0].toLowerCase();
          if (!unique.includes(code)) unique.push(code);
        }
      }
      return unique;
    })
    .catch(() => []);
}

async function tickCheckbox(page) {
  const boxes = page.locator('input[type="checkbox"], [role="checkbox"]');
  const count = await boxes.count().catch(() => 0);
  for (let i = 0; i < count; i += 1) {
    const box = boxes.nth(i);
    if (!(await box.isVisible().catch(() => false))) continue;
    const checked = await box
      .evaluate((node) => {
        if (node instanceof HTMLInputElement) return node.checked;
        return node.getAttribute("aria-checked") === "true";
      })
      .catch(() => false);
    if (checked) continue;
    try {
      await box.click({ timeout: 2500 });
      return true;
    } catch {}
  }
  return false;
}

async function readAuthenticatorSwitch(page) {
  return page
    .evaluate(() => {
      const isVisible = (el) => {
        if (!el || !(el instanceof Element)) return false;
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          style.display !== "none" &&
          style.visibility !== "hidden" &&
          style.opacity !== "0"
        );
      };
      const labelRx = /authenticator app|身份验证器|验证器应用|認証アプリ/i;
      const switches = [
        ...document.querySelectorAll('[role="switch"], input[type="checkbox"]'),
      ].filter(isVisible);
      for (const sw of switches) {
        sw.removeAttribute("data-fpmfa-auth-switch");
      }
      for (const sw of switches) {
        const labelledby = sw.getAttribute("aria-labelledby") || "";
        const linkedText = labelledby
          .split(/\s+/)
          .filter(Boolean)
          .map((id) => document.getElementById(id)?.innerText || "")
          .join(" ");
        const aria = sw.getAttribute("aria-label") || "";
        const explicitRow = sw.closest(
          '#security-authenticator, [data-settings-search-entry="security-authenticator"], [data-settings-search-entry*="authenticator" i]',
        );
        let contextText = explicitRow?.innerText || "";
        if (!labelRx.test(`${aria} ${linkedText} ${contextText}`)) {
          let node = sw.parentElement;
          let hops = 0;
          while (node && hops < 7) {
            const text = (node.innerText || "").replace(/\s+/g, " ").trim();
            if (text && text.length <= 700) contextText = text;
            if (labelRx.test(text)) break;
            node = node.parentElement;
            hops += 1;
          }
        }
        if (!labelRx.test(`${aria} ${linkedText} ${contextText}`)) continue;
        const checked =
          sw.getAttribute("aria-checked") === "true" ||
          (sw instanceof HTMLInputElement && sw.checked);
        sw.setAttribute("data-fpmfa-auth-switch", "1");
        return { found: true, checked };
      }
      return { found: false, checked: false };
    })
    .catch(() => ({ found: false, checked: false }));
}

async function getAuthenticatorState(page) {
  // Current ChatGPT uses a role="switch" control on the Authenticator app row
  // (aria-checked true/false), which is more reliable than text heuristics.
  const authSwitch = await readAuthenticatorSwitch(page);
  if (authSwitch.found) return authSwitch.checked ? "enabled" : "disabled";
  const disable = await findScopedAction(page, AUTH_SECTION_PATTERN, DISABLE_ACTIONS);
  if (disable) return "enabled";
  const actions = await findScopedAction(page, AUTH_SECTION_PATTERN, [
    "authenticator app actions",
    "remove authenticator app",
  ]);
  if (actions) return "enabled";
  return page
    .evaluate(() => {
      const isVisible = (el) => {
        if (!el || !(el instanceof Element)) return false;
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          style.display !== "none" &&
          style.visibility !== "hidden" &&
          style.opacity !== "0"
        );
      };
      const buttons = [
        ...document.querySelectorAll(
          'button, [role="button"], [role="menuitem"], [role="radio"], [role="tab"], a',
        ),
      ].filter(isVisible);
      const labels = buttons.map((btn) =>
        `${btn.innerText || ""} ${btn.getAttribute("aria-label") || ""} ${btn.getAttribute("title") || ""}`
          .replace(/\s+/g, " ")
          .trim(),
      );
      if (
        labels.some((label) =>
          /use an authenticator code|use authenticator code|use an authentication app|set up an authenticator app|set up authenticator app/i.test(
            label,
          ) || /使用.*(?:身份)?验证器/.test(label),
        )
      ) {
        return "disabled";
      }
      const rows = [...document.querySelectorAll("div, li, section, tr, article, fieldset")]
        .filter(isVisible)
        .map((el) => (el.innerText || "").replace(/\s+/g, " ").trim())
        .filter(
          (text) =>
            text.length > 0 &&
            text.length <= 800 &&
            /authenticator app|身份验证器|验证器应用|認証アプリ/i.test(text),
        )
        .sort((a, b) => a.length - b.length);
      for (const text of rows.slice(0, 8)) {
        if (/authenticator app actions|remove authenticator app/i.test(text)) return "enabled";
        if (/\b(?:not set up|not enabled|not configured|off|disabled)\b|未设置|未启用/i.test(text)) {
          return "disabled";
        }
        if (/(?:^|\s)(?:on|enabled|active)(?:\s|$)|已启用|启用中/i.test(text)) return "enabled";
      }
      return "unknown";
    })
    .catch(() => "unknown");
}

async function waitForAuthenticatorState(page, timeoutMs = 12000) {
  const startedAt = Date.now();
  let state = "unknown";
  while (Date.now() - startedAt < timeoutMs) {
    state = await getAuthenticatorState(page);
    if (state !== "unknown") return state;
    await sleep(450);
  }
  return state;
}

async function isAuthenticatorDisabled(page) {
  return (await getAuthenticatorState(page)) === "disabled";
}

async function isAuthenticatorEnabled(page) {
  return (await getAuthenticatorState(page)) === "enabled";
}

async function generateFreshTotp(totp, log, checkCancel) {
  const period = Number(totp.period || 30);
  const remaining = totpRemainingSeconds({ period });
  if (remaining < 7) {
    const waitSec = remaining + 2;
    log?.(`等待新的 TOTP 时间窗（约 ${waitSec} 秒）`);
    for (let elapsed = 0; elapsed < waitSec; elapsed += 1) {
      checkCancel?.();
      await sleep(1000);
    }
  }
  return generateTotp(totp.secret, {
    digits: totp.digits || 6,
    period,
    algorithm: totp.algorithm || "sha1",
  });
}

function attachNetworkDiagnostics(context, log) {
  let failedLogged = 0;
  context.on("requestfailed", (request) => {
    try {
      const type = request.resourceType();
      if (!["document", "xhr", "fetch", "script"].includes(type)) return;
      if (failedLogged >= 16) return;
      if (
        /\/awe\/api\/v2\/rum|\/ces\/v1\/|ab\.chatgpt\.com\/|\/cdn-cgi\/|sentry\.io|datadoghq|google-analytics|googletagmanager|doubleclick|facebook\.net|segment\.io|amplitude\.com/i.test(
          request.url(),
        )
      ) {
        return;
      }
      const url = new URL(request.url());
      const failure = request.failure()?.errorText || "unknown";
      if (/ERR_ABORTED|cancelled/i.test(failure)) return;
      failedLogged += 1;
      log(
        `网络请求失败（${type}）：${request.method()} ${url.hostname}${url.pathname} — ${String(failure).slice(0, 80)}`,
        "warn",
      );
    } catch {}
  });
  context.on("response", (response) => {
    try {
      if (failedLogged >= 16) return;
      const status = response.status();
      const request = response.request();
      const type = request.resourceType();
      if (status < 400) return;
      if (!(type === "document" || (status >= 500 && ["xhr", "fetch"].includes(type)))) return;
      const url = new URL(response.url());
      if (/favicon\.ico/i.test(url.pathname)) return;
      failedLogged += 1;
      log(
        `网络响应异常：${status} ${request.method()} ${url.hostname}${url.pathname}`,
        "warn",
      );
    } catch {}
  });
}

async function installSpeedRoutes(context, log, { blockPassiveAssets = false } = {}) {
  if (String(process.env.MFA_DISABLE_SPEED_ROUTES || "") === "1") return;
  let blockedLogged = false;
  await context
    .route("**/*", async (route) => {
      try {
        const request = route.request();
        const url = new URL(request.url());
        if (url.protocol === "data:" || url.protocol === "blob:") {
          await route.continue();
          return;
        }
        let pageUrl = "";
        try {
          pageUrl = request.frame()?.page()?.url() || "";
        } catch {}
        const cloudflareRelated =
          /challenges\.cloudflare\.com|cdn-cgi\/challenge/i.test(url.hostname + url.pathname) ||
          /challenges\.cloudflare\.com|cdn-cgi\/challenge/i.test(pageUrl);
        if (cloudflareRelated) {
          await route.continue();
          return;
        }
        const telemetry =
          /\/awe\/api\/v2\/rum|browser-intake-datadoghq|\/ces\/v1\/|ab\.chatgpt\.com\/|sentry\.io|google-analytics\.com|googletagmanager\.com|doubleclick\.net|facebook\.net|segment\.io|amplitude\.com/i.test(
            request.url(),
          );
        const isSecurityQrContext =
          /security-settings|settings\/security|mfa|totp|qr/i.test(pageUrl) ||
          /qr|totp|mfa|otp/i.test(url.pathname);
        const passiveType =
          blockPassiveAssets &&
          ["image", "font", "media"].includes(request.resourceType()) &&
          !(request.resourceType() === "image" && isSecurityQrContext);
        if (telemetry || passiveType) {
          if (!blockedLogged && passiveType) {
            blockedLogged = true;
            log?.("已启用慢代理省流模式：拦截遥测与非必要图片/字体/媒体（安全页二维码自动放行）");
          }
          await route.abort();
          return;
        }
      } catch {}
      await route.continue().catch(() => {});
    })
    .catch(() => {});
}

async function runRotation(job, secrets, hooks = {}, testHooks = {}) {
  const dataDir = secrets.dataDir || process.env.DATA_DIR || path.join(APP_DIR, "data");
  const screenshotDir = path.join(dataDir, "screenshots");
  fs.mkdirSync(screenshotDir, { recursive: true, mode: 0o700 });
  const screenshotPath = path.join(screenshotDir, `${job.id}.png`);
  const env = secrets.env || process.env;
  const endpoints = resolveEndpoints(env);
  const settings = secrets.settings || {};
  const browserPath = secrets.browserPath || resolveBrowserPath(env);
  const log = (message, level = "info") => hooks.log?.(message, level);
  const stepMap = secrets.stepPrefix === "mfa_"
    ? {
        launching: "launching",
        geo: "geo",
        login: "mfa_login",
        login_2fa: "mfa_login",
        security: "mfa_security",
        disable_old_2fa: "mfa_disable_old",
        enable_new_2fa: "mfa_enable_new",
        bind_new_2fa: "mfa_bind_new",
        disconnect_apps: "mfa_disconnect",
        logout_all: "mfa_logout",
        done: "mfa_done",
      }
    : null;
  const setStep = (step) => hooks.setStep?.(stepMap ? (stepMap[step] || step) : step);
  const checkCancel = () => {
    if (hooks.isCancelRequested?.()) {
      throw new RotateError("CANCELLED", "任务已取消");
    }
  };
  const jobTimeoutMs = Number(
    secrets.jobTimeoutMs || (Number(settings.jobTimeoutSec || 600) * 1000),
  );
  const session = {
    job,
    secrets,
    hooks,
    env,
    endpoints,
    settings,
    browserPath,
    page: null,
    context: null,
    log,
    setStep,
    checkCancel,
    progressAt: Date.now(),
    deadline: Date.now() + jobTimeoutMs,
    lastLiveShotAt: 0,
    shotInFlight: false,
    shotTimer: null,
    activeTotp: null,
    mail: null,
    callbackInfo: null,
    callbackServer: null,
    askManual: null,
  };

  async function captureLiveShot(label, force = false) {
    const page = session.page;
    if (!page || page.isClosed()) return;
    if (session.shotInFlight) return;
    const now = Date.now();
    if (!force && now - session.lastLiveShotAt < 1200) return;
    session.shotInFlight = true;
    session.lastLiveShotAt = now;
    const tmpPath = `${screenshotPath}.${process.pid}.tmp.png`;
    try {
      await page.screenshot({ path: tmpPath, fullPage: false, timeout: 6000 });
      fs.renameSync(tmpPath, screenshotPath);
      try {
        fs.chmodSync(screenshotPath, 0o600);
      } catch {}
      hooks.notifyScreenshot?.();
    } catch {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {}
    } finally {
      session.shotInFlight = false;
    }
  }

  async function askManual(request) {
    if (typeof hooks.waitForManualInput !== "function") {
      throw new RotateError(
        request.code || "MANUAL_INPUT_REQUIRED",
        request.prompt || "需要手动输入验证码，但当前环境不支持人工接管",
      );
    }
    const startedAt = Date.now();
    const value = await hooks.waitForManualInput(request);
    session.deadline += Date.now() - startedAt;
    session.progressAt = Date.now();
    return value;
  }
  session.askManual = askManual;

  async function maybeResendEmail(page) {
    const clicked = await clickFirstMatching(
      page,
      [
        /resend (?:code|email)/i,
        /send (?:a )?new code/i,
        /send code again/i,
        /email me a new code/i,
        /重新发送/,
        /再次发送/,
        /重发验证码/,
      ],
      { exclude: /cancel|back|取消|返回/i },
    ).catch(() => null);
    if (clicked) {
      log(`等待邮箱验证码较久，已点击“${clicked}”重新发送`, "warn");
    }
    return clicked;
  }

  function getActiveTotp() {
    if (session.activeTotp?.secret) return session.activeTotp;
    const secret = secrets.oldTotpSecret;
    if (!secret) return null;
    return {
      secret,
      digits: Number(secrets.oldTotpDigits || 6),
      period: Number(secrets.oldTotpPeriod || 30),
      algorithm: secrets.oldTotpAlgorithm || "sha1",
    };
  }

  async function obtainCodeForChallenge(kind, state, { page, source }) {
    checkCancel();
    if (state.forceManual) {
      const manualKind = kind === "email_otp" ? "email_otp" : "totp";
      const value = await askManual({
        kind: manualKind,
        title: manualKind === "email_otp" ? "请输入邮箱验证码" : "请输入 2FA 验证码",
        prompt:
          manualKind === "email_otp"
            ? "自动获取的邮箱验证码被拒绝或不可用，请查收最新邮件并输入验证码。"
            : "自动生成的 2FA 验证码被拒绝，请确认旧 2FA 密钥/时间后手动输入当前验证码。",
        error: state.lastError,
      });
      const code = String(value || "").replace(/\s+/g, "");
      if (!/^\d{4,10}$/.test(code)) {
        throw new RotateError("INVALID_OTP_INPUT", "验证码必须是 4-10 位数字");
      }
      return code;
    }
    if (kind === "email_otp") {
      if (session.mail?.configured) {
        log(`等待${session.mail.modeLabel}返回新验证码…`);
        let code = null;
        try {
          code = await session.mail.waitForCode({
            timeoutMs: Math.min(85000, Math.max(15000, session.deadline - Date.now())),
            onSlow: async () => {
              if (page) await maybeResendEmail(page);
            },
          });
        } catch (error) {
          if (error.code === "CANCELLED") throw error;
          log(`自动取码失败：${String(error.message || error).slice(0, 180)}`, "warn");
          state.lastError = String(error.message || error);
        }
        if (code) {
          if (!/^\d{4,10}$/.test(code)) {
            throw new RotateError("INVALID_MAIL_CODE", "邮箱取码返回的验证码格式无效");
          }
          log(`已从${session.mail.modeLabel}获取验证码（${code.length} 位）`);
          return code;
        }
        log(`${session.mail.modeLabel}未能自动取到新验证码，转为人工输入`, "warn");
        state.lastError = state.lastError || `${session.mail.modeLabel}在等待时间内未返回新验证码`;
      }
      const value = await askManual({
        kind: "email_otp",
        title: "请输入邮箱验证码",
        prompt: `OpenAI 已向 ${job.email} 发送验证码，请查收最新邮件并输入。`,
        error: state.lastError,
      }).catch((error) => {
        if (error.code === "CANCELLED") throw error;
        throw new RotateError(
          "EMAIL_OTP_REQUIRED",
          state.lastError || "需要邮箱验证码，且无法自动从邮箱地址获取",
        );
      });
      const code = String(value || "").replace(/\s+/g, "");
      if (!/^\d{4,10}$/.test(code)) {
        throw new RotateError("INVALID_EMAIL_OTP", "验证码必须是 4-10 位数字");
      }
      return code;
    }
      if (kind === "sms_otp") {
        const value = await askManual({
          kind: "sms_otp",
          title: "请输入手机短信验证码",
          prompt: "OpenAI 已向你提交的手机号发送验证码，请填入收到的 6 位数字。",
          error: state.lastError,
        }).catch((error) => {
          if (error.code === "CANCELLED") throw error;
          throw new RotateError("SMS_OTP_REQUIRED", "登录需要手机短信验证码");
        });
        const code = String(value || "").replace(/\s+/g, "");
        if (!/^\d{4,10}$/.test(code)) {
          throw new RotateError("INVALID_OTP_INPUT", "验证码必须是 4-10 位数字");
        }
        return code;
      }
      if (kind === "totp") {
      const active = getActiveTotp();
      if (active?.secret) {
        const code = await generateFreshTotp(active, log, checkCancel);
        log("已根据旧 TOTP 密钥自动生成并填写 2FA 验证码");
        return code;
      }
      const value = await askManual({
        kind: "totp",
        title: "请输入 2FA 验证码",
        prompt: "当前账号要求验证器 App 验证码，请打开对应的验证器 App 输入当前验证码。",
        error: state.lastError,
      }).catch((error) => {
        if (error.code === "CANCELLED") throw error;
        throw new RotateError("OLD_TOTP_MISSING", "账号要求 TOTP 验证码，但任务没有可用的 2FA 密钥");
      });
      const code = String(value || "").replace(/\s+/g, "");
      if (!/^\d{4,10}$/.test(code)) {
        throw new RotateError("INVALID_OTP_INPUT", "验证码必须是 4-10 位数字");
      }
      return code;
    }
    throw new RotateError("UNKNOWN_OTP_CHALLENGE", "无法识别当前验证码类型");
  }

  async function loginFlow() {
    const page = session.page;
    setStep("login");
    log("打开 ChatGPT 登录入口");
    try {
      await page.goto(endpoints.loginUrl, { waitUntil: "domcontentloaded", timeout: 60000 });
    } catch (error) {
      log(`登录入口导航提示：${String(error.message || error).slice(0, 140)}`, "warn");
    }
    await page.waitForTimeout(1500);
    await captureLiveShot("login-entry", true);

    await session.mail.primeBaseline();

    const state = {
      emailSubmitted: false,
      emailAt: 0,
      passwordSubmitted: false,
      passwordAt: 0,
      passwordLinkClicked: false,
      otpKind: null,
      otpSubmitted: false,
      otpSubmittedAt: 0,
      otpRetries: 0,
      lastError: null,
      lastStep: "start",
      forceManual: false,
      triedAnotherMethod: false,
      consentOrChoiceAt: 0,
      passkeySeenAt: 0,
      oauthCompleted: false,
      passwordSwitchAttempted: false,
      phoneSubmitted: false,
      phoneSubmittedAt: 0,
      phoneRetries: 0,
      lastPhoneError: null,
      smsOtpSubmitted: false,
    };
    const loginDeadline = Math.min(session.deadline, Date.now() + 240000);
    let lastCloudflareLogAt = 0;
    let lastStuckLogAt = 0;
    let lastOtpLogAt = 0;
    let blankSince = 0;
    let blankReloads = 0;

    while (Date.now() < loginDeadline && Date.now() < session.deadline) {
      checkCancel();
      if (session.callbackInfo) {
        const info = session.callbackInfo;
        session.callbackInfo = null;
        if (info.error) {
          throw new RotateError(
            "OAUTH_ERROR",
            `${info.error}${info.errorDescription ? `: ${info.errorDescription}` : ""}`,
          );
        }
        if (endpoints.oauth?.state && info.state && info.state !== endpoints.oauth.state) {
          throw new RotateError("OAUTH_STATE_MISMATCH", "Codex OAuth 回调 state 与发起登录时不匹配");
        }
        if (!state.oauthCompleted) {
          state.oauthCompleted = true;
          log("已捕获 Codex 原生 OAuth 回调，正在建立 ChatGPT Web 会话", "success");
          await captureLiveShot("oauth-callback", true);
          // The Codex OAuth callback authenticates the account at
          // auth.openai.com, but the ChatGPT web app needs its own session
          // cookie. Hit the web login handoff once; it normally completes
          // silently from the auth session, or falls through to the form
          // handlers below if a full web login is required.
          state.emailSubmitted = false;
          state.passwordSubmitted = false;
          state.passwordLinkClicked = false;
          state.otpSubmitted = false;
          state.otpKind = null;
          state.otpRetries = 0;
          state.forceManual = false;
          state.triedAnotherMethod = false;
          state.lastError = null;
          state.lastStep = "web-bootstrap";
          try {
            await page.goto(`${endpoints.appOrigin}/auth/login?next=%2Fsettings%2Fsecurity`, {
              waitUntil: "domcontentloaded",
              timeout: 60000,
            });
          } catch (error) {
            log(`Web 会话握手导航提示：${String(error.message || error).slice(0, 120)}`, "warn");
          }
          session.progressAt = Date.now();
          lastStuckLogAt = Date.now();
          await page.waitForTimeout(1800);
          continue;
        }
      }
      const snap = await pageSnapshot(page);
      const { url, text } = snap;
      const lower = text.toLowerCase();

      if (looksLikeCloudflare(url, text)) {
        await captureLiveShot("cloudflare", false);
        if (Date.now() - lastCloudflareLogAt > 9000) {
          lastCloudflareLogAt = Date.now();
          log("等待 Cloudflare 人机验证通过（有头模式下可直接在浏览器窗口完成）", "warn");
        }
        if (Date.now() - session.progressAt > 90000) {
          throw new RotateError("CLOUDFLARE_TIMEOUT", "Cloudflare 验证长时间未通过", { url });
        }
        await sleep(900);
        continue;
      }

      if (
        /incorrect email or password|incorrect password|wrong password|invalid email or password|email or password is incorrect|邮箱或密码不正确|密碼不正確|密码错误/i.test(
          lower,
        )
      ) {
        throw new RotateError("INVALID_CREDENTIALS", "邮箱或密码不正确");
      }
      if (/too many (?:failed )?(?:login )?attempts|too many requests|try again later|尝试次数过多|嘗試次數過多/i.test(lower)) {
        throw new RotateError("RATE_LIMITED", "OpenAI 返回尝试次数过多，请稍后再试");
      }
      if (/account (?:has been )?deactivated|your account has been disabled|account_deactivated|账号已停用|帳號已停用/i.test(lower)) {
        throw new RotateError("ACCOUNT_DEACTIVATED", "账号已停用");
      }
      if (/not available in your country|unsupported_country_region_territory|unsupported country|country, region, or territory not supported/i.test(lower)) {
        throw new RotateError("UNSUPPORTED_COUNTRY", "当前代理出口地区不受支持");
      }
      if (/we couldn'?t find an account|account does not exist|no account found with that email|找不到.*账号/i.test(lower)) {
        throw new RotateError("ACCOUNT_NOT_FOUND", "该邮箱没有对应的 OpenAI 账号");
      }
      if (/failed to send|unable to send|couldn'?t send.*(?:code|email)|发送失败/i.test(lower) && state.emailSubmitted && !state.passwordSubmitted) {
        throw new RotateError("EMAIL_SEND_FAILED", "OpenAI 未能发送验证邮件，请稍后重试或更换代理");
      }

      const emailInput = await firstVisible(page, EMAIL_SELECTORS);
      const passwordInput = await firstVisible(page, PASSWORD_SELECTORS);
      let otpFields = await collectVisibleOtpFields(page);
      const phoneInput = await firstVisible(page, 'input[type="tel"]:not([maxlength="1"])');

      // 代理闪断（ERR_CONNECTION_CLOSED）导致登录入口 JS 未加载、页面长期空白时自动重载恢复
      if (!text && !emailInput && !passwordInput && otpFields.length === 0 && !phoneInput) {
        if (!blankSince) blankSince = Date.now();
        if (Date.now() - blankSince > 10000 && blankReloads < 3) {
          blankReloads += 1;
          blankSince = Date.now();
          session.progressAt = Date.now();
          log(`登录页空白（疑似代理闪断），自动重新加载（${blankReloads}/3）`, "warn");
          try {
            await page.goto(endpoints.loginUrl, { waitUntil: "domcontentloaded", timeout: 60000 });
          } catch (error) {
            log(`重载登录页提示：${String(error.message || error).slice(0, 120)}`, "warn");
          }
          await page.waitForTimeout(1800);
          continue;
        }
      } else {
        blankSince = 0;
      }

      if (phoneInput && otpFields.length === 0) {
        if (
          state.phoneSubmitted &&
          isPhoneRejectedText(text) &&
          Date.now() - state.phoneSubmittedAt > 1500
        ) {
          if (state.phoneRetries < 5) {
            state.phoneRetries += 1;
            state.phoneSubmitted = false;
            state.lastPhoneError = `OpenAI 拒绝了刚才的手机号，请更换其他号码重试（页面提示：${text.slice(0, 140)}）`;
            session.progressAt = Date.now();
            log(`手机号被拒绝，准备换号重试（第 ${state.phoneRetries}/5 次）`, "warn");
          } else {
            throw new RotateError("PHONE_REJECTED", "手机号多次被 OpenAI 拒绝，请换号重试", { url });
          }
        }
        if (!state.phoneSubmitted) {
          setStep("login_2fa");
          await captureLiveShot("phone-required", true);
          const phoneRes = await askManual({
            kind: "phone_number",
            title: "请输入要绑定的手机号",
            prompt: "OpenAI 要求验证手机号，请输入带国家区号的完整国际号码（例如 +14155550123、+8613800138000）。",
            error: state.lastPhoneError,
          });
          checkCancel();
          const phoneValue = typeof phoneRes === "string" ? phoneRes : String(phoneRes?.phone || "");
          const channel = typeof phoneRes === "object" && phoneRes?.channel === "whatsapp" ? "whatsapp" : "sms";
          const currentPhoneInput = await firstVisible(page, 'input[type="tel"]:not([maxlength="1"])');
          if (!currentPhoneInput) {
            throw new RotateError("PHONE_INPUT_LOST", "手机号输入框已消失，请重试", { url });
          }
          await currentPhoneInput.click();
          await page.keyboard.press("Control+A").catch(() => {});
          await page.keyboard.press("Meta+A").catch(() => {});
          await page.keyboard.press("Backspace").catch(() => {});
          await currentPhoneInput.fill("").catch(() => {});
          await page.keyboard.type(phoneValue, { delay: 35 });
          await page.waitForTimeout(400);
          const enteredVal = (await currentPhoneInput.inputValue().catch(() => "")).replace(/[\s\-().]+/g, "");
          if (!enteredVal.endsWith(phoneValue.slice(-6))) {
            await currentPhoneInput.fill(phoneValue).catch(() => {});
            await page.waitForTimeout(300);
          }
          if (channel === "whatsapp") {
            await clickFirstMatching(page, [/^whatsapp$/i, /whatsapp/i]).catch(() => {});
            await page.waitForTimeout(250);
          } else {
            await clickFirstMatching(page, [/^text message$/i, /^sms$/i, /短信/]).catch(() => {});
            await page.waitForTimeout(200);
          }
          const clicked = await clickFirstMatching(
            page,
            [/^continue$/i, /^send code$/i, /^next$/i, /^verify$/i, /继续/, /发送/],
            { exclude: /cancel|back|取消|返回/i },
          );
          if (!clicked && !(await clickVisibleSubmit(page))) {
            await page.keyboard.press("Enter").catch(() => {});
          }
          state.phoneSubmitted = true;
          state.phoneSubmittedAt = Date.now();
          state.lastPhoneError = null;
          session.progressAt = Date.now();
          log("手机号已提交，等待跳转手机验证码输入页");
          await page.waitForTimeout(2200);
          continue;
        }
      }

      if (state.otpSubmitted && Date.now() - state.otpSubmittedAt > 1500 && isOtpRejectedText(text)) {
        if (state.otpRetries >= (state.otpKind === "email_otp" ? 3 : 2)) {
          if (state.forceManual) {
            throw new RotateError(
              state.otpKind === "email_otp" ? "EMAIL_OTP_REJECTED" : "OLD_2FA_REJECTED",
              state.otpKind === "email_otp" ? "邮箱验证码多次被拒绝" : "旧 2FA 验证码多次被拒绝，请检查旧 2FA 密钥或时间",
            );
          }
          state.forceManual = true;
          log("自动验证码多次被拒绝，转为人工输入", "warn");
        } else {
          state.otpRetries += 1;
        }
        state.otpSubmitted = false;
        state.lastError =
          state.otpKind === "email_otp"
            ? "邮箱验证码不正确或已过期，请使用最新的验证码"
            : "旧 2FA 验证码不正确或已过期，请使用最新的 6 位验证码";
        log(`${state.lastError}（第 ${state.otpRetries} 次重试）`, "warn");
        if (state.otpKind === "totp") {
          const remaining = totpRemainingSeconds({
            period: Number(getActiveTotp()?.period || 30),
          });
          await sleep((remaining + 1) * 1000);
        }
        session.progressAt = Date.now();
        continue;
      }

      // Already on the ChatGPT app (logged in), with no auth forms present.
      if (!emailInput && !passwordInput && otpFields.length === 0) {
        if (isWorkspaceSelectionPage(url, text)) {
          await captureLiveShot("workspace-select", true);
          const picked = await pickPersonalWorkspace(page);
          if (picked) {
            await page.waitForTimeout(500);
            await clickFirstMatching(page, [/^continue$/i, /^confirm$/i, /^next$/i, /^继续$/]).catch(() => {});
            log(`检测到工作区选择页，首登改 2FA 默认进入个人空间（${picked}）`);
            session.progressAt = Date.now();
            await page.waitForTimeout(1800);
            continue;
          }
        }
        const onLoginHandoff =
          /\/auth\/login|\/log-?in|oauth\/authorize/i.test(url) &&
          !isAppPage(url, endpoints);
        const clickedLogin = await clickFirstMatching(
          page,
          [
            /^log in$/i,
            /^sign in$/i,
            /^log in to chatgpt$/i,
            /^log in with chatgpt$/i,
            /^continue with chatgpt$/i,
            ...(onLoginHandoff
              ? [/^continue$/i, /^allow$/i, /^authorize$/i, /^approve$/i]
              : []),
            /^登录$/,
            /^登入$/,
          ],
          { timeoutMs: 4000 },
        );
        if (clickedLogin) {
          log(`点击入口页“${clickedLogin}”进入登录页`);
          session.progressAt = Date.now();
          await page.waitForTimeout(1800);
          continue;
        }
        if (isAppPage(url, endpoints)) {
          if (!looksLikeLoginPage(text)) {
            log("登录成功，已进入 ChatGPT");
            await captureLiveShot("logged-in", true);
            return;
          }
        }
      }

      if (emailInput && (!state.emailSubmitted || (Date.now() - state.emailAt > 12000 && !state.passwordSubmitted && otpFields.length === 0))) {
        if (state.lastStep !== "email") {
          state.lastStep = "email";
          log("填写邮箱地址");
          await captureLiveShot("email", true);
        }
        try {
          await emailInput.fill(secrets.email, { timeout: 8000 });
        } catch (error) {
          log(`邮箱输入框刷新，稍后重试填写：${String(error.message || error).slice(0, 80)}`, "warn");
          await page.waitForTimeout(650);
          session.progressAt = Date.now();
          continue;
        }
        await page.waitForTimeout(180);
        const intentButton = await firstVisible(page, 'button[name="intent"][value="email"]').catch(() => null);
        if (intentButton) {
          await intentButton.click({ timeout: 6000 }).catch(() => {});
        } else {
          const clicked =
            (await clickFirstMatching(page, [/^continue$/i, /^next$/i, /^log in$/i, /^sign in$/i, /继续/, /下一步/], {
              timeoutMs: 5000,
            })) || null;
          if (!clicked && !(await clickVisibleSubmit(page))) {
            await page.keyboard.press("Enter").catch(() => {});
          }
        }
        state.emailSubmitted = true;
        state.emailAt = Date.now();
        session.progressAt = Date.now();
        log("邮箱已提交，等待密码或下一步");
        await page.waitForTimeout(1800);
        continue;
      }

      if (state.emailSubmitted && !passwordInput && !state.passwordSubmitted && !state.passwordLinkClicked && !otpFields.length) {
        const clicked = await clickFirstMatching(
          page,
          [
            /^log in with (?:a )?password(?: instead)?$/i,
            /^use (?:a )?password(?: instead)?$/i,
            /^continue with password$/i,
            /^sign in with password$/i,
            /^password$/i,
            /使用密码登录/,
            /用密码登录/,
          ],
          { exclude: /forgot|reset|忘记|重置/i },
        );
        if (clicked) {
          state.passwordLinkClicked = true;
          session.progressAt = Date.now();
          log(`切换到密码登录方式（${clicked}）`);
          await page.waitForTimeout(1300);
          continue;
        }
      }

      if (passwordInput && state.emailSubmitted && !state.passwordSubmitted) {
        if (state.lastStep !== "password") {
          state.lastStep = "password";
          log("填写密码");
          await captureLiveShot("password", true);
        }
        try {
          await passwordInput.fill(secrets.password, { timeout: 8000 });
        } catch (error) {
          log(`密码输入框刷新，稍后重试填写：${String(error.message || error).slice(0, 80)}`, "warn");
          await page.waitForTimeout(650);
          session.progressAt = Date.now();
          continue;
        }
        await page.waitForTimeout(180);
        const clicked = await clickFirstMatching(
          page,
          [/^continue$/i, /^log in$/i, /^sign in$/i, /^next$/i, /继续/, /登录/],
          { exclude: /cancel|back|取消|返回/i },
        );
        if (!clicked && !(await clickVisibleSubmit(page))) {
          await page.keyboard.press("Enter").catch(() => {});
        }
        state.passwordSubmitted = true;
        state.passwordAt = Date.now();
        session.progressAt = Date.now();
        log("密码已提交，等待 2FA 或下一步验证");
        await page.waitForTimeout(1900);
        continue;
      }

      if (passwordInput && state.passwordSubmitted && Date.now() - state.passwordAt > 12000) {
        const clicked = await clickFirstMatching(page, [/^continue$/i, /^log in$/i, /^sign in$/i]);
        if (clicked) {
          state.passwordAt = Date.now();
          await page.waitForTimeout(1500);
          continue;
        }
      }

      otpFields = await collectVisibleOtpFields(page);
      otpFields = otpFields || [];

      if (otpFields.length > 0) {
        let kind = isSmsOtpChallenge(text, url, state) ? "sms_otp" : classifyChallenge(text, url);
        const activeTotp = getActiveTotp();
        if (kind === "unknown") {
          if (activeTotp?.secret) kind = "totp";
          else if (session.mail?.configured) kind = "email_otp";
          else kind = "totp";
        }
        // OpenAI may default a fresh web login to an email one-time code even
        // when the account has a password + authenticator app. Its "Check your
        // inbox" page exposes "Continue with password"; switch to that path
        // instead of waiting for mailbox access when no mailbox URL is set.
        if (kind === "email_otp" && !state.otpSubmitted && !state.passwordSwitchAttempted) {
          const passwordSwitch = await clickFirstMatching(
            page,
            [
              /^continue with password$/i,
              /^log in with (?:a )?password(?: instead)?$/i,
              /^use (?:a )?password(?: instead)?$/i,
              /^sign in with password$/i,
              /^password$/i,
              /使用密码登录/,
              /用密码登录/,
            ],
            { exclude: /forgot|reset|忘记|重置/i },
          );
          if (passwordSwitch) {
            state.passwordSwitchAttempted = true;
            state.emailSubmitted = true;
            state.passwordSubmitted = false;
            state.otpSubmitted = false;
            state.otpKind = null;
            state.lastError = null;
            session.progressAt = Date.now();
            log(`邮箱验证码页提供密码入口，切换为密码登录（${passwordSwitch}）`);
            // The loading spinner on "Continue with password" can take several
            // seconds through a slow proxy; wait for the password form instead
            // of re-reading the still-visible email-code screen.
            const switchStartedAt = Date.now();
            while (Date.now() - switchStartedAt < 18000) {
              checkCancel();
              if (await firstVisible(page, PASSWORD_SELECTORS)) break;
              await sleep(450);
            }
            await page.waitForTimeout(500);
            continue;
          }
        }
        // Prefer the authenticator when the account has an old TOTP secret but
        // the UI defaulted to an email code, and no mailbox URL is available.
        if (
          kind === "email_otp" &&
          activeTotp?.secret &&
          !session.mail?.configured &&
          !state.triedAnotherMethod &&
          !state.otpSubmitted
        ) {
          const more = await clickFirstMatching(page, [/try another method/i, /more options/i, /other methods/i, /其他验证方式/, /尝试其他方式/]);
          if (more) {
            state.triedAnotherMethod = true;
            await page.waitForTimeout(900);
            const auth = await clickFirstMatching(page, [
              /use (?:an? )?authenticator app/i,
              /enter (?:a )?code from (?:your )?authenticator/i,
              /^authenticator app$/i,
              /身份验证器/,
              /验证器应用/,
            ]);
            if (auth) log(`已切换到验证器 App（${auth}）`);
            await page.waitForTimeout(1200);
            continue;
          }
        }
        // If no TOTP secret was supplied but the page defaults to authenticator,
        // try switching to email when a mailbox URL exists.
        if (
          kind === "totp" &&
          !activeTotp?.secret &&
          session.mail?.configured &&
          !state.triedAnotherMethod &&
          !state.otpSubmitted
        ) {
          const more = await clickFirstMatching(page, [/try another method/i, /more options/i, /other methods/i, /其他验证方式/]);
          if (more) {
            state.triedAnotherMethod = true;
            await page.waitForTimeout(900);
            const emailChoice = await clickFirstMatching(page, [
              /email(?: me)? (?:a )?code/i,
              /send (?:a )?code to (?:my )?email/i,
              /^email$/i,
              /邮箱/,
              /电子邮件/,
            ]);
            if (emailChoice) log(`已切换到邮箱验证码（${emailChoice}）`);
            await page.waitForTimeout(1200);
            continue;
          }
        }
        if (state.otpKind !== kind) {
          state.otpKind = kind;
          state.otpSubmitted = false;
          state.otpRetries = 0;
          state.forceManual = false;
        }
        if (!state.otpSubmitted) {
          setStep("login_2fa");
          if (Date.now() - lastOtpLogAt > 3000) {
            lastOtpLogAt = Date.now();
            log(kind === "email_otp" ? "检测到邮箱验证码验证" : "检测到 2FA 验证码验证");
          }
          await captureLiveShot("waiting-login-otp", true);
          const code = await obtainCodeForChallenge(kind, state, { page, source: "login" });
          checkCancel();
          const currentFields = await collectVisibleOtpFields(page);
          await submitOtpCode(page, currentFields, code);
          state.otpSubmitted = true;
          state.otpSubmittedAt = Date.now();
          if (kind === "sms_otp") state.smsOtpSubmitted = true;
          state.lastError = null;
          session.progressAt = Date.now();
          log(
            kind === "sms_otp"
              ? "手机短信验证码已提交"
              : kind === "email_otp"
                ? "邮箱验证码已提交"
                : "旧 2FA 验证码已提交",
          );
          await page.waitForTimeout(1900);
          continue;
        }
      }

      // Choose a verification method when the UI shows a challenge picker.
      if (!otpFields.length && state.passwordSubmitted && !state.otpSubmitted) {
        const activeTotp = getActiveTotp();
        const authenticatorChoice = await clickFirstMatching(
          page,
          [
            /^use (?:an? )?authenticator app$/i,
            /^enter (?:a )?code from (?:your )?authenticator app$/i,
            /^authenticator app$/i,
            /^use (?:an? )?authentication app$/i,
            /使用验证器/,
            /身份验证器/,
          ],
          { exclude: /set up|add|设置|添加/i },
        );
        if (authenticatorChoice && activeTotp?.secret) {
          log(`选择验证方式：${authenticatorChoice}`);
          session.progressAt = Date.now();
          await page.waitForTimeout(1300);
          continue;
        }
        if (!activeTotp?.secret && session.mail?.configured) {
          const emailChoice = await clickFirstMatching(
            page,
            [/email(?: me)? (?:a )?(?:code|link)/i, /send (?:a )?code to email/i, /^email$/i, /邮箱验证码/, /通过邮箱/],
            { exclude: /change|edit|更改/i },
          );
          if (emailChoice) {
            log(`选择验证方式：${emailChoice}`);
            session.progressAt = Date.now();
            await page.waitForTimeout(1300);
            continue;
          }
        }
        if (!state.triedAnotherMethod && /try another method/i.test(text)) {
          const more = await clickFirstMatching(page, [/try another method/i]);
          if (more) {
            state.triedAnotherMethod = true;
            await page.waitForTimeout(800);
            continue;
          }
        }
      }

      if (/passkey|security key|硬件安全密钥/i.test(text) && /verify|authenticate|sign in|continue/i.test(text) && !otpFields.length) {
        if (!state.passkeySeenAt) state.passkeySeenAt = Date.now();
        if (Date.now() - state.passkeySeenAt > 12000) {
          const more = await clickFirstMatching(page, [/try another method/i, /use another method/i, /more options/i]);
          if (more) {
            state.passkeySeenAt = Date.now();
            await page.waitForTimeout(900);
            continue;
          }
          throw new RotateError("UNSUPPORTED_2FA_METHOD", "当前页面要求 Passkey/安全密钥，未提供可用的 TOTP 或邮箱验证入口", { url });
        }
      }

      if (/\/create-account|\/signup/i.test(url) || /\bcreate an account\b|\bsign up for chatgpt\b/i.test(text)) {
        throw new RotateError("SIGNUP_REQUIRED", "该邮箱进入注册/新建账号流程，不是已有账号登录", { url });
      }
      if (/\/about-you|tell us about yourself/i.test(`${url} ${text}`)) {
        throw new RotateError("UNEXPECTED_ONBOARDING", "登录后进入资料完善引导页，不是已有账号", { url });
      }

      await captureLiveShot("login-progress", false);
      if (Date.now() - session.progressAt > 65000) {
        if (Date.now() - lastStuckLogAt > 10000) {
          lastStuckLogAt = Date.now();
          log(
            `登录流程等待较久，当前页面：${text.slice(0, 120) || "(空白页)"}`,
            "warn",
          );
        }
      }
      if (Date.now() - session.progressAt > 110000) {
        throw new RotateError("LOGIN_STUCK", "登录流程长时间没有可识别的进展", {
          url,
          text: text.slice(0, 280),
        });
      }
      await sleep(750);
    }
    throw new RotateError("LOGIN_TIMEOUT", "登录超时，未进入 ChatGPT");
  }

  async function ensureSecurityPage({ navigate = true } = {}) {
    const page = session.page;
    if (navigate) {
      setStep("security");
      log("打开 ChatGPT 安全设置");
      try {
        await page.goto(endpoints.securityUrl, { waitUntil: "domcontentloaded", timeout: 60000 });
      } catch (error) {
        log(`安全设置入口导航提示：${String(error.message || error).slice(0, 140)}`, "warn");
      }
      await page.waitForTimeout(900);
    }
    const startedAt = Date.now();
    const maxWaitMs = 85000;
    let lastWaitLogAt = 0;
    let lastClickAt = 0;
    let navRetries = 0;
    let lastSnap = { url: page.url(), text: "" };
    while (Date.now() - startedAt < maxWaitMs && Date.now() < session.deadline) {
      checkCancel();
      const snap = await pageSnapshot(page);
      lastSnap = snap;
      if (looksLikeSecurityPage(snap.url, snap.text)) {
        if (String(env.MFA_DEBUG_DUMP || "") === "1") {
          try {
            const debugDir = path.join(dataDir, "debug");
            fs.mkdirSync(debugDir, { recursive: true, mode: 0o700 });
            fs.writeFileSync(path.join(debugDir, `${job.id}-security.txt`), snap.text, { mode: 0o600 });
            fs.writeFileSync(path.join(debugDir, `${job.id}-security.html`), await page.content(), { mode: 0o600 });
          } catch {}
        }
        await captureLiveShot("security-settings", true);
        return snap;
      }
      if (looksLikeCloudflare(snap.url, snap.text)) {
        if (Date.now() - lastWaitLogAt > 10000) {
          lastWaitLogAt = Date.now();
          log("安全设置前的 Cloudflare 人机验证仍在进行…", "warn");
        }
        await sleep(1000);
        continue;
      }
      if (isWorkspaceSelectionPage(snap.url, snap.text)) {
        await captureLiveShot("workspace-select", true);
        const picked = await pickPersonalWorkspace(page);
        if (picked) {
          await page.waitForTimeout(500);
          await clickFirstMatching(page, [/^continue$/i, /^confirm$/i, /^next$/i, /^继续$/]).catch(() => {});
          log(`安全设置前遇到工作区选择页，自动进入个人空间（${picked}）`);
          await page.waitForTimeout(1800);
          continue;
        }
      }
      const passwordInput = await firstVisible(page, PASSWORD_SELECTORS);
      const emailInput = await firstVisible(page, EMAIL_SELECTORS);
      if (passwordInput || emailInput) {
        throw new RotateError("SESSION_NOT_LOGGED_IN", "打开安全设置时被重定向到登录页，登录态未保持", { url: snap.url });
      }
      if (!snap.text && Date.now() - startedAt > 18000 && navRetries < 2) {
        navRetries += 1;
        log(`安全设置页面空白，重新加载（${navRetries}/2）`, "warn");
        try {
          await page.goto(endpoints.securityUrl, { waitUntil: "domcontentloaded", timeout: 60000 });
        } catch {}
        await sleep(1500);
        continue;
      }
      const looksLoading =
        !snap.text ||
        (/loading settings|loading|加载中|加载设置|skip to content/i.test(snap.text) && snap.text.length < 160);
      if (!looksLoading && Date.now() - lastClickAt > 6500) {
        lastClickAt = Date.now();
        const settingsClicked = await clickFirstMatching(
          page,
          [/^settings$/i, /^设置$/, /^設定$/],
          { exclude: /personal|workspace|account|个人|工作区/i },
        );
       if (settingsClicked) {
          log(`点击“${settingsClicked}”打开设置`);
          await page.waitForTimeout(1200);
          continue;
        }
        const tabClicked = await clickFirstMatching(
          page,
          [/^security and login$/i, /^security & login$/i, /^security$/i, /^安全与登录$/, /^安全性和登录$/, /^安全$/, /^安全與登入$/],
          { exclude: /privacy|data|隐私|数据/i },
        );
        if (tabClicked) {
          log(`选择安全设置页签：${tabClicked}`);
          await page.waitForTimeout(1400);
          continue;
        }
      }
      if (Date.now() - lastWaitLogAt > 10000) {
        lastWaitLogAt = Date.now();
        log(`安全设置页面仍在加载：${snap.text.slice(0, 100) || "(空白页)"}`, "warn");
      }
      await captureLiveShot("security-loading", false);
      await sleep(1000);
    }
    const snap = await pageSnapshot(page).catch(() => lastSnap);
    if (looksLikeSecurityPage(snap.url, snap.text)) return snap;
    throw new RotateError("SECURITY_PAGE_NOT_FOUND", "未能打开 ChatGPT 的 Security and login 设置页", {
      url: snap.url,
      text: snap.text.slice(0, 280),
    });
  }

  async function completeSecurityProof(state, options = {}) {
    const page = session.page;
    const startedAt = Date.now();
    const timeoutMs = Number(options.timeoutMs || 90000);
    let lastCloudflareLogAt = 0;
    let lastConfirmAt = 0;
    while (Date.now() < session.deadline && Date.now() - startedAt < timeoutMs) {
      checkCancel();
      const snap = await pageSnapshot(page);
      const { url, text } = snap;
      if (looksLikeCloudflare(url, text)) {
        if (Date.now() - lastCloudflareLogAt > 9000) {
          lastCloudflareLogAt = Date.now();
          log("等待 Cloudflare 人机验证…", "warn");
        }
        await sleep(900);
        continue;
      }
      if (typeof options.isDone === "function") {
        const done = await options.isDone(snap, state);
        if (done) return { done: true, snap };
      }
      if (state.submitted && Date.now() - state.submittedAt > 1500 && isOtpRejectedText(text)) {
        if (state.retries >= 2) {
          throw new RotateError(
            state.otpKind === "email_otp" ? "EMAIL_OTP_REJECTED" : "TOTP_REJECTED",
            state.otpKind === "email_otp" ? "邮箱验证码多次被拒绝" : "验证码多次被拒绝",
          );
        }
        state.retries += 1;
        state.submitted = false;
        state.forceManual = true;
        state.lastError = "验证码不正确或已过期，请使用最新验证码重试";
        log(`${state.lastError}（第 ${state.retries}/2 次重试）`, "warn");
        session.progressAt = Date.now();
        continue;
      }

      const otpFields = await collectVisibleOtpFields(page);
      if (otpFields.length > 0) {
        let kind = isSmsOtpChallenge(text, url, state) ? "sms_otp" : classifyChallenge(text, url);
        const active = getActiveTotp();
        if (kind === "unknown") {
          kind = active?.secret ? "totp" : session.mail?.configured ? "email_otp" : "totp";
        }
        if (state.otpKind !== kind) {
          state.otpKind = kind;
          state.submitted = false;
          state.retries = 0;
        }
        if (!state.submitted) {
          await captureLiveShot("proof-otp", true);
          const code = await obtainCodeForChallenge(kind, state, { page, source: options.source || "proof" });
          const currentFields = await collectVisibleOtpFields(page);
          await submitOtpCode(page, currentFields, code);
          state.submitted = true;
          state.submittedAt = Date.now();
          state.lastError = null;
          session.progressAt = Date.now();
          log(kind === "email_otp" ? "已提交邮箱验证码" : "已提交 2FA 验证码");
          await page.waitForTimeout(1800);
          continue;
        }
      } else {
        const passwordInput = await firstVisible(page, PASSWORD_SELECTORS);
        if (passwordInput && options.allowPassword !== false && Date.now() - state.passwordSubmittedAt > 10000) {
          await passwordInput.fill(secrets.password, { timeout: 7000 }).catch(() => {});
          state.passwordSubmittedAt = Date.now();
          const clicked = await clickFirstMatching(
            page,
            [/^continue$/i, /^confirm$/i, /^verify$/i, /^turn off$/i, /^remove$/i, /^next$/i, /继续/, /确认/, /验证/],
            { exclude: /cancel|back|forgot|取消|返回|忘记/i },
          );
          if (!clicked && !(await clickVisibleSubmit(page))) {
            await page.keyboard.press("Enter").catch(() => {});
          }
          log("已提交账号密码用于安全验证");
          session.progressAt = Date.now();
          await page.waitForTimeout(1600);
          continue;
        }
        if (Date.now() - lastConfirmAt > 2200) {
          const confirmClicked = await clickFirstMatching(
            page,
            options.confirmRegexes || [
              /^continue$/i,
              /^confirm$/i,
              /^verify$/i,
              /^next$/i,
              /^done$/i,
              /^turn off$/i,
              /^disable$/i,
              /^remove$/i,
              /^delete$/i,
              /继续/,
              /确认/,
              /关闭/,
            ],
            { exclude: /cancel|back|close|keep|保留|取消|返回/i },
          );
          if (confirmClicked) {
            lastConfirmAt = Date.now();
            session.progressAt = Date.now();
            log(`确认安全操作（${confirmClicked}）`);
            await page.waitForTimeout(1500);
            continue;
          }
        }
      }
      await captureLiveShot("security-proof", false);
      await page.waitForTimeout(700);
    }
    throw new RotateError(
      options.timeoutCode || "SECURITY_PROOF_TIMEOUT",
      options.timeoutMessage || "安全验证步骤超时",
    );
  }

  async function disableExistingAuthenticator() {
    const page = session.page;
    setStep("disable_old_2fa");
    await scrollToSection(page, /Multi-factor authentication|多因素身份验证|多重要素驗證/i);
    await page.waitForTimeout(500);
    let snap = await pageSnapshot(page);
    let authState = await waitForAuthenticatorState(page, 12000);
    if (authState === "disabled") {
      log("Authenticator app 尚未启用，跳过关闭旧 2FA");
      hooks.onCheckpoint?.({ oldTotpDisabled: true, oldTotpSkipped: true });
      session.activeTotp = null;
      return { disabled: false, skipped: true };
    }
    if (authState === "unknown") {
      if (!/authenticator app|身份验证器|验证器应用|認証アプリ|use an authenticator code/i.test(snap.text)) {
        throw new RotateError("AUTHENTICATOR_ROW_NOT_FOUND", "安全设置中未找到 Authenticator app 选项", {
          url: snap.url,
          text: snap.text.slice(0, 280),
        });
      }
      throw new RotateError("MFA_STATE_UNKNOWN", "无法识别 Authenticator app 当前是否已启用", {
        url: snap.url,
        text: snap.text.slice(0, 280),
      });
    }

    let viaSwitch = false;
    const authSwitch = await readAuthenticatorSwitch(page);
    if (authSwitch.found && authSwitch.checked) {
      viaSwitch = true;
      log("关闭旧 Authenticator：关闭 Authenticator app 开关");
      await page.locator('[data-fpmfa-auth-switch="1"]').first().click({ timeout: 8000 });
      await page.waitForTimeout(1100);
    }
    if (!viaSwitch) {
      let disableHit = await findScopedAction(page, AUTH_SECTION_PATTERN, DISABLE_ACTIONS);
      if (!disableHit) {
        // Alternate layout: an actions icon ("Authenticator app actions")
        // whose dropdown contains the destructive Remove menu item.
        const manageHit = await findScopedAction(page, AUTH_SECTION_PATTERN, MANAGE_ACTIONS);
        if (manageHit) {
          log(`打开验证器管理（${manageHit.label}）`);
          await clickScopedHit(page, manageHit);
          await page.waitForTimeout(900);
        } else {
          const row = await clickFirstMatching(
            page,
            [/^authenticator app\b/i, /^authenticator$/i, /^身份验证器(?:应用)?$/i, /^验证器应用$/, /^認証アプリ$/],
            { exclude: /set up|add|设置|添加/i },
          );
          if (row) {
            log(`打开验证器管理（${row}）`);
            await page.waitForTimeout(1000);
          }
        }
        disableHit =
          (await findScopedAction(page, AUTH_SECTION_PATTERN, DISABLE_ACTIONS)) ||
          (await findScopedAction(page, /Turn off|Remove|Manage|Verify|Authenticator|验证器|停用|移除|确认/i, DISABLE_ACTIONS));
        if (!disableHit) {
          authState = await waitForAuthenticatorState(page, 3000);
          if (authState === "disabled") {
            await page.keyboard.press("Escape").catch(() => {});
            log("Authenticator app 尚未启用，跳过关闭旧 2FA");
            hooks.onCheckpoint?.({ oldTotpDisabled: true, oldTotpSkipped: true });
            session.activeTotp = null;
            return { disabled: false, skipped: true };
          }
          throw new RotateError("MFA_REMOVE_ACTION_NOT_FOUND", "已识别到旧验证器处于启用状态，但未找到 Remove / Turn off 入口", {
            url: snap.url,
            text: snap.text.slice(0, 280),
          });
        }
      }
      log(`关闭旧 Authenticator：点击“${disableHit.label}”`);
      await clickScopedHit(page, disableHit);
      await page.waitForTimeout(1100);
    }
    const state = newProofState();
    const result = await completeSecurityProof(state, {
      source: "disable",
      timeoutMs: 95000,
      timeoutCode: "MFA_DISABLE_TIMEOUT",
      timeoutMessage: "关闭旧 2FA 超时，未检测到关闭完成",
      confirmRegexes: [
        /^turn off$/i,
        /^disable$/i,
        /^remove$/i,
        /^delete$/i,
        /^turn off authenticator(?: app)?$/i,
        /^remove authenticator(?: app)?$/i,
        /^confirm$/i,
        /^continue$/i,
        /^verify$/i,
        /^next$/i,
        /^done$/i,
        /^关闭$/,
        /^停用$/,
        /^移除$/,
        /^确认$/,
        /^继续$/,
        /^确认关闭$/,
      ],
      isDone: async () => {
        if (await hasVisibleAuthDialog(page)) return false;
        if (await isAuthenticatorDisabled(page)) return true;
        return false;
      },
    });
    if (result.done) {
      await page.waitForTimeout(500);
      log("旧 Authenticator 已关闭", "success");
      hooks.onCheckpoint?.({ oldTotpDisabled: true });
      session.activeTotp = null;
      await captureLiveShot("old-2fa-disabled", true);
      return { disabled: true, skipped: false };
    }
    return { disabled: false, skipped: false };
  }

  async function enableNewAuthenticator() {
    const page = session.page;
    setStep("enable_new_2fa");
    await scrollToSection(page, /Multi-factor authentication|多因素身份验证|多重要素驗證/i);
    await page.waitForTimeout(400);
    const stateAtEnable = await waitForAuthenticatorState(page, 10000);
    if (stateAtEnable === "enabled") {
      throw new RotateError(
        "OLD_2FA_STILL_ENABLED",
        "准备开启新 2FA 时仍检测到旧验证器已启用，已停止操作以避免重复绑定",
      );
    }
    let viaSwitch = false;
    const authSwitch = await readAuthenticatorSwitch(page);
    if (authSwitch.found && !authSwitch.checked) {
      viaSwitch = true;
      log("开启新 2FA：打开 Authenticator app 开关");
      await page.locator('[data-fpmfa-auth-switch="1"]').first().click({ timeout: 8000 });
      await page.waitForTimeout(1100);
    }
    if (!viaSwitch) {
      let setupHit = await findScopedAction(page, AUTH_SECTION_PATTERN, ENABLE_ACTIONS);
      if (!setupHit) {
        const manageHit = await findScopedAction(page, AUTH_SECTION_PATTERN, MANAGE_ACTIONS);
        if (manageHit) {
          log(`打开验证器设置（${manageHit.label}）`);
          await clickScopedHit(page, manageHit);
          await page.waitForTimeout(1000);
          setupHit = await findScopedAction(page, AUTH_SECTION_PATTERN, ENABLE_ACTIONS);
        }
      }
      if (!setupHit) {
        const row = await clickFirstMatching(
          page,
          [/^authenticator app\b/i, /^authenticator$/i, /^身份验证器(?:应用)?$/i, /^验证器应用$/, /^認証アプリ$/],
          { exclude: /turn off|remove|disable|关闭|移除|停用/i },
        );
        if (row) {
          log(`打开验证器设置（${row}）`);
          await page.waitForTimeout(1000);
          setupHit =
            (await findScopedAction(page, AUTH_SECTION_PATTERN, ENABLE_ACTIONS)) ||
            (await findScopedAction(page, /Turn on|Set up|Enable|Authenticator|启用|设置|验证器/i, ENABLE_ACTIONS));
        }
      }
      if (!setupHit && !(await pageHasSetupUi(page))) {
        const clicked = await clickFirstMatching(
          page,
          [
            /^set up$/i,
            /^enable$/i,
            /^turn on$/i,
            /^add$/i,
            /^set up authenticator(?: app)?$/i,
            /^use an authenticator code$/i,
            /^use an authenticator/i,
            /^使用.*(?:身份)?验证器/,
            /^设置验证器$/,
            /^添加验证器$/,
            /^启用$/,
          ],
          { exclude: /passkey|sms|whatsapp|text message|短信|通行密钥/i },
        );
        if (clicked) {
          log(`开启新 2FA：点击“${clicked}”`);
          await page.waitForTimeout(1100);
        }
      } else if (setupHit) {
        log(`开启新 2FA：点击“${setupHit.label}”`);
        await clickScopedHit(page, setupHit);
        await page.waitForTimeout(1100);
      }
    }

    // Phase 1: reach the setup panel and extract the new TOTP secret.
    let newTotp = null;
    const setupStartedAt = Date.now();
    const proofState = newProofState();
    let lastClickAt = 0;
    let lastCloudflareLogAt = 0;
    while (!newTotp && Date.now() - setupStartedAt < 90000 && Date.now() < session.deadline) {
      checkCancel();
      const snap = await pageSnapshot(page);
      if (looksLikeCloudflare(snap.url, snap.text)) {
        if (Date.now() - lastCloudflareLogAt > 9000) {
          lastCloudflareLogAt = Date.now();
          log("等待 Cloudflare 人机验证…", "warn");
        }
        await sleep(900);
        continue;
      }
      const found = await extractSetupTotp(page, log);
      if (found) {
        newTotp = found;
        break;
      }
      const otpFields = await collectVisibleOtpFields(page);
      const setupUi = await pageHasSetupUi(page);
      if (!setupUi && otpFields.length > 0) {
        let kind = classifyChallenge(snap.text, snap.url);
        const active = getActiveTotp();
        if (kind === "unknown") kind = active?.secret ? "totp" : session.mail?.configured ? "email_otp" : "totp";
        if (proofState.otpKind !== kind) {
          proofState.otpKind = kind;
          proofState.submitted = false;
        }
        if (proofState.submitted && Date.now() - proofState.submittedAt > 1500 && isOtpRejectedText(snap.text)) {
          proofState.submitted = false;
          proofState.retries += 1;
          proofState.forceManual = true;
          proofState.lastError = "验证码被拒绝，请使用最新验证码";
        }
        if (!proofState.submitted) {
          const code = await obtainCodeForChallenge(kind, proofState, {
            page,
            source: "enable_identity_check",
          });
          await submitOtpCode(page, await collectVisibleOtpFields(page), code);
          proofState.submitted = true;
          proofState.submittedAt = Date.now();
          session.progressAt = Date.now();
          log(kind === "email_otp" ? "已提交开启 2FA 前的邮箱验证码" : "已提交开启 2FA 前的身份验证码");
          await page.waitForTimeout(1600);
          continue;
        }
      }
      if (!proofState.submitted || Date.now() - proofState.submittedAt > 2500) {
        const passwordInput = await firstVisible(page, PASSWORD_SELECTORS);
        if (passwordInput && Date.now() - proofState.passwordSubmittedAt > 10000) {
          await passwordInput.fill(secrets.password, { timeout: 7000 }).catch(() => {});
          proofState.passwordSubmittedAt = Date.now();
          const clicked = await clickFirstMatching(
            page,
            [/^continue$/i, /^confirm$/i, /^verify$/i, /^next$/i, /继续/, /确认/, /验证/],
            { exclude: /cancel|forgot|取消|忘记/i },
          );
          if (!clicked && !(await clickVisibleSubmit(page))) {
            await page.keyboard.press("Enter").catch(() => {});
          }
          log("已提交账号密码用于开启 2FA 前的安全验证");
          await page.waitForTimeout(1400);
          continue;
        }
        if (!otpFields.length && !passwordInput && Date.now() - lastClickAt > 1800) {
          const clicked = await clickFirstMatching(
            page,
            [
              /^set up$/i,
              /^set up authenticator(?: app)?$/i,
              /^use an authenticator code$/i,
              /^use an authenticator/i,
              /^authenticator app$/i,
              /^continue$/i,
              /^next$/i,
              /^get started$/i,
              /^begin setup$/i,
              /^turn on$/i,
              /^enable$/i,
              /^add$/i,
              /^configure$/i,
              /^继续$/,
              /^下一步$/,
              /^设置$/,
              /^启用$/,
            ],
            { exclude: /cancel|back|close|passkey|sms|whatsapp|text message|取消|返回|短信|通行密钥/i },
          );
          if (clicked) {
            lastClickAt = Date.now();
            session.progressAt = Date.now();
            log(`继续 2FA 设置流程（${clicked}）`);
            await page.waitForTimeout(1400);
            continue;
          }
        }
      }
      await captureLiveShot("setup-2fa", false);
      await page.waitForTimeout(700);
    }
    if (!newTotp) {
      const snap = await pageSnapshot(page);
      throw new RotateError("TOTP_SECRET_NOT_FOUND", "已进入 2FA 设置流程，但未能提取到新的 TOTP 密钥", {
        url: snap.url,
        text: snap.text.slice(0, 300),
      });
    }

    const issuer = newTotp.issuer || "OpenAI";
    const accountName = newTotp.accountName || job.email;
    log(
      `已提取新 TOTP 密钥：${maskSecret(newTotp.secret)}（${newTotp.digits} 位 / ${newTotp.period} 秒 / ${String(newTotp.algorithm).toUpperCase()}，来源：${newTotp.source || "dom"}）`,
      "success",
    );
    hooks.onCheckpoint?.({
      newTotpSecret: newTotp.secret,
      newTotpDigits: newTotp.digits,
      newTotpPeriod: newTotp.period,
      newTotpAlgorithm: newTotp.algorithm,
      newTotpIssuer: issuer,
      newTotpAccount: accountName,
      newTotpCapturedAt: nowIso(),
    });
    await captureLiveShot("new-totp-secret", true);

    // Phase 2: bind the new secret with a fresh code and capture recovery codes.
    setStep("bind_new_2fa");
    const bindState = {
      submitted: false,
      submittedAt: 0,
      retries: 0,
      lastError: null,
    };
    let recoveryCodes = [];
    let accepted = false;
    const bindStartedAt = Date.now();
    let lastActionAt = 0;
    while (Date.now() - bindStartedAt < 130000 && Date.now() < session.deadline) {
      checkCancel();
      const snap = await pageSnapshot(page);
      if (looksLikeCloudflare(snap.url, snap.text)) {
        await sleep(900);
        continue;
      }
      const codes = await extractRecoveryCodes(page);
      if (codes.length >= 4 && recoveryCodes.length === 0) {
        recoveryCodes = codes;
        hooks.onCheckpoint?.({
          recoveryCodes,
          recoveryCodesCapturedAt: nowIso(),
        });
        log(`已捕获 ${codes.length} 个恢复码`, "success");
        await captureLiveShot("recovery-codes", true);
      }
      const onSecurityPageNow = looksLikeSecurityPage(snap.url, snap.text);
      const setupDialogOpen = await hasVisibleAuthDialog(page);
      const successInterstitial =
        bindState.submitted &&
        /Authenticator app added|Add backup method|set up text messages as a backup|Keep your authenticator app secure/i.test(
          snap.text,
        );
      if (!setupDialogOpen && !successInterstitial && bindState.submitted && onSecurityPageNow && (await isAuthenticatorEnabled(page))) {
        if (recoveryCodes.length === 0) {
          log("新 Authenticator 已启用，但当前页面未显示恢复码", "warn");
        }
        accepted = true;
        break;
      }
      // Current guided TOTP setup ends on "Authenticator app added" with
      // optional SMS backup enrollment ("Add backup method" / "Not now").
      // Backup SMS is intentionally skipped; only the authenticator is wanted.
      if (successInterstitial && Date.now() - lastActionAt > 900) {
        const skipped = await clickFirstMatching(
          page,
          [/^not now$/i, /^skip for now$/i, /^not now\b/i, /^暂不设置$/],
          { exclude: /add backup method/i },
        );
        if (skipped) {
          lastActionAt = Date.now();
          log(`新 Authenticator 已添加，跳过短信备用方式（${skipped}）`);
          await page.waitForTimeout(1600);
          const post = await pageSnapshot(page).catch(() => ({ url: page.url(), text: "" }));
          if (!/\/security-settings/i.test(post.url) || !looksLikeSecurityPage(post.url, post.text)) {
            log("返回 Security settings 复核新 2FA 状态");
            try {
              await page.goto(endpoints.securityUrl, { waitUntil: "domcontentloaded", timeout: 60000 });
            } catch (error) {
              log(`返回安全设置提示：${String(error.message || error).slice(0, 100)}`, "warn");
            }
            await page.waitForTimeout(1100);
          }
          continue;
        }
      }
      const recoveryVisible =
        (recoveryCodes.length >= 4 && !onSecurityPageNow) ||
        (codes.length >= 4 && /recovery codes|backup codes|recovery key|恢复码|恢復碼|バックアップコード|リカバリコード/i.test(snap.text)) ||
        (!onSecurityPageNow && /recovery codes|backup codes|恢复码|恢復碼/i.test(snap.text));

      if (bindState.submitted && Date.now() - bindState.submittedAt > 1600 && isOtpRejectedText(snap.text)) {
        bindState.retries += 1;
        bindState.submitted = false;
        bindState.lastError = "新 TOTP 验证码被拒绝";
        if (bindState.retries > 2) {
          throw new RotateError("NEW_2FA_BIND_FAILED", "新 TOTP 验证码多次被拒绝，新密钥已保留在详情中，请手动完成绑定", {
            newTotpSecret: newTotp.secret,
          });
        }
        log(`新 TOTP 验证码被拒绝，等待下一个时间窗后重试（${bindState.retries}/2）`, "warn");
        const remaining = totpRemainingSeconds({ period: newTotp.period });
        await sleep((remaining + 1) * 1000);
        continue;
      }

      if (recoveryVisible) {
        if (recoveryCodes.length < 4) {
          await page.waitForTimeout(600);
          await captureLiveShot("recovery-loading", false);
          continue;
        }
        const boxChanged = await tickCheckbox(page);
        if (!boxChanged) {
          await page
            .evaluate(() => {
              const labels = [...document.querySelectorAll("label")];
              const target = labels.find((node) =>
                /saved (?:my )?recovery codes|i(?:'ve| have) saved|我已保存/i.test(node.innerText || ""),
              );
              if (target) target.click();
            })
            .catch(() => {});
        }
        await page.waitForTimeout(180);
        if (Date.now() - lastActionAt > 1500) {
          const clicked = await clickFirstMatching(
            page,
            [
              /^done$/i,
              /^continue$/i,
              /^finish$/i,
              /^confirm$/i,
              /^complete$/i,
              /saved (?:my )?recovery codes/i,
              /i(?:'ve| have) saved/i,
              /^完成$/,
              /^继续$/,
              /^我已保存$/,
              /^确认$/,
            ],
            { exclude: /cancel|back|download|copy|print|取消|返回|下载|复制|打印/i },
          );
          if (clicked) {
            lastActionAt = Date.now();
            session.progressAt = Date.now();
            log(`提交恢复码确认（${clicked}）`);
            await page.waitForTimeout(1600);
            continue;
          }
        }
        const after = await pageSnapshot(page);
        if (looksLikeSecurityPage(after.url, after.text) && (await isAuthenticatorEnabled(page))) {
          accepted = true;
          break;
        }
        await page.waitForTimeout(700);
        continue;
      }

      const otpFields = await collectVisibleOtpFields(page);
      if (otpFields.length > 0 && !bindState.submitted) {
        const code = await generateFreshTotp(newTotp, log, checkCancel);
        await submitOtpCode(page, otpFields, code);
        bindState.submitted = true;
        bindState.submittedAt = Date.now();
        session.progressAt = Date.now();
        log("已提交新 TOTP 验证码，等待绑定完成");
        await page.waitForTimeout(1700);
        continue;
      }

      if (!otpFields.length && Date.now() - lastActionAt > 1800) {
        const clicked = await clickFirstMatching(
          page,
          [/^continue$/i, /^next$/i, /^verify$/i, /^done$/i, /^finish$/i, /^complete$/i, /继续/, /下一步/, /验证/, /完成/],
          { exclude: /cancel|back|close|取消|返回/i },
        );
        if (clicked) {
          lastActionAt = Date.now();
          log(`继续 2FA 绑定流程（${clicked}）`);
          await page.waitForTimeout(1400);
          continue;
        }
      }

      await captureLiveShot("binding-2fa", false);
      await page.waitForTimeout(700);
    }
    if (!accepted) {
      throw new RotateError(
        "NEW_2FA_BIND_TIMEOUT",
        "新 2FA 绑定未在等待时间内确认完成；新密钥已保留在详情中，请先核对账号状态再重试",
      );
    }
    hooks.onCheckpoint?.({
      newTotpEnabled: true,
      recoveryCodes,
      ...(recoveryCodes.length ? { recoveryCodesCapturedAt: nowIso() } : {}),
    });
    log(
      recoveryCodes.length
        ? `新 2FA 已绑定生效，恢复码 ${recoveryCodes.length} 个已留底`
        : "新 2FA 已绑定生效（页面未展示恢复码）",
      "success",
    );
    await captureLiveShot("new-2fa-enabled", true);
    return { newTotp, recoveryCodes };
  }

  async function disconnectChatGPTLinkedApps() {
    const page = session.page;
    setStep("disconnect_apps");
    const startSnap = await pageSnapshot(page);
    if (!looksLikeSecurityPage(startSnap.url, startSnap.text)) {
      await ensureSecurityPage({ navigate: true });
    }
    await scrollToSection(page, /Sign in with ChatGPT|Login connections|登录连接|使用 ChatGPT 登录/i);
    await page.waitForTimeout(350);
    let opened = false;
    try {
      const row = page.getByText(/^(?:Sign in with ChatGPT|使用 ChatGPT 登录)$/i).first();
      if ((await row.count()) > 0 && (await row.isVisible().catch(() => false))) {
        await row.click({ timeout: 8000 });
        opened = true;
      }
    } catch {}
    if (!opened) {
      const clicked = await clickFirstMatching(
        page,
        [/^sign in with chatgpt/i, /使用 chatgpt 登录/i, /登录连接/i, /^login connections$/i],
        { exclude: /review|manage/i },
      );
      if (clicked) opened = true;
    }
    if (!opened) {
      log("未找到 Sign in with ChatGPT 入口，跳过应用授权断连", "warn");
      return { disconnected: 0, skipped: true };
    }
    log("打开 Sign in with ChatGPT 连接列表");
    await page.waitForTimeout(1100);
    await captureLiveShot("linked-apps-open", true);

    const disconnectNameRx = /^(?:Disconnect|断开连接|取消关联|解除关联)$/i;
    let disconnected = 0;
    let remainingAfterLoop = 0;
    for (let round = 0; round < 12; round += 1) {
      checkCancel();
      const snap = await pageSnapshot(page);
      const disconnectBtns = page.getByRole("button", { name: disconnectNameRx });
      const beforeCount = await disconnectBtns.count().catch(() => 0);
      const disconnectBtn = disconnectBtns.first();
      if (beforeCount > 0 && (await disconnectBtn.isVisible().catch(() => false))) {
        await disconnectBtn.click({ timeout: 8000 });
        await page.waitForTimeout(650);
        let confirmed = false;
        const dialogs = page
          .locator('[role="dialog"], dialog[open], [aria-modal="true"]')
          .filter({ hasText: /Disconnect|断开|取消关联/i });
        const dialogCount = await dialogs.count().catch(() => 0);
        for (let i = 0; i < dialogCount; i += 1) {
          const dialog = dialogs.nth(i);
          if (!(await dialog.isVisible().catch(() => false))) continue;
          const confirm = dialog.getByRole("button", { name: disconnectNameRx }).first();
          if (await confirm.isVisible().catch(() => false)) {
            await confirm.click({ timeout: 8000 });
            confirmed = true;
            break;
          }
        }
        await page.waitForTimeout(1500);
        const afterCount = await page.getByRole("button", { name: disconnectNameRx }).count().catch(() => beforeCount);
        if (confirmed || afterCount < beforeCount) {
          disconnected += 1;
          log(
            confirmed
              ? `已确认断开 Sign in with ChatGPT 连接（第 ${disconnected} 个）`
              : `已断开 Sign in with ChatGPT 连接（第 ${disconnected} 个）`,
            "success",
          );
          await captureLiveShot("linked-apps-disconnected", true);
        } else {
          log("点击 Disconnect 后未检测到弹窗确认或连接数减少，稍后重试", "warn");
        }
        continue;
      }
      const emptyOrDone =
        /haven['’]?t used ChatGPT to sign into|no (?:connected )?apps|You haven['’]?t connected|All 0|尚未.*连接|没有已连接/i.test(snap.text) ||
        (/view=linked-apps/i.test(snap.url) && !/Disconnect|断开连接/i.test(snap.text));
      if (emptyOrDone) break;
      await page.waitForTimeout(650);
    }
    remainingAfterLoop = await page.getByRole("button", { name: disconnectNameRx }).count().catch(() => 0);
    if (remainingAfterLoop > 0) {
      log(`Sign in with ChatGPT 仍有 ${remainingAfterLoop} 个连接未能断开，将继续执行退出所有设备`, "warn");
    }

    const back = page.getByRole("button", { name: /^(?:Back|返回)$/i }).first();
    let returned = false;
    if (await back.isVisible().catch(() => false)) {
      await back.click({ timeout: 8000 }).catch(() => {});
      await page.waitForTimeout(1100);
      returned = true;
    }
    if (!returned) {
      const after = await pageSnapshot(page);
      if (!looksLikeSecurityPage(after.url, after.text)) {
        await ensureSecurityPage({ navigate: true });
      }
    }
    hooks.onCheckpoint?.({
      linkedAppsDisconnected: true,
      linkedAppsDisconnectedCount: disconnected,
      linkedAppsDisconnectedAt: nowIso(),
    });
    log(
      disconnected > 0
        ? `Sign in with ChatGPT 连接已全部断开（共 ${disconnected} 个），返回安全设置`
        : "Sign in with ChatGPT 当前没有需要断开的连接",
    );
    return { disconnected, skipped: false };
  }

  async function logoutAllDevices() {
    const page = session.page;
    setStep("logout_all");
    await ensureSecurityPage({ navigate: false });
    await scrollToSection(page, /Active sessions|活跃会话|活動工作階段/i);
    await page.waitForTimeout(500);

    let clicked = null;
    let hit = await findScopedAction(
      page,
      /Active sessions|活跃会话|活動工作階段/i,
      [/log out all(?! devices)/i, /log out of all(?: active)? sessions/i, /sign out (?:of )?all/i, /退出所有(?:会话|设备)?/i, /登出所有/],
    );
    if (!hit) {
      let expanded = await clickFirstMatching(
        page,
        [/^active sessions$/i, /active sessions/i, /^活跃会话$/, /^活动会话$/, /^工作階段$/, /^活动中的会话$/i],
        { exclude: /log out|sign out|退出|登出/i },
      );
      if (!expanded) {
        try {
          const sectionHeading = page.getByText(/^Active sessions$/i).first();
          if ((await sectionHeading.count()) > 0 && (await sectionHeading.isVisible())) {
            await sectionHeading.click({ timeout: 2500 });
            expanded = "Active sessions";
          }
        } catch {}
      }
      if (expanded) {
        log(`展开 Active sessions（${expanded}）`);
        await page.waitForTimeout(900);
        hit = await findScopedAction(
          page,
          /Active sessions|活跃会话|活動工作階段/i,
          [/log out all(?! devices)/i, /log out of all(?: active)? sessions/i, /sign out (?:of )?all/i, /退出所有(?:会话|设备)?/i, /登出所有/],
        );
      }
    }
    if (hit) {
      clicked = await clickScopedHit(page, hit);
    } else {
      clicked = await clickFirstMatching(
        page,
        [/^log out all$/i, /^log out of all sessions$/i, /^sign out all$/i, /^log out of all devices$/i, /^退出所有会话$/, /^退出所有设备$/],
        { exclude: /cancel|back|取消|返回/i },
      );
    }
    if (!clicked) {
      throw new RotateError("LOGOUT_ALL_NOT_FOUND", "安全设置中未找到“Log out all”按钮", {
        url: page.url(),
      });
    }
    log(`点击退出所有设备入口：“${clicked}”`);
    session.progressAt = Date.now();
    await page.waitForTimeout(800);
    await captureLiveShot("logout-all-prompt", true);

    const startedAt = Date.now();
    let lastConfirmAt = 0;
    let confirmSubmittedAt = /^log out of all devices$/i.test(clicked) ? Date.now() : 0;
    const sessionExpired = (value) =>
      /session (?:has )?expired|please log in again|sign in again|会话已过期|请重新登录|登录已过期|セッションの有効期限/i.test(
        String(value || ""),
      );
    const hasVisibleLoginButton = () =>
      page
        .evaluate(() => {
          const isVisible = (el) => {
            const rect = el.getBoundingClientRect();
            const style = window.getComputedStyle(el);
            return (
              rect.width > 0 &&
              rect.height > 0 &&
              style.display !== "none" &&
              style.visibility !== "hidden" &&
              style.opacity !== "0"
            );
          };
          return [...document.querySelectorAll('button, [role="button"], a')].some((el) => {
            if (!isVisible(el)) return false;
            const label = (el.innerText || el.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim();
            return /^(?:log in|log in to chatgpt|sign up|登录|登入|注册)$/i.test(label);
          });
        })
        .catch(() => false);
    while (Date.now() - startedAt < 20000 && Date.now() < session.deadline) {
      checkCancel();
      const snap = await pageSnapshot(page);
      const url = snap.url;
      const text = snap.text;
      if (
        /logged out|signed out|log out of all devices|已退出|已登出/i.test(text) &&
        /success|successfully|all devices|所有设备|已退出|已登出/i.test(text) &&
        !/Active sessions/i.test(text)
      ) {
        log("已退出所有设备", "success");
        await captureLiveShot("logged-out-all", true);
        hooks.onCheckpoint?.({ loggedOutAll: true, loggedOutAllAt: nowIso() });
        return { confirmed: true, url };
      }
      if (
        !isAppPage(url, endpoints) ||
        /\/log-in|\/login|\/auth\//i.test(url) ||
        (await firstVisible(page, EMAIL_SELECTORS)) !== null
      ) {
        log("已退出所有设备（当前会话已被登出并返回登录页）", "success");
        await captureLiveShot("logged-out-all", true);
        hooks.onCheckpoint?.({ loggedOutAll: true, loggedOutAllAt: nowIso() });
        return { confirmed: true, url };
      }
      if (
        !confirmSubmittedAt &&
        Date.now() - lastConfirmAt > 1800 &&
        /log out of all devices|log out all devices|log out all|sign out of all devices|confirm|yes,? (?:log out|sign out)|退出所有设备|退出所有|确认/i.test(
          text,
        )
      ) {
        const confirmClicked = await clickFirstMatching(
          page,
          [
            /^log out of all devices$/i,
            /^log out all devices$/i,
            /^log out all$/i,
            /^sign out of all devices$/i,
            /^yes,? (?:log out|sign out)/i,
            /^confirm$/i,
            /^退出所有设备$/,
            /^退出所有$/,
            /^确认退出$/,
            /^确认$/,
          ],
          { exclude: /cancel|close|back|取消|关闭|返回/i },
        );
        if (confirmClicked) {
          lastConfirmAt = Date.now();
          confirmSubmittedAt = Date.now();
          session.progressAt = Date.now();
          log(`确认退出所有设备：“${confirmClicked}”`);
          await page.waitForTimeout(1300);
          const after = await pageSnapshot(page).catch(() => ({ url: page.url(), text: "" }));
          if (
            sessionExpired(after.text) ||
            /logged out|signed out|已退出|已登出/i.test(after.text) ||
            !isAppPage(after.url, endpoints) ||
            /\/log-in|\/login|\/auth\//i.test(after.url) ||
            (await firstVisible(page, EMAIL_SELECTORS).catch(() => null)) !== null ||
            (await hasVisibleLoginButton())
          ) {
            log("已退出所有设备（确认后会话已过期或出现登录入口）", "success");
            await captureLiveShot("logged-out-all", true);
            hooks.onCheckpoint?.({ loggedOutAll: true, loggedOutAllAt: nowIso() });
            return { confirmed: true, url: after.url };
          }
          continue;
        }
      }
      if (confirmSubmittedAt && Date.now() - confirmSubmittedAt > 1500 && sessionExpired(text)) {
        log("已退出所有设备（页面提示 Your session has expired）", "success");
        await captureLiveShot("logged-out-all", true);
        hooks.onCheckpoint?.({ loggedOutAll: true, loggedOutAllAt: nowIso() });
        return { confirmed: true, url };
      }
      if (confirmSubmittedAt && Date.now() - confirmSubmittedAt > 8000 && /logged out|signed out|已退出|已登出/i.test(text)) {
        log("已退出所有设备（页面显示已登出）", "success");
        await captureLiveShot("logged-out-all", true);
        hooks.onCheckpoint?.({ loggedOutAll: true, loggedOutAllAt: nowIso() });
        return { confirmed: true, url };
      }
      if (confirmSubmittedAt && Date.now() - confirmSubmittedAt > 2200 && (await hasVisibleLoginButton())) {
        // After logout-all the SPA may keep stale "Active sessions" text behind
        // the "Your session has expired / Log in" modal; a visible Log in entry
        // after the confirmation click is already proof of a completed logout.
        log("已退出所有设备（页面出现登录入口，退出已完成）", "success");
        await captureLiveShot("logged-out-all", true);
        hooks.onCheckpoint?.({ loggedOutAll: true, loggedOutAllAt: nowIso() });
        return { confirmed: true, url };
      }
      await page.waitForTimeout(700);
    }
    throw new RotateError(
      "LOGOUT_ALL_UNCONFIRMED",
      "已点击退出入口，但未能确认“退出所有设备”完成；新 2FA 已生效并保存在详情中",
    );
  }

  let context = null;
  let socksBridge = null;
  let relayChain = null;
  let profileDir = null;
  let detectedGeo = null;
  try {
    setStep("launching");
    if (!fs.existsSync(browserPath)) {
      throw new RotateError(
        "BROWSER_NOT_FOUND",
        `未找到可用的 Chromium 浏览器：${browserPath}。请设置 FP_BROWSER 或运行 scripts/bootstrap.sh 下载 Fingerprint Chromium。`,
      );
    }
    log(`浏览器路径：${browserPath}`);

    let browserProxy = secrets.proxy || null;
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
          ? `[首登改2FA] 链式代理已就绪：127.0.0.1:${relayChain.port} -> 前置 ${relayLabel} -> 落地 ${secrets.proxy.server}`
          : `[首登改2FA] 前置代理已就绪：127.0.0.1:${relayChain.port} -> ${relayLabel}`,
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
      log(`SOCKS5 认证通过本地桥接：127.0.0.1:${socksBridge.port} -> ${secrets.proxy.server}`);
    }

    const desiredLocale = normalizeLocale(secrets.locale || settings.defaultLocale || "en-US");
    let launchTimezone = normalizeTimezone(secrets.timezone || "UTC");
    const profileSubId = secrets.profileSubId || job.id;
    profileDir = path.join(dataDir, "profiles", profileSubId);
    const seed = job.fingerprint.seed;
    const platform = job.fingerprint.platform;
    const brand = job.fingerprint.brand;
    const platformVersion = job.fingerprint.platformVersion || null;
    const headless = Boolean(settings.headless);

    log(
      `[首登改2FA] 启动浏览器：profile=${profileSubId} seed=${seed} platform=${platform} brand=${brand} proxy=${secrets.proxy ? secrets.proxy.server : "direct"} headless=${headless}`,
    );
    context = await launchFingerprintContext({
      profileDir,
      seed,
      platform,
      brand,
      platformVersion,
      timezone: launchTimezone,
      locale: desiredLocale,
      proxy: browserProxy,
      headless,
      browserPath,
    });
    hooks.setContext?.(context);
    context.on("page", (page) => {
      session.page = page;
    });
    session.page = context.pages()[0] || (await context.newPage());
    context.on("dialog", (dialog) => {
      dialog.accept().catch(() => {});
    });
    attachNetworkDiagnostics(context, log);
    await installSpeedRoutes(context, log, { blockPassiveAssets: Boolean(settings.slowProxyMode) });

    if (env.MFA_SKIP_GEO !== "1") {
      setStep("geo");
      log("通过浏览器探测代理出口信息");
      try {
        const geo = await detectGeoViaBrowser(context, (message) => log(message, "warn"));
        log(
          `出口信息：ip=${geo.ip} country=${geo.countryCode || "?"} timezone=${geo.timezone || "?"} source=${geo.source}`,
        );
        const geoTimezone = geo.timezone ? normalizeTimezone(geo.timezone) : launchTimezone;
        detectedGeo = {
          ip: geo.ip,
          countryCode: geo.countryCode || "",
          timezone: geoTimezone,
        };
        hooks.setFingerprint?.({
          exitIp: geo.ip,
          countryCode: geo.countryCode || "",
          timezone: geoTimezone,
        });
        if (geoTimezone !== launchTimezone) {
          log(`按出口时区重启浏览器：${geoTimezone}`);
          await context.close().catch(() => {});
          context = null;
          session.page = null;
          launchTimezone = geoTimezone;
          context = await launchFingerprintContext({
            profileDir,
            seed,
            platform,
            brand,
            platformVersion,
            timezone: launchTimezone,
            locale: desiredLocale,
            proxy: browserProxy,
            headless,
            browserPath,
          });
          hooks.setContext?.(context);
          context.on("page", (page) => {
            session.page = page;
          });
          session.page = context.pages()[0] || (await context.newPage());
          context.on("dialog", (dialog) => {
            dialog.accept().catch(() => {});
          });
          attachNetworkDiagnostics(context, log);
          await installSpeedRoutes(context, log, { blockPassiveAssets: Boolean(settings.slowProxyMode) });
        }
      } catch (error) {
        log(`出口信息探测失败，继续使用默认时区：${String(error.message || error).slice(0, 140)}`, "warn");
      }
    } else {
      log("已跳过出口信息探测（MFA_SKIP_GEO=1）");
    }

    if (!session.page || session.page.isClosed()) {
      session.page = context.pages().find((page) => !page.isClosed()) || (await context.newPage());
    }
    await session.page.goto("about:blank").catch(() => {});
    const preflight = await session.page
      .evaluate(() => ({
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        language: navigator.language,
        webdriver: navigator.webdriver,
        userAgent: navigator.userAgent,
      }))
      .catch(() => ({}));
    log(
      `指纹预检：timezone=${preflight.timezone || "?"} locale=${preflight.language || "?"} webdriver=${preflight.webdriver} UA=${String(preflight.userAgent || "").slice(0, 80)}`,
    );
    if (
      preflight.timezone &&
      preflight.timezone !== launchTimezone &&
      env.MFA_STRICT_PREFLIGHT === "1"
    ) {
      throw new RotateError(
        "PREFLIGHT_TIMEZONE_MISMATCH",
        `浏览器时区 ${preflight.timezone} 与预期 ${launchTimezone} 不一致`,
      );
    }
    hooks.setFingerprint?.({
      timezone: preflight.timezone || launchTimezone,
      locale: preflight.language || desiredLocale,
      userAgent: preflight.userAgent || "",
      webdriver: preflight.webdriver,
    });

    session.activeTotp = secrets.oldTotpSecret
      ? {
          secret: secrets.oldTotpSecret,
          digits: Number(secrets.oldTotpDigits || 6),
          period: Number(secrets.oldTotpPeriod || 30),
          algorithm: secrets.oldTotpAlgorithm || "sha1",
        }
      : null;
    let imapConfig = null;
    if (secrets.mailImapUrl || secrets.mailPassword) {
      try {
        imapConfig = resolveImapConfig({
          email: secrets.email,
          mailImapUrl: secrets.mailImapUrl || null,
          mailPassword: secrets.mailPassword || null,
          customMapText: settings.imapDomainMap || "",
        });
        log(`已启用 IMAP 自动取码：${imapConfig.host}:${imapConfig.port}（账号 ${imapConfig.user}）`);
      } catch (error) {
        log(`IMAP 配置解析失败，将降级为人工输入：${String(error.message || error)}`, "warn");
      }
    }
    session.mail = new MailCodeWatcher({
      url: secrets.mailUrl || null,
      imap: imapConfig,
      log,
      checkCancel,
      pollIntervalMs: Math.max(1000, Number(settings.mailPollIntervalSec || 2.5) * 1000),
    });

    if (endpoints.oauth) {
      session.callbackServer = await startCodexCallbackListener({
        redirectUri: endpoints.oauth.redirectUri,
        state: endpoints.oauth.state,
        onCallback: (info) => {
          session.callbackInfo = info;
        },
        log,
      });
      log(`Codex 原生登录回调监听已启动：${endpoints.oauth.redirectUri}`);
    }

    session.shotTimer = setInterval(() => {
      captureLiveShot("heartbeat", false).catch(() => {});
    }, 1800);

    await loginFlow();
    await ensureSecurityPage({ navigate: true });
    await disableExistingAuthenticator();
    // Avoid a full page reload after a successful removal: the SPA updates the
    // MFA section in place, while a reload through a slow proxy would force all
    // app chunks to be fetched again and can drop the session/page.
    const afterDisable = await pageSnapshot(session.page).catch(() => ({ url: "", text: "" }));
    if (!looksLikeSecurityPage(afterDisable.url, afterDisable.text)) {
      await ensureSecurityPage({ navigate: true });
    }
    const enabled = await enableNewAuthenticator();
    const linkedApps = await disconnectChatGPTLinkedApps();
    await logoutAllDevices();

    const fourthForExport =
      secrets.mailRaw || secrets.mailPassword || secrets.mailImapUrl || secrets.mailUrl || null;
    const exportLine3 = buildExportLine(job.email, secrets.password, enabled.newTotp.secret, null);
    const exportLine = buildExportLine(job.email, secrets.password, enabled.newTotp.secret, fourthForExport);
    setStep("done");
    log("2FA 更换、应用授权断连与退出所有设备均已完成，已生成新账密导出行", "success");
    return {
      exportLine,
      exportLine3,
      exportLine4: fourthForExport ? exportLine : null,
      geo: detectedGeo,
      newTotp: {
        secret: enabled.newTotp.secret,
        digits: enabled.newTotp.digits,
        period: enabled.newTotp.period,
        algorithm: enabled.newTotp.algorithm,
        issuer: enabled.newTotp.issuer || "OpenAI",
        accountName: enabled.newTotp.accountName || job.email,
      },
      recoveryCodes: enabled.recoveryCodes,
      linkedAppsDisconnected: linkedApps.disconnected,
      logoutConfirmedAt: nowIso(),
      completedAt: nowIso(),
    };
  } catch (error) {
    if (session.page && !session.page.isClosed()) {
      await captureLiveShot("failed", true);
    }
    throw error;
  } finally {
    if (session.shotTimer) {
      clearInterval(session.shotTimer);
      session.shotTimer = null;
    }
    hooks.clearContext?.();
    if (context) {
      await context.close().catch(() => {});
    }
    if (session.callbackServer) {
      await new Promise((resolve) => session.callbackServer.close(resolve));
    }
    if (socksBridge) {
      await socksBridge.close().catch(() => {});
    }
    if (relayChain) {
      await relayChain.close().catch(() => {});
    }
    if (profileDir && (secrets.alwaysBurnProfile || settings.profileRetention === "burn")) {
      let removed = false;
      let lastError = null;
      for (let attempt = 0; attempt < 4 && !removed; attempt += 1) {
        try {
          fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 2, retryDelay: 150 });
          removed = !fs.existsSync(profileDir);
        } catch (error) {
          lastError = error;
        }
        if (!removed && attempt < 3) await sleep(350);
      }
      if (removed) {
        log("一次性浏览器 profile 已销毁（Cookie / LocalStorage / 缓存已删除）");
      } else {
        log(`清理一次性浏览器 profile 失败：${String(lastError?.message || "目录仍被占用").slice(0, 120)}`, "warn");
      }
    } else if (profileDir) {
      log("浏览器 profile 已按 keep 策略保留");
    }
  }
}

module.exports = {
  RotateError,
  classifyChallenge,
  decodeQrFromPage,
  extractRecoveryCodes,
  extractSetupTotp,
  findScopedAction,
  isAppPage,
  isOtpRejectedText,
  looksLikeCloudflare,
  looksLikeSecurityPage,
  resolveBrowserPath,
  resolveEndpoints,
  runRotation,
};
