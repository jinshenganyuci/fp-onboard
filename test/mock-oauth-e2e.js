// End-to-end exercise of the local OAuth state machine:
// real Fingerprint Chromium + real callback listener + mocked OpenAI auth pages.
// Run with: xvfb-run -a node test/mock-oauth-e2e.js
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const { runOnboarding } = require("../lib/onboard");
const { generateTotp } = require("../lib/totp");

const ROOT = path.resolve(__dirname, "..");
const MOCK_EMAIL = "mock-user@example.com";
const MOCK_PASSWORD = "MockPass!234";
const MOCK_TOTP_SECRET = "JBSWY3DPEHPK3PXP";
const MOCK_CODE = "MOCK_AUTH_CODE_9f31c7";

function verifyMockTotp(code) {
  const now = Date.now();
  for (const shift of [-30000, 0, 30000]) {
    if (generateTotp(MOCK_TOTP_SECRET, { timestampMs: now + shift }) === code) {
      return true;
    }
  }
  return false;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function pageShell(title, body) {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<style>body{font:16px sans-serif;display:grid;place-items:center;min-height:100vh;margin:0}main{width:380px}input,button{font:inherit;width:100%;margin:8px 0;padding:10px} .otp{width:36px;display:inline-block;text-align:center}</style>
</head><body><main>${body}</main></body></html>`;
}

function extractDesktopAuth(requestUrl) {
  const outer = new URL(requestUrl);
  const authorizeUrl = outer.searchParams.get("authorize_url");
  if (!authorizeUrl) {
    throw new Error("missing authorize_url");
  }
  const inner = new URL(authorizeUrl);
  return {
    state: inner.searchParams.get("state") || "",
    redirectUri: inner.searchParams.get("redirect_uri") || "",
  };
}

function emailPage(state) {
  const emailJson = JSON.stringify(MOCK_EMAIL);
  const stateJson = JSON.stringify(state);
  return pageShell(
    "Log in or sign up",
    `<h1>Log in or sign up</h1>
<form id="emailForm">
  <input id="email" name="email" type="email" autocomplete="email" placeholder="Email address" />
  <button type="submit" name="intent" value="email">Continue</button>
</form>
<div id="error"></div>
<script>
document.getElementById("emailForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const email = document.getElementById("email").value;
  if (email === ${emailJson}) {
    location.href = "/log-in/password?state=" + encodeURIComponent(${stateJson});
  } else {
    document.getElementById("error").textContent = "Incorrect email or password";
  }
});
</script>`,
  );
}

function passwordPage(state) {
  const passwordJson = JSON.stringify(MOCK_PASSWORD);
  const stateJson = JSON.stringify(state);
  return pageShell(
    "Enter your password",
    `<h1>Enter your password</h1>
<form id="passwordForm">
  <input id="password" name="password" type="password" autocomplete="current-password" />
  <button type="submit">Continue</button>
</form>
<div id="error"></div>
<script>
document.getElementById("passwordForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const password = document.getElementById("password").value;
  if (password === ${passwordJson}) {
    location.href = "/log-in/verify?state=" + encodeURIComponent(${stateJson});
  } else {
    document.getElementById("error").textContent = "Incorrect email or password";
  }
});
</script>`,
  );
}

function totpPage(state, errorText = "") {
  const stateJson = JSON.stringify(state);
  const slots = Array.from({ length: 6 }, (_, index) =>
    `<input class="otp" inputmode="numeric" maxlength="1" aria-label="Digit ${index + 1}" />`).join("");
  return pageShell(
    "Verify your identity",
    `<h1>Verify your identity</h1>
<p>Enter the code from your authenticator app</p>
<form id="verifyForm">
  <div>${slots}</div>
  <button type="submit">Continue</button>
</form>
<div id="error">${escapeHtml(errorText)}</div>
<script>
const inputs = [...document.querySelectorAll(".otp")];
inputs.forEach((input, index) => {
  input.addEventListener("input", () => {
    input.value = input.value.replace(/\\D/g, "").slice(0, 1);
    if (input.value && inputs[index + 1]) inputs[index + 1].focus();
  });
});
document.getElementById("verifyForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const code = inputs.map((input) => input.value).join("");
  location.href = "/log-in/verify-submit?state=${encodeURIComponent(state)}&code=" + encodeURIComponent(code);
});
</script>`,
  );
}

function consentPage(redirectUri, state, replaceHistory = false) {
  const callback =
    `${redirectUri}?code=${encodeURIComponent(MOCK_CODE)}&state=${encodeURIComponent(state)}`;
  const callbackJson = JSON.stringify(callback);
  const historyScript = replaceHistory
    ? `<script>history.replaceState({}, "", "/sign-in-with-chatgpt/codex/consent?state=${encodeURIComponent(state)}");</script>`
    : "";
  return pageShell(
    "Sign in with ChatGPT",
    `<h1>Sign in with ChatGPT</h1>
<p>Authorize Codex to access your ChatGPT account.</p>
<label><input id="agree" type="checkbox" /> I agree to allow Codex access</label>
<button id="allow" type="button">Allow</button>
${historyScript}
<script>
document.getElementById("allow").addEventListener("click", () => {
  if (!document.getElementById("agree").checked) return;
  location.href = ${callbackJson};
});
</script>`,
  );
}

async function installMockRoutes(context, { oauth }) {
  await context.route(
    /^https:\/\/chatgpt\.com\//,
    async (route) => {
      const requestUrl = route.request().url();
      const parsed = new URL(requestUrl);
      if (parsed.pathname === "/favicon.ico") {
        await route.fulfill({ status: 204, body: "" });
        return;
      }
      if (parsed.pathname === "/codex/desktop-auth") {
        const { state } = extractDesktopAuth(requestUrl);
        assert.equal(state, oauth.state, "desktop-auth URL must carry our OAuth state");
        await route.fulfill({
          status: 200,
          contentType: "text/html; charset=utf-8",
          body: emailPage(state),
        });
        return;
      }
      const state = parsed.searchParams.get("state") || "";
      if (parsed.pathname === "/log-in/password") {
        await route.fulfill({
          status: 200,
          contentType: "text/html; charset=utf-8",
          body: passwordPage(state),
        });
        return;
      }
      if (parsed.pathname === "/log-in/verify") {
        await route.fulfill({
          status: 200,
          contentType: "text/html; charset=utf-8",
          body: totpPage(state),
        });
        return;
      }
      if (parsed.pathname === "/log-in/verify-submit") {
        const code = parsed.searchParams.get("code") || "";
        if (verifyMockTotp(code)) {
          await route.fulfill({
            status: 200,
            contentType: "text/html; charset=utf-8",
            body: consentPage(oauth.redirectUri, state, true),
          });
        } else {
          await route.fulfill({
            status: 200,
            contentType: "text/html; charset=utf-8",
            body: totpPage(state, "Incorrect code. Check the code and try again."),
          });
        }
        return;
      }
      if (parsed.pathname === "/sign-in-with-chatgpt/codex/consent") {
        await route.fulfill({
          status: 200,
          contentType: "text/html; charset=utf-8",
          body: consentPage(oauth.redirectUri, state),
        });
        return;
      }
      await route.fulfill({ status: 404, body: "not found" });
    },
  );
}

async function main() {
  const suffix = `${Date.now()}-${crypto.randomBytes(3).toString("hex")}`;
  const profileId = `e2e-${suffix}`;
  const jobId = `e2e-${suffix}`;
  const job = {
    id: jobId,
    email: MOCK_EMAIL,
    proxy: null,
    profile: { id: profileId },
    fingerprint: {
      seed: crypto.randomInt(100000, 2147483647),
      platform: "windows",
      brand: "Chrome",
      timezone: null,
      locale: null,
      exitIp: null,
      countryCode: null,
    },
  };
  const secrets = {
    email: MOCK_EMAIL,
    password: MOCK_PASSWORD,
    totpSecret: MOCK_TOTP_SECRET,
    twoFactorCode: null,
    emailOtp: null,
    totpDigits: 6,
    totpPeriod: 30,
    proxy: null,
    timezone: "Asia/Hong_Kong",
    locale: "en-US",
    profileMeta: {},
  };
  const steps = [];
  const logs = [];
  const hooks = {
    log(message, level = "info") {
      logs.push({ level, message });
      console.log(`[${level}] ${message}`);
    },
    setStep(step) {
      steps.push(step);
    },
    setFingerprint(patch) {
      job.fingerprint = { ...job.fingerprint, ...patch };
    },
    setOAuthMeta(meta) {
      job.oauth = { ...(job.oauth || {}), ...meta };
    },
    setCallback(info) {
      job.callbackUrl = info.url;
      job.callback = info;
    },
    setContext() {},
    clearContext() {},
    isCancelRequested() {
      return false;
    },
  };

  let success = false;
  try {
    const result = await runOnboarding(job, secrets, hooks, {
      installRoutes: installMockRoutes,
    });
    assert.equal(result.callback.code, MOCK_CODE);
    assert.equal(result.callback.state, job.oauth.state);
    assert.match(
      result.callbackUrl,
      /^http:\/\/localhost:1455\/auth\/callback\?code=MOCK_AUTH_CODE_9f31c7&state=/,
    );
    assert.equal(result.oauth.codeVerifier, job.oauth.codeVerifier);
    assert.ok(result.oauth.codeVerifier.length >= 40);
    assert.equal(result.oauth.tokenExchangeAttempted, false);
    for (const required of ["email", "password", "2fa", "consent", "callback", "done"]) {
      assert.ok(steps.includes(required), `missing step: ${required}`);
    }
    const allLogs = logs.map((entry) => entry.message).join("\n");
    assert.ok(!allLogs.includes(MOCK_PASSWORD), "password must not appear in logs");
    assert.ok(!allLogs.includes(MOCK_TOTP_SECRET), "TOTP secret must not appear in logs");
    assert.equal(job.fingerprint.webdriver, false);
    console.log("MOCK_OAUTH_E2E_OK");
    console.log(JSON.stringify({
      callbackUrl: result.callbackUrl,
      steps,
      fingerprint: {
        timezone: job.fingerprint.timezone,
        locale: job.fingerprint.locale,
        webdriver: job.fingerprint.webdriver,
      },
    }, null, 2));
    success = true;
  } finally {
    if (success) {
      fs.rmSync(path.join(ROOT, "data", "profiles", profileId), { recursive: true, force: true });
      fs.rmSync(path.join(ROOT, "data", "screenshots", `${jobId}.png`), { force: true });
    }
  }
}

main().catch((error) => {
  console.error("MOCK_OAUTH_E2E_FAILED:", error);
  process.exit(1);
});
