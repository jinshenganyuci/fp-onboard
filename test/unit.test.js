const assert = require("node:assert/strict");
const test = require("node:test");

const { generateTotp, normalizeBase32, totpRemainingSeconds } = require("../lib/totp");
const { parseProxyUrl, toPlaywrightProxy, publicProxy } = require("../lib/proxy");
const {
  acceptLanguageFor,
  localeForCountry,
  normalizeLocale,
  normalizeTimezone,
  parseIpapi,
  parseIpinfo,
  parseIpwho,
} = require("../lib/geo");
const { OnboardError, parseCallbackTarget, parseExternalOAuthStart } = require("../lib/onboard");

test("TOTP matches RFC 6238 SHA-1 vectors", () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert.equal(generateTotp(secret, { timestampMs: 59 * 1000, digits: 8 }), "94287082");
  assert.equal(generateTotp(secret, { timestampMs: 1111111109 * 1000, digits: 8 }), "07081804");
  assert.equal(generateTotp(secret, { timestampMs: 2000000000 * 1000, digits: 8 }), "69279037");
  assert.equal(generateTotp(secret, { timestampMs: 59000, digits: 6 }), "287082");
});

test("TOTP normalizes Base32 whitespace and padding", () => {
  assert.equal(normalizeBase32("jb sw-yk 3pxp====\n"), "JBSWYK3PXP");
  assert.throws(() => normalizeBase32("not-base32!"), /Base32/);
});

test("TOTP remaining seconds stays inside one period", () => {
  assert.equal(totpRemainingSeconds({ timestampMs: 0 }), 30);
  assert.equal(totpRemainingSeconds({ timestampMs: 59000 }), 1);
  assert.equal(totpRemainingSeconds({ timestampMs: 60000 }), 30);
});

test("HTTP proxy URL parses credentials and server separately", () => {
  const proxy = parseProxyUrl("http://alice:p%40ss%3Aword@203.0.113.8:8080");
  assert.equal(proxy.protocol, "http");
  assert.equal(proxy.host, "203.0.113.8");
  assert.equal(proxy.port, 8080);
  assert.equal(proxy.server, "http://203.0.113.8:8080");
  assert.equal(proxy.username, "alice");
  assert.equal(proxy.password, "p@ss:word");
  assert.equal(proxy.hasAuth, true);
  assert.deepEqual(publicProxy(proxy), {
    protocol: "http",
    host: "203.0.113.8",
    port: 8080,
    server: "http://203.0.113.8:8080",
    hasAuth: true,
  });
  const pw = toPlaywrightProxy(proxy);
  assert.equal(pw.server, "http://203.0.113.8:8080");
  assert.equal(pw.username, "alice");
  assert.equal(pw.password, "p@ss:word");
  assert.match(pw.bypass, /localhost/);
});

test("SOCKS5 and socks5h proxies normalize to socks5", () => {
  const proxy = parseProxyUrl("socks5h://bob:secret@proxy.example:1080");
  assert.equal(proxy.protocol, "socks5");
  assert.equal(proxy.server, "socks5://proxy.example:1080");
  assert.equal(proxy.username, "bob");
  assert.equal(proxy.password, "secret");
  assert.equal(parseProxyUrl(""), null);
  assert.equal(parseProxyUrl(null), null);
});

test("Unsupported proxy scheme is rejected", () => {
  assert.throws(() => parseProxyUrl("ftp://host:21"), /仅支持/);
  assert.throws(() => parseProxyUrl("http://host:99999"), /代理/);
});

test("Geo helpers map countries and validate locale/timezone", () => {
  assert.equal(localeForCountry("US"), "en-US");
  assert.equal(localeForCountry("JP"), "ja-JP");
  assert.equal(localeForCountry("ZZ"), "en-US");
  assert.equal(acceptLanguageFor("en-US"), "en-US,en");
  assert.equal(acceptLanguageFor("de-DE"), "de-DE,de");
  assert.equal(normalizeLocale("zh-CN"), "zh-CN");
  assert.equal(normalizeTimezone("America/Los_Angeles"), "America/Los_Angeles");
  assert.throws(() => normalizeTimezone("Mars/Olympus"));
  assert.throws(() => normalizeLocale("not_a_locale!!"));
});

test("Geo parsers normalize provider payloads", () => {
  assert.deepEqual(
    parseIpwho({
      success: true,
      ip: "198.51.100.10",
      country_code: "US",
      country: "United States",
      region: "California",
      city: "Los Angeles",
      timezone: { id: "America/Los_Angeles" },
    }),
    {
      ip: "198.51.100.10",
      countryCode: "US",
      country: "United States",
      region: "California",
      city: "Los Angeles",
      timezone: "America/Los_Angeles",
      source: "ipwho.is",
    },
  );
  assert.equal(parseIpwho({ success: false }), null);
  assert.equal(parseIpapi({ ip: "198.51.100.11", country_code: "JP", timezone: "Asia/Tokyo" }).countryCode, "JP");
  assert.equal(parseIpinfo({ ip: "198.51.100.12", country: "GB", timezone: "Europe/London" }).timezone, "Europe/London");
});

test("External CPR authorization URL parses state, redirect URI and callback target", () => {
  const state = "state_abc123";
  const inner = new URL("https://auth.openai.com/oauth/authorize");
  inner.searchParams.set("response_type", "code");
  inner.searchParams.set("client_id", "app_EMoamEEZ73f0CkXaXp7hrann");
  inner.searchParams.set("redirect_uri", "http://127.0.0.1:1455/auth/callback");
  inner.searchParams.set("state", state);
  const outer = new URL("https://chatgpt.com/codex/desktop-auth");
  outer.searchParams.set("authorize_url", inner.toString());
  outer.searchParams.set("codex_streamlined_login", "true");
  const start = parseExternalOAuthStart(outer.toString());
  assert.equal(start.state, state);
  assert.equal(start.redirectUri, "http://127.0.0.1:1455/auth/callback");
  assert.equal(start.clientId, "app_EMoamEEZ73f0CkXaXp7hrann");
  assert.equal(start.external, true);
  assert.equal(start.codeVerifier, null);
  assert.deepEqual(parseCallbackTarget(start.redirectUri), {
    origin: "http://127.0.0.1:1455",
    bindHost: "127.0.0.1",
    port: 1455,
    pathname: "/auth/callback",
  });
  assert.throws(
    () => parseExternalOAuthStart("https://evil.example/codex/desktop-auth"),
    (error) => error instanceof OnboardError && error.code === "INVALID_CPR_AUTH_URL",
  );
  assert.equal(parseCallbackTarget("http://localhost:1455/auth/callback").origin, "http://localhost:1455");
});
