const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { parseOtpAuthUri, formatOtpAuthUri, generateTotp, verifyTotp } = require("../lib/totp");
const { extractCode, extractOtpCandidates } = require("../lib/mail");
const { resolveImapConfig, parseImapUrl } = require("../lib/imap");
const { buildExportLine, parseAccountLine } = require("../lib/account-format");
const { createSettingsStore } = require("../lib/settings");

test("TOTP otpauth URI parses, formats, and verifies round-trip", () => {
  const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
  const uri = formatOtpAuthUri({
    secret,
    accountName: "alice@example.com",
    issuer: "OpenAI",
  });
  const parsed = parseOtpAuthUri(uri);
  assert.equal(parsed.secret, secret);
  assert.equal(parsed.digits, 6);
  assert.equal(parsed.period, 30);
  assert.equal(parsed.issuer, "OpenAI");
  assert.equal(parsed.accountName, "alice@example.com");

  const now = 1700000000000;
  const code = generateTotp(secret, { timestampMs: now });
  assert.equal(verifyTotp(secret, code, { timestampMs: now }), true);
});

test("Mail OTP extractor prioritizes OpenAI verification code and ignores metadata IDs", () => {
  const raw = JSON.stringify({
    request_id: 987654,
    timestamp: 1735567890,
    messages: [
      {
        id: 123456,
        subject: "Your ChatGPT verification code is 482913",
        body: "Hello, your OpenAI verification code is 482913. It expires in 10 minutes.",
      },
    ],
  });
  const candidates = extractOtpCandidates(raw);
  assert.equal(candidates[0]?.code, "482913");
  assert.equal(extractCode(raw), "482913");
});

test("IMAP resolver supports builtin GMX/Firstmail domains, custom maps, and explicit URLs", () => {
  const gmx = resolveImapConfig({ email: "user@gmx.ch", mailPassword: "mail-secret-password" });
  assert.equal(gmx.host, "imap.gmx.net");
  assert.equal(gmx.port, 993);
  assert.equal(gmx.secure, true);
  assert.equal(gmx.user, "user@gmx.ch");
  assert.equal(gmx.pass, "mail-secret-password");

  const custom = resolveImapConfig({
    email: "user@custom.test",
    mailPassword: "pw",
    customMapText: "custom.test=imaps://mail.custom.test:1993",
  });
  assert.equal(custom.host, "mail.custom.test");
  assert.equal(custom.port, 1993);

  const explicit = parseImapUrl("imaps://alice%40example.com:secret123@imap.example.com:993");
  assert.equal(explicit.host, "imap.example.com");
  assert.equal(explicit.user, "alice@example.com");
  assert.equal(explicit.pass, "secret123");
});

test("Account format builds 3-part and 4-part export lines and parses IMAP/HTTP mail fields", () => {
  assert.equal(
    buildExportLine("a@example.com", "Pass!123", "NEWSECRETBASE32AA"),
    "a@example.com----Pass!123----NEWSECRETBASE32AA",
  );
  assert.equal(
    buildExportLine("a@example.com", "Pass!123", "NEWSECRETBASE32AA", "mailPass456"),
    "a@example.com----Pass!123----NEWSECRETBASE32AA----mailPass456",
  );

  const parsedImap = parseAccountLine("a@gmx.ch----Pass!123----JBSWY3DPEHPK3PXP----MailImapPass");
  assert.equal(parsedImap.email, "a@gmx.ch");
  assert.equal(parsedImap.oldTotpSecret, "JBSWY3DPEHPK3PXP");
  assert.equal(parsedImap.mailType, "imap");
  assert.equal(parsedImap.mailPassword, "MailImapPass");

  const parsedHttp = parseAccountLine("a@example.com----Pass!123----无----https://mail.example.com/inbox");
  assert.equal(parsedHttp.oldTotpSecret, null);
  assert.equal(parsedHttp.mailType, "http");
  assert.equal(parsedHttp.mailUrl, "https://mail.example.com/inbox");
});

test("Settings store persists slowProxyMode and imapDomainMap", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-onboard-fl-"));
  try {
    const store = createSettingsStore({ dataDir: tmpDir });
    const updated = store.updateSettings({
      slowProxyMode: true,
      imapDomainMap: "example.com=imaps://imap.example.com:993",
    });
    assert.equal(updated.slowProxyMode, true);
    assert.equal(updated.imapDomainMap, "example.com=imaps://imap.example.com:993");

    const reloaded = createSettingsStore({ dataDir: tmpDir });
    assert.equal(reloaded.getEffective().slowProxyMode, true);
    assert.equal(reloaded.getEffective().imapDomainMap, "example.com=imaps://imap.example.com:993");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Frontend index.html complies with strict CSP (no inline styles or scripts)", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "public", "index.html"), "utf8");
  assert.equal(/\sstyle="/i.test(html), false, "index.html must not contain inline style attributes");
  assert.equal(/\son[a-z]+="/i.test(html), false, "index.html must not contain inline event handlers");
});
