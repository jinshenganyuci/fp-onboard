const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { createSettingsStore, hashPassword, verifyPassword } = require("../lib/settings");
const { createAuthManager, SESSION_COOKIE } = require("../lib/auth");

test("Password hashing uses salted scrypt and verifies securely", () => {
  const hash1 = hashPassword("my-secret-pass");
  const hash2 = hashPassword("my-secret-pass");
  assert.notEqual(hash1, hash2);
  assert.equal(verifyPassword("my-secret-pass", hash1), true);
  assert.equal(verifyPassword("wrong-pass", hash1), false);
  assert.equal(verifyPassword("my-secret-pass", ""), false);
});

test("Settings store persists Web configuration and masks admin key", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-onboard-settings-"));
  try {
    const store = createSettingsStore({ dataDir: tmpDir });
    assert.equal(store.hasPassword(), false);

    store.setAccessPassword("admin1234");
    assert.equal(store.hasPassword(), true);
    assert.equal(store.verifyAccessPassword("admin1234"), true);
    assert.equal(store.verifyAccessPassword("wrong"), false);

    const updated = store.updateSettings({
      cprApiUrl: "http://192.168.1.100:8080/",
      cprAdminKey: "sk-cpr-secret-key-9876",
      defaultPlatform: "windows",
      profileRetention: "keep",
      defaultProxy: "socks5://u:p@127.0.0.1:1080",
    });
    assert.equal(updated.cprApiUrl, "http://192.168.1.100:8080");
    assert.equal(updated.cprConfigured, true);
    assert.equal(updated.cprAdminKeySet, true);
    assert.match(updated.cprAdminKeyMasked, /^sk-••••9876$/);
    assert.equal(updated.defaultPlatform, "windows");
    assert.equal(updated.profileRetention, "keep");

    // Reload from disk to verify persistence
    const reloaded = createSettingsStore({ dataDir: tmpDir });
    assert.equal(reloaded.verifyAccessPassword("admin1234"), true);
    assert.equal(reloaded.getEffective().cprApiUrl, "http://192.168.1.100:8080");
    assert.equal(reloaded.getEffective().cprAdminKey, "sk-cpr-secret-key-9876");

    // Batch import proxy credentials and match by host:port
    const batch = reloaded.importProxyUrls(
      "# comment\nsocks5://u1:p1@198.51.100.10:50101\nhttp://198.51.100.11:8080\nsocks5h://u2:p%40ss@203.0.113.20:1080\n",
    );
    assert.equal(batch.imported, 2);
    assert.equal(batch.skipped, 1);
    assert.equal(batch.errors.length, 0);
    const cred1 = reloaded.findProxyCredential({ endpoint: "socks5h://198.51.100.10:50101" });
    assert.equal(cred1.username, "u1");
    assert.equal(cred1.password, "p1");
    const cred2 = reloaded.findProxyCredential({ endpoint: "socks5://203.0.113.20" });
    assert.equal(cred2.username, "u2");
    assert.equal(cred2.password, "p@ss");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Auth manager creates, verifies, invalidates sessions and rate-limits failures", () => {
  const auth = createAuthManager();
  const token = auth.createSession();
  const fakeReq = {
    headers: { cookie: `${SESSION_COOKIE}=${encodeURIComponent(token)}` },
    socket: { remoteAddress: "127.0.0.1" },
  };
  assert.equal(auth.isAuthenticated(fakeReq), true);
  auth.invalidateRequest(fakeReq);
  assert.equal(auth.isAuthenticated(fakeReq), false);

  const reqIp = { headers: {}, socket: { remoteAddress: "10.0.0.9" } };
  for (let i = 0; i < 10; i += 1) {
    auth.recordFailure(reqIp);
  }
  assert.equal(auth.checkRateLimit(reqIp).blocked, true);
  auth.clearFailures(reqIp);
  assert.equal(auth.checkRateLimit(reqIp).blocked, false);
});
