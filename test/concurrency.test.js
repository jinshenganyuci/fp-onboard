const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const { registerCallbackListener } = require("../lib/callback-mux");
const { createSettingsStore } = require("../lib/settings");

async function pickFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

test("Callback multiplexer shares one port across 5 concurrent jobs and routes by state", async () => {
  const port = await pickFreePort();
  const redirectUri = `http://127.0.0.1:${port}/auth/callback`;
  const received = new Map();
  const handles = [];

  for (let i = 1; i <= 5; i += 1) {
    const state = `state_job_${i}`;
    const handle = await registerCallbackListener({
      redirectUri,
      state,
      onCallback(info) {
        received.set(state, info);
      },
    });
    handles.push(handle);
  }

  // Deliver callbacks out of order concurrently
  await Promise.all(
    [5, 2, 4, 1, 3].map(async (i) => {
      const res = await fetch(`${redirectUri}?code=code_${i}&state=state_job_${i}`);
      assert.equal(res.status, 200);
    }),
  );

  assert.equal(received.size, 5);
  for (let i = 1; i <= 5; i += 1) {
    const info = received.get(`state_job_${i}`);
    assert.equal(info?.code, `code_${i}`);
    assert.equal(info?.state, `state_job_${i}`);
  }

  // Close 4 handles; port should remain open until the 5th closes
  for (let i = 0; i < 4; i += 1) {
    await handles[i].close();
  }
  const stillUp = await fetch(`${redirectUri}?code=extra&state=state_job_5`);
  assert.equal(stillUp.status, 200);

  // Close final handle; port should be released
  await handles[4].close();
  const probe = net.createServer();
  await new Promise((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(port, "127.0.0.1", () => probe.close(resolve));
  });
});

test("Settings store defaults maxConcurrency to 5 and validates range 1-20", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-onboard-conc-"));
  try {
    const store = createSettingsStore({ dataDir: tmpDir });
    assert.equal(store.getEffective().maxConcurrency, 5);
    assert.equal(store.getPublicSettings().maxConcurrency, 5);

    const updated = store.updateSettings({ maxConcurrency: 8 });
    assert.equal(updated.maxConcurrency, 8);

    const reloaded = createSettingsStore({ dataDir: tmpDir });
    assert.equal(reloaded.getEffective().maxConcurrency, 8);

    assert.throws(() => store.updateSettings({ maxConcurrency: 0 }), /1-20/);
    assert.throws(() => store.updateSettings({ maxConcurrency: 21 }), /1-20/);
    assert.throws(() => store.updateSettings({ maxConcurrency: 2.5 }), /1-20/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
