const assert = require("node:assert/strict");
const http = require("node:http");
const test = require("node:test");

const { CprClient } = require("../lib/cpr-client");

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      try {
        resolve(raw ? JSON.parse(raw) : null);
      } catch {
        resolve(raw);
      }
    });
  });
}

async function startMockCpr() {
  const requests = [];
  const proxies = [
    {
      id: "proxy_existing",
      name: "1",
      enabled: true,
      endpoint: "socks5h://198.51.100.6:1080",
    },
  ];
  let completeAttempts = 0;
  const server = http.createServer(async (req, res) => {
    const body = await readBody(req);
    requests.push({
      method: req.method,
      url: req.url,
      apiKey: req.headers["x-api-key"],
      body,
    });
    const send = (status, payload) => {
      const buffer = Buffer.from(JSON.stringify(payload));
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(buffer);
    };
    if (req.headers["x-api-key"] !== "test-admin-key") {
      send(401, { code: 40101, message: "unauthorized" });
      return;
    }
    if (req.method === "GET" && req.url.startsWith("/api/admin/proxies?")) {
      send(200, { code: 200, message: "OK", data: { items: proxies, page: 1 } });
      return;
    }
    if (req.method === "POST" && req.url === "/api/admin/proxies/create") {
      const item = Array.isArray(body) ? body[0] : body;
      const record = {
        id: "proxy_created",
        name: item.name,
        enabled: true,
        endpoint: "socks5h://203.0.113.20:1080",
      };
      proxies.push(record);
      send(200, {
        code: 200,
        message: "OK",
        data: [{ status: "succeeded", data: { record, configRevision: 2 } }],
      });
      return;
    }
    if (req.method === "POST" && req.url === "/api/admin/accounts/oauth/start") {
      assert.equal(body.provider, "openai");
      assert.equal(body.name, "");
      send(201, {
        code: 200,
        message: "OK",
        data: {
          flowId: "flow_test_123",
          authorizationUrl: "https://chatgpt.com/codex/desktop-auth?authorize_url=test",
          expiresAt: "2026-12-30T00:00:00Z",
        },
      });
      return;
    }
    if (req.method === "POST" && req.url === "/api/admin/accounts/oauth/complete") {
      completeAttempts += 1;
      if (completeAttempts === 1) {
        send(500, { code: 50001, message: "temporary failure" });
        return;
      }
      assert.equal(body.provider, "openai");
      assert.equal(body.flowId, "flow_test_123");
      assert.match(body.callbackUrl, /^http:\/\/127\.0\.0\.1:1455\/auth\/callback\?code=/);
      send(201, { code: 200, message: "OK", data: { accountId: "acct_mock_1" } });
      return;
    }
    send(404, { code: 40401, message: "not found" });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    requests,
    async close() {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

test("CPR client reuses endpoint-matching proxy, creates missing proxy, starts and completes OAuth", async () => {
  const mock = await startMockCpr();
  try {
    const client = new CprClient({
      apiUrl: mock.baseUrl,
      adminKey: "test-admin-key",
      publicUrl: "http://192.168.1.100:8080",
    });

    const reused = await client.ensureManagedProxy({
      protocol: "socks5",
      host: "198.51.100.6",
      port: 1080,
      username: "u",
      password: "p",
      hasAuth: true,
    });
    assert.equal(reused.id, "proxy_existing");
    assert.equal(reused.reused, true);
    assert.equal(mock.requests.filter((r) => r.url === "/api/admin/proxies/create").length, 0);

    const created = await client.ensureManagedProxy({
      protocol: "socks5",
      host: "203.0.113.20",
      port: 1080,
      username: "user name",
      password: "p@ss",
      hasAuth: true,
    });
    assert.equal(created.id, "proxy_created");
    assert.equal(created.reused, false);
    assert.match(created.name, /^fp-[0-9a-f]{12}$/);
    const createReq = mock.requests.find((r) => r.url === "/api/admin/proxies/create");
    assert.equal(
      createReq.body[0].proxyUrl,
      "socks5h://user%20name:p%40ss@203.0.113.20:1080",
    );

    const flow = await client.startOpenAiOAuth({ outboundProxyId: created.id });
    assert.equal(flow.flowId, "flow_test_123");
    assert.match(flow.authorizationUrl, /^https:\/\/chatgpt\.com\/codex\/desktop-auth\?/);
    const startReq = mock.requests.find((r) => r.url === "/api/admin/accounts/oauth/start");
    assert.equal(startReq.body.outboundProxyId, "proxy_created");

    const completed = await client.completeOpenAiOAuth({
      flowId: flow.flowId,
      callbackUrl: "http://127.0.0.1:1455/auth/callback?code=abc&state=def",
    });
    assert.equal(completed.accountId, "acct_mock_1");
    assert.equal(completed.attempts, 2);
    assert.ok(mock.requests.every((r) => r.apiKey === "test-admin-key"));
  } finally {
    await mock.close();
  }
});
