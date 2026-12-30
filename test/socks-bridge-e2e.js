// Verifies the loopback HTTP CONNECT -> authenticated SOCKS5 bridge with curl.
const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");

const {
  buildSocksConnectRequest,
  parseConnectTarget,
  startSocks5Bridge,
} = require("../lib/socks-bridge");
const { startTestSocks5Server } = require("./support/socks5-proxy");

const execFileAsync = promisify(execFile);

async function main() {
  assert.deepEqual(parseConnectTarget("ipwho.is:443"), { host: "ipwho.is", port: 443 });
  assert.deepEqual(parseConnectTarget("[2001:db8::1]:8443"), {
    host: "2001:db8::1",
    port: 8443,
  });
  assert.throws(() => parseConnectTarget("bad-target"));
  assert.deepEqual(
    [...buildSocksConnectRequest("1.2.3.4", 443)],
    [0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xbb],
  );
  const domainRequest = buildSocksConnectRequest("ipwho.is", 443);
  assert.equal(domainRequest[3], 0x03);
  assert.equal(domainRequest[4], "ipwho.is".length);
  assert.equal(
    domainRequest.subarray(5, 5 + "ipwho.is".length).toString("utf8"),
    "ipwho.is",
  );

  const upstream = await startTestSocks5Server({
    username: "socks-user",
    password: "socks-pass",
  });
  const bridge = await startSocks5Bridge({
    proxy: {
      protocol: "socks5",
      host: "127.0.0.1",
      port: upstream.port,
      username: "socks-user",
      password: "socks-pass",
      hasAuth: true,
    },
    log: (message) => console.error("bridge:", message),
  });
  try {
    const { stdout } = await execFileAsync(
      "curl",
      [
        "-fsS",
        "--max-time",
        "25",
        "-x",
        `http://127.0.0.1:${bridge.port}`,
        "https://ipwho.is/",
      ],
      {
        timeout: 30000,
        env: { ...process.env, NO_PROXY: "", no_proxy: "" },
      },
    );
    const payload = JSON.parse(stdout);
    assert.equal(payload.success, true);
    assert.ok(payload.ip);
    assert.ok(upstream.stats.authSuccess >= 1, "upstream SOCKS5 auth must be used");
    assert.ok(
      upstream.stats.targets.includes("ipwho.is:443"),
      "bridge must pass the hostname to SOCKS5 for remote DNS",
    );
    console.log("SOCKS_BRIDGE_E2E_OK", JSON.stringify({
      bridgePort: bridge.port,
      upstreamConnections: upstream.stats.connections,
      authSuccess: upstream.stats.authSuccess,
      target: upstream.stats.targets[0],
      exitIp: payload.ip,
      bridgeConnections: bridge.connectionCount,
    }));
  } finally {
    await bridge.close();
    await upstream.close();
  }
}

main().catch((error) => {
  console.error("SOCKS_BRIDGE_E2E_FAILED:", error);
  process.exit(1);
});
