const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const SING_BOX_BIN = process.env.SING_BOX_BIN || "sing-box";

function isTruthyParam(value) {
  const s = String(value || "").trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes";
}

function decodeBase64Flexible(raw) {
  let s = String(raw || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  return Buffer.from(s, "base64").toString("utf8");
}

function safeDecode(value) {
  if (!value) return "";
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function parseRelayUri(input) {
  const raw = String(input || "").trim();
  if (!raw) {
    return null;
  }

  const schemeMatch = /^([a-z0-9+.-]+):\/\//i.exec(raw);
  if (!schemeMatch) {
    throw new Error("前置节点链接缺少协议前缀（支持 anytls:// / vless:// / trojan:// / ss:// / hy2:// / socks5:// / http://）");
  }
  const scheme = schemeMatch[1].toLowerCase();

  // Special handling for legacy Shadowsocks full-base64 format: ss://<base64>#name
  if (scheme === "ss") {
    const hashIdx = raw.indexOf("#");
    const name = hashIdx >= 0 ? safeDecode(raw.slice(hashIdx + 1)) : "";
    const body = hashIdx >= 0 ? raw.slice(5, hashIdx) : raw.slice(5);
    let method = "";
    let password = "";
    let host = "";
    let port = 0;

    if (body.includes("@")) {
      const parsed = new URL(raw);
      host = parsed.hostname;
      port = Number(parsed.port);
      const userInfo = parsed.password
        ? `${safeDecode(parsed.username)}:${safeDecode(parsed.password)}`
        : decodeBase64Flexible(safeDecode(parsed.username));
      const colon = userInfo.indexOf(":");
      if (colon <= 0) throw new Error("Shadowsocks 认证信息格式无效");
      method = userInfo.slice(0, colon);
      password = userInfo.slice(colon + 1);
    } else {
      const decoded = decodeBase64Flexible(body.split("?")[0]);
      const atIdx = decoded.lastIndexOf("@");
      if (atIdx <= 0) throw new Error("Shadowsocks Base64 链接格式无效");
      const cred = decoded.slice(0, atIdx);
      const hostPort = decoded.slice(atIdx + 1);
      const colon = cred.indexOf(":");
      const portColon = hostPort.lastIndexOf(":");
      if (colon <= 0 || portColon <= 0) throw new Error("Shadowsocks 链接缺少加密方式或端口");
      method = cred.slice(0, colon);
      password = cred.slice(colon + 1);
      host = hostPort.slice(0, portColon).replace(/^\[|\]$/g, "");
      port = Number(hostPort.slice(portColon + 1));
    }
    if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
      throw new Error("Shadowsocks 节点主机或端口无效");
    }
    return {
      protocol: "ss",
      host,
      port,
      name: name || `${host}:${port}`,
      sni: "",
      outbound: {
        type: "shadowsocks",
        tag: "relay",
        server: host,
        server_port: port,
        method,
        password,
      },
    };
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("前置节点 URL 格式无效");
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  const name = safeDecode(parsed.hash ? parsed.hash.slice(1) : "") || `${host}:${parsed.port || ""}`;
  const params = parsed.searchParams;
  const sni = params.get("sni") || params.get("peer") || params.get("servername") || "";
  const insecure = isTruthyParam(params.get("insecure") || params.get("allowInsecure") || params.get("skip-cert-verify"));
  const fp = params.get("fp") || "";
  const alpnRaw = params.get("alpn") || "";
  const alpn = alpnRaw ? alpnRaw.split(",").map((s) => s.trim()).filter(Boolean) : [];

  function buildTls(defaultEnabled = true) {
    const tls = { enabled: defaultEnabled };
    if (sni) tls.server_name = sni;
    if (insecure) tls.insecure = true;
    if (alpn.length) tls.alpn = alpn;
    if (fp) {
      tls.utls = { enabled: true, fingerprint: fp };
    }
    return tls;
  }

  if (scheme === "anytls") {
    const port = Number(parsed.port || 443);
    const password = safeDecode(parsed.username) || safeDecode(parsed.password);
    if (!host || !port || !password) {
      throw new Error("anytls:// 节点缺少密码、主机或端口");
    }
    return {
      protocol: "anytls",
      host,
      port,
      name,
      sni,
      outbound: {
        type: "anytls",
        tag: "relay",
        server: host,
        server_port: port,
        password,
        tls: buildTls(true),
      },
    };
  }

  if (scheme === "trojan") {
    const port = Number(parsed.port || 443);
    const password = safeDecode(parsed.username) || safeDecode(parsed.password);
    if (!host || !port || !password) {
      throw new Error("trojan:// 节点缺少密码、主机或端口");
    }
    const outbound = {
      type: "trojan",
      tag: "relay",
      server: host,
      server_port: port,
      password,
      tls: buildTls(true),
    };
    const netType = (params.get("type") || "tcp").toLowerCase();
    if (netType === "ws") {
      outbound.transport = {
        type: "ws",
        path: params.get("path") || "/",
        ...(params.get("host") ? { headers: { Host: params.get("host") } } : {}),
      };
    } else if (netType === "grpc") {
      outbound.transport = {
        type: "grpc",
        service_name: params.get("serviceName") || "",
      };
    }
    return { protocol: "trojan", host, port, name, sni, outbound };
  }

  if (scheme === "vless") {
    const port = Number(parsed.port || 443);
    const uuid = safeDecode(parsed.username);
    if (!host || !port || !uuid) {
      throw new Error("vless:// 节点缺少 UUID、主机或端口");
    }
    const security = (params.get("security") || "none").toLowerCase();
    const outbound = {
      type: "vless",
      tag: "relay",
      server: host,
      server_port: port,
      uuid,
    };
    const flow = params.get("flow") || "";
    if (flow) outbound.flow = flow;
    if (security === "tls" || security === "reality") {
      const tls = buildTls(true);
      if (security === "reality") {
        const pbk = params.get("pbk") || "";
        const sid = params.get("sid") || "";
        tls.reality = {
          enabled: true,
          public_key: pbk,
          ...(sid ? { short_id: sid } : {}),
        };
        if (!tls.utls) {
          tls.utls = { enabled: true, fingerprint: "chrome" };
        }
      }
      outbound.tls = tls;
    }
    const netType = (params.get("type") || "tcp").toLowerCase();
    if (netType === "ws") {
      outbound.transport = {
        type: "ws",
        path: params.get("path") || "/",
        ...(params.get("host") ? { headers: { Host: params.get("host") } } : {}),
      };
    } else if (netType === "grpc") {
      outbound.transport = {
        type: "grpc",
        service_name: params.get("serviceName") || "",
      };
    } else if (netType === "httpupgrade") {
      outbound.transport = {
        type: "httpupgrade",
        path: params.get("path") || "/",
        ...(params.get("host") ? { host: params.get("host") } : {}),
      };
    }
    return { protocol: "vless", host, port, name, sni, outbound };
  }

  if (scheme === "hysteria2" || scheme === "hy2") {
    const port = Number(parsed.port || 443);
    const password = safeDecode(parsed.username) || safeDecode(parsed.password);
    if (!host || !port || !password) {
      throw new Error("hysteria2:// 节点缺少密码、主机或端口");
    }
    const outbound = {
      type: "hysteria2",
      tag: "relay",
      server: host,
      server_port: port,
      password,
      tls: buildTls(true),
    };
    const obfs = params.get("obfs");
    if (obfs) {
      outbound.obfs = {
        type: obfs,
        password: params.get("obfs-password") || "",
      };
    }
    return { protocol: "hysteria2", host, port, name, sni, outbound };
  }

  if (scheme === "socks5" || scheme === "socks5h" || scheme === "socks") {
    const port = Number(parsed.port || 1080);
    if (!host || !port) throw new Error("socks5:// 前置节点缺少主机或端口");
    const outbound = {
      type: "socks",
      tag: "relay",
      server: host,
      server_port: port,
      version: "5",
    };
    if (parsed.username) outbound.username = safeDecode(parsed.username);
    if (parsed.password) outbound.password = safeDecode(parsed.password);
    return { protocol: "socks5", host, port, name, sni: "", outbound };
  }

  if (scheme === "http" || scheme === "https") {
    const port = Number(parsed.port || (scheme === "https" ? 443 : 80));
    if (!host || !port) throw new Error(`${scheme}:// 前置节点缺少主机或端口`);
    const outbound = {
      type: "http",
      tag: "relay",
      server: host,
      server_port: port,
    };
    if (parsed.username) outbound.username = safeDecode(parsed.username);
    if (parsed.password) outbound.password = safeDecode(parsed.password);
    if (scheme === "https") {
      outbound.tls = buildTls(true);
    }
    return { protocol: scheme, host, port, name, sni, outbound };
  }

  throw new Error(
    `暂不支持的前置节点协议 "${scheme}://"（支持 anytls / vless / trojan / ss / hysteria2 / socks5 / http）`,
  );
}

function publicRelay(parsed) {
  if (!parsed) return null;
  return {
    protocol: parsed.protocol,
    host: parsed.host,
    port: parsed.port,
    name: parsed.name,
    sni: parsed.sni || "",
  };
}

function buildLandingOutbound(landingProxy, detourTag) {
  if (!landingProxy) return null;
  const outbound = {
    type: landingProxy.protocol === "socks5" ? "socks" : "http",
    tag: "landing",
    server: landingProxy.host,
    server_port: landingProxy.port,
    ...(detourTag ? { detour: detourTag } : {}),
  };
  if (landingProxy.protocol === "socks5") {
    outbound.version = "5";
  }
  if (landingProxy.username) outbound.username = landingProxy.username;
  if (landingProxy.password) outbound.password = landingProxy.password;
  return outbound;
}

function buildSingBoxConfig({ listenPort, relay, landingProxy }) {
  if (!relay && !landingProxy) {
    throw new Error("至少需要前置节点或落地代理");
  }
  const outbounds = [];
  let finalTag = "relay";
  if (landingProxy && relay) {
    outbounds.push(buildLandingOutbound(landingProxy, "relay"));
    outbounds.push(relay.outbound);
    finalTag = "landing";
  } else if (relay) {
    outbounds.push(relay.outbound);
    finalTag = "relay";
  } else {
    outbounds.push(buildLandingOutbound(landingProxy, null));
    finalTag = "landing";
  }

  return {
    log: { level: "warn", timestamp: false },
    dns: {
      servers: [{ tag: "local", type: "local" }],
      final: "local",
    },
    inbounds: [
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: listenPort,
      },
    ],
    outbounds,
    route: {
      final: finalTag,
      default_domain_resolver: "local",
    },
  };
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = addr && typeof addr === "object" ? addr.port : 0;
      server.close(() => resolve(port));
    });
  });
}

function waitPortReady(port, child, getStderr, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve();
    };
    child.once("exit", (code, signal) => {
      finish(
        new Error(
          `sing-box 提前退出 (code=${code}, signal=${signal}): ${getStderr().trim().slice(0, 300)}`,
        ),
      );
    });
    child.once("error", (err) => {
      if (err.code === "ENOENT") {
        finish(new Error(`未找到 sing-box 可执行文件 (${SING_BOX_BIN})，请使用最新版 Docker 镜像或安装 sing-box`));
      } else {
        finish(err);
      }
    });
    const probe = () => {
      if (settled) return;
      if (Date.now() > deadline) {
        finish(new Error(`sing-box 本地端口启动超时: ${getStderr().trim().slice(0, 300)}`));
        return;
      }
      const sock = net.connect(port, "127.0.0.1");
      sock.once("connect", () => {
        sock.destroy();
        finish(null);
      });
      sock.once("error", () => {
        sock.destroy();
        setTimeout(probe, 100);
      });
    };
    probe();
  });
}

async function startSingBoxChain({ relayUri, landingProxy, log } = {}) {
  const relay = relayUri ? parseRelayUri(relayUri) : null;
  if (!relay && !landingProxy) {
    throw new Error("startSingBoxChain 需要至少一个前置节点或落地代理");
  }
  const listenPort = await getFreePort();
  const config = buildSingBoxConfig({ listenPort, relay, landingProxy });
  const configPath = path.join(
    os.tmpdir(),
    `fp-singbox-${process.pid}-${crypto.randomBytes(6).toString("hex")}.json`,
  );
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2), { mode: 0o600 });

  let stderrBuf = "";
  let closed = false;
  const child = spawn(SING_BOX_BIN, ["run", "-c", configPath], {
    stdio: ["ignore", "pipe", "pipe"],
  });

  child.stderr.on("data", (chunk) => {
    const text = chunk.toString("utf8").replace(/\x1b\[[0-9;]*m/g, "");
    stderrBuf = (stderrBuf + text).slice(-4000);
    if (!closed && /error|fatal/i.test(text)) {
      const line = text.trim().split("\n")[0];
      if (line) {
        log?.(`sing-box: ${line.slice(0, 200)}`);
      }
    }
  });

  async function cleanup() {
    if (closed) return;
    closed = true;
    try {
      if (child.exitCode === null && !child.killed) {
        child.kill("SIGTERM");
        await new Promise((resolve) => {
          const t = setTimeout(() => {
            try {
              child.kill("SIGKILL");
            } catch {}
            resolve();
          }, 1500);
          child.once("exit", () => {
            clearTimeout(t);
            resolve();
          });
        });
      }
    } catch {}
    try {
      fs.rmSync(configPath, { force: true });
    } catch {}
  }

  try {
    await waitPortReady(listenPort, child, () => stderrBuf);
  } catch (error) {
    await cleanup();
    throw error;
  }

  return {
    port: listenPort,
    server: `http://127.0.0.1:${listenPort}`,
    relay: publicRelay(relay),
    close: cleanup,
  };
}

module.exports = {
  SING_BOX_BIN,
  buildSingBoxConfig,
  parseRelayUri,
  publicRelay,
  startSingBoxChain,
};
