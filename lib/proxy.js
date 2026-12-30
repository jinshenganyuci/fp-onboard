function parseProxyUrl(input) {
  if (input === undefined || input === null) {
    return null;
  }
  let raw = String(input).trim();
  if (!raw) {
    return null;
  }
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    raw = `http://${raw}`;
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("代理 URL 格式无效");
  }
  let protocol = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (protocol === "socks5h") {
    protocol = "socks5";
  }
  if (!["http", "socks5"].includes(protocol)) {
    throw new Error("代理仅支持 http:// 与 socks5://（socks5h 也会按 socks5 处理）");
  }
  if (!parsed.hostname) {
    throw new Error("代理 URL 缺少主机名");
  }
  const port = Number(parsed.port || (protocol === "http" ? 80 : 1080));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error("代理端口无效");
  }
  const username = parsed.username ? decodeURIComponent(parsed.username) : undefined;
  const password = parsed.password ? decodeURIComponent(parsed.password) : undefined;
  const hostForUrl = parsed.hostname.includes(":") ? `[${parsed.hostname}]` : parsed.hostname;
  const server = `${protocol}://${hostForUrl}:${port}`;
  return {
    protocol,
    host: parsed.hostname,
    port,
    server,
    username,
    password,
    hasAuth: Boolean(username || password),
  };
}

function toPlaywrightProxy(proxy) {
  if (!proxy) {
    return undefined;
  }
  return {
    server: proxy.server,
    username: proxy.username || undefined,
    password: proxy.password || undefined,
    // The OAuth callback is on the worker itself and must never go through
    // the remote proxy.
    bypass: "localhost,127.0.0.1,::1",
  };
}

function publicProxy(proxy) {
  if (!proxy) {
    return null;
  }
  return {
    protocol: proxy.protocol,
    host: proxy.host,
    port: proxy.port,
    server: proxy.server,
    hasAuth: proxy.hasAuth,
  };
}

function formatProxyForLog(proxy) {
  if (!proxy) {
    return "direct";
  }
  return `${proxy.server}${proxy.hasAuth ? " (auth)" : ""}`;
}

module.exports = {
  formatProxyForLog,
  parseProxyUrl,
  publicProxy,
  toPlaywrightProxy,
};
