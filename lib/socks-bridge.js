// Chromium/Playwright does not support SOCKS5 username/password auth.
// This loopback HTTP CONNECT bridge accepts an unauthenticated local connection
// from the browser and performs the authenticated SOCKS5 CONNECT upstream.
const { once } = require("node:events");
const http = require("node:http");
const net = require("node:net");

const HANDSHAKE_TIMEOUT_MS = 15000;

class SocketReader {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.ended = false;
    this.error = null;
    this.onData = (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.flush();
    };
    this.onEnd = () => {
      this.ended = true;
      this.flush();
    };
    this.onError = (error) => {
      this.error = error;
      this.flush();
    };
    socket.on("data", this.onData);
    socket.on("end", this.onEnd);
    socket.on("close", this.onEnd);
    socket.on("error", this.onError);
  }

  flush() {
    const waiters = this.waiters;
    this.waiters = [];
    for (const waiter of waiters) {
      waiter();
    }
  }

  read(length) {
    return new Promise((resolve, reject) => {
      const attempt = () => {
        if (this.error) {
          reject(this.error);
          return;
        }
        if (this.buffer.length >= length) {
          const value = this.buffer.subarray(0, length);
          this.buffer = this.buffer.subarray(length);
          resolve(value);
          return;
        }
        if (this.ended) {
          reject(new Error("SOCKS5 上游代理提前关闭连接"));
          return;
        }
        this.waiters.push(attempt);
      };
      attempt();
    });
  }

  takeRest() {
    const value = this.buffer;
    this.buffer = Buffer.alloc(0);
    return value;
  }

  detach() {
    this.socket.off("data", this.onData);
    this.socket.off("end", this.onEnd);
    this.socket.off("close", this.onEnd);
    this.socket.off("error", this.onError);
  }
}

function encodeIpv6(host) {
  let value = String(host).replace(/^\[|\]$/g, "");
  const zone = value.indexOf("%");
  if (zone >= 0) {
    value = value.slice(0, zone);
  }
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    const octets = value.slice(lastColon + 1).split(".").map(Number);
    value =
      value.slice(0, lastColon + 1)
      + (((octets[0] << 8) | octets[1]).toString(16))
      + ":"
      + (((octets[2] << 8) | octets[3]).toString(16));
  }
  const [left, right] = value.split("::");
  const leftGroups = left ? left.split(":") : [];
  const rightGroups = right ? right.split(":") : [];
  const missing = 8 - leftGroups.length - rightGroups.length;
  const groups = [...leftGroups, ...Array(Math.max(0, missing)).fill("0"), ...rightGroups];
  const buffer = Buffer.alloc(16);
  groups.forEach((group, index) => {
    buffer.writeUInt16BE(Number.parseInt(group || "0", 16), index * 2);
  });
  return buffer;
}

function buildSocksConnectRequest(host, port) {
  const version = net.isIP(host);
  let address;
  if (version === 4) {
    address = Buffer.from(host.split(".").map(Number));
    const portBuffer = Buffer.alloc(2);
    portBuffer.writeUInt16BE(port);
    return Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), address, portBuffer]);
  }
  if (version === 6) {
    address = encodeIpv6(host);
    const portBuffer = Buffer.alloc(2);
    portBuffer.writeUInt16BE(port);
    return Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x04]), address, portBuffer]);
  }
  address = Buffer.from(host, "utf8");
  if (address.length > 255) {
    throw new Error("目标主机名过长，SOCKS5 无法编码");
  }
  const portBuffer = Buffer.alloc(2);
  portBuffer.writeUInt16BE(port);
  return Buffer.concat([
    Buffer.from([0x05, 0x01, 0x00, 0x03, address.length]),
    address,
    portBuffer,
  ]);
}

const SOCKS_REPLY_MESSAGES = {
  0x01: "general SOCKS server failure",
  0x02: "connection not allowed by ruleset",
  0x03: "network unreachable",
  0x04: "host unreachable",
  0x05: "connection refused",
  0x06: "TTL expired",
  0x07: "command not supported",
  0x08: "address type not supported",
};

async function negotiateSocks5(upstream, reader, proxy, targetHost, targetPort) {
  const hasAuth = Boolean(proxy.username || proxy.password);
  const methods = hasAuth ? [0x00, 0x02] : [0x00];
  upstream.write(Buffer.from([0x05, methods.length, ...methods]));
  const methodReply = await reader.read(2);
  if (methodReply[0] !== 0x05) {
    throw new Error("上游代理返回的不是 SOCKS5 协议");
  }
  const method = methodReply[1];
  if (method === 0x02) {
    if (!hasAuth) {
      throw new Error("上游 SOCKS5 要求用户名密码认证，但代理 URL 未提供");
    }
    const username = Buffer.from(String(proxy.username || ""), "utf8");
    const password = Buffer.from(String(proxy.password || ""), "utf8");
    if (username.length > 255 || password.length > 255) {
      throw new Error("SOCKS5 用户名或密码超过 255 字节");
    }
    upstream.write(
      Buffer.concat([
        Buffer.from([0x01, username.length]),
        username,
        Buffer.from([password.length]),
        password,
      ]),
    );
    const authReply = await reader.read(2);
    if (authReply[0] !== 0x01 || authReply[1] !== 0x00) {
      throw new Error("SOCKS5 用户名密码认证失败");
    }
  } else if (method !== 0x00) {
    throw new Error(`上游 SOCKS5 选择了不支持的认证方式: 0x${method.toString(16)}`);
  }

  upstream.write(buildSocksConnectRequest(targetHost, targetPort));
  const replyHead = await reader.read(4);
  if (replyHead[0] !== 0x05) {
    throw new Error("SOCKS5 CONNECT 回复格式无效");
  }
  if (replyHead[1] !== 0x00) {
    throw new Error(
      `SOCKS5 CONNECT 失败: ${SOCKS_REPLY_MESSAGES[replyHead[1]] || `code 0x${replyHead[1].toString(16)}`}`,
    );
  }
  const addressType = replyHead[3];
  if (addressType === 0x01) {
    await reader.read(4);
  } else if (addressType === 0x04) {
    await reader.read(16);
  } else if (addressType === 0x03) {
    const lengthBytes = await reader.read(1);
    await reader.read(lengthBytes[0]);
  } else {
    throw new Error("SOCKS5 CONNECT 回复使用未知地址类型");
  }
  await reader.read(2);
}

function parseConnectTarget(rawTarget) {
  const value = String(rawTarget || "").trim();
  const bracketed = /^\[([^\]]+)\]:(\d+)$/.exec(value);
  const plain = /^([^:]+):(\d+)$/.exec(value);
  const match = bracketed || plain;
  if (!match) {
    throw new Error("CONNECT 目标格式无效");
  }
  const port = Number(match[2]);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error("CONNECT 目标端口无效");
  }
  return { host: match[1], port };
}

async function startSocks5Bridge({ proxy, log } = {}) {
  if (!proxy || proxy.protocol !== "socks5") {
    throw new Error("startSocks5Bridge 需要 socks5 代理配置");
  }
  const sockets = new Set();
  let closed = false;
  let connectionCount = 0;

  const track = (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    return socket;
  };

  const server = http.createServer((req, res) => {
    let targetUrl;
    try {
      targetUrl = new URL(req.url);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("Invalid proxy URL");
      return;
    }
    if (targetUrl.protocol !== "http:" || !targetUrl.hostname) {
      res.writeHead(405, { "Content-Type": "text/plain" });
      res.end("Only HTTP and CONNECT supported");
      return;
    }
    const targetPort = Number(targetUrl.port || 80);
    const targetHost = targetUrl.hostname;
    const reqPath = `${targetUrl.pathname || "/"}${targetUrl.search || ""}`;
    let upstream = null;
    let reader = null;
    let responded = false;

    const failHttp = (message) => {
      if (!responded && !res.headersSent) {
        responded = true;
        res.writeHead(502, { "Content-Type": "text/plain", Connection: "close" });
        res.end("Bad Gateway");
      }
      upstream?.destroy();
      if (!closed && message) {
        log?.(`SOCKS5 HTTP 桥接失败：${message}`);
      }
    };

    (async () => {
      upstream = track(net.connect(proxy.port, proxy.host));
      upstream.setTimeout(HANDSHAKE_TIMEOUT_MS, () => {
        failHttp("连接/握手超时");
      });
      upstream.on("error", (error) => {
        if (!responded) {
          failHttp(`上游连接错误：${error.code || error.message}`);
        }
      });
      await once(upstream, "connect");
      reader = new SocketReader(upstream);
      await negotiateSocks5(upstream, reader, proxy, targetHost, targetPort);
      upstream.setTimeout(0);
      const earlyPayload = reader.takeRest();
      reader.detach();
      reader = null;
      if (earlyPayload.length) {
        upstream.unshift(earlyPayload);
      }
      connectionCount += 1;

      const forwardHeaders = { ...req.headers };
      delete forwardHeaders["proxy-connection"];
      delete forwardHeaders["proxy-authorization"];
      delete forwardHeaders["keep-alive"];
      forwardHeaders.host = targetUrl.host;
      forwardHeaders.connection = "close";

      const proxyReq = http.request({
        host: targetHost,
        port: targetPort,
        method: req.method,
        path: reqPath,
        headers: forwardHeaders,
        agent: false,
        createConnection: () => upstream,
      });

      proxyReq.on("response", (proxyRes) => {
        responded = true;
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      });
      proxyReq.on("error", (error) => {
        failHttp(error.message);
      });
      req.pipe(proxyReq);
    })().catch((error) => {
      reader?.detach();
      failHttp(error.message);
    });
  });

  server.on("connect", (req, clientSocket, head) => {
    track(clientSocket);
    clientSocket.on("error", () => {});
    let upstream = null;
    let established = false;
    let reader = null;
    let failed = false;
    const fail = (message) => {
      if (failed) {
        return;
      }
      failed = true;
      if (!established) {
        clientSocket.write(
          "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        );
      }
      upstream?.destroy();
      clientSocket.destroy();
      if (!closed && message) {
        log?.(`SOCKS5 桥接失败：${message}`);
      }
    };

    (async () => {
      const target = parseConnectTarget(req.url);
      upstream = track(net.connect(proxy.port, proxy.host));
      upstream.setTimeout(HANDSHAKE_TIMEOUT_MS, () => {
        fail("连接/握手超时");
      });
      upstream.on("error", (error) => {
        if (!established) {
          fail(`上游连接错误：${error.code || error.message}`);
        }
      });
      await once(upstream, "connect");
      reader = new SocketReader(upstream);
      await negotiateSocks5(upstream, reader, proxy, target.host, target.port);
      upstream.setTimeout(0);
      const earlyPayload = reader.takeRest();
      reader.detach();
      reader = null;
      established = true;
      connectionCount += 1;
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length) {
        upstream.write(head);
      }
      if (earlyPayload.length) {
        clientSocket.write(earlyPayload);
      }
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    })().catch((error) => {
      reader?.detach();
      fail(error.message);
    });
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  const port = address && typeof address === "object" ? address.port : 0;
  if (!port) {
    throw new Error("SOCKS5 本地桥接端口分配失败");
  }

  return {
    port,
    get connectionCount() {
      return connectionCount;
    },
    async close() {
      if (closed) {
        return;
      }
      closed = true;
      for (const socket of sockets) {
        socket.destroy();
      }
      sockets.clear();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

module.exports = {
  buildSocksConnectRequest,
  encodeIpv6,
  negotiateSocks5,
  parseConnectTarget,
  startSocks5Bridge,
};
