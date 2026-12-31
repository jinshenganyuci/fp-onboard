const http = require("node:http");

// Shared ref-counted OAuth callback multiplexer so multiple concurrent jobs
// can all listen on http://127.0.0.1:1455/auth/callback without EADDRINUSE.
// Incoming callbacks are routed to the exact job matching ?state=...

const serversByBindKey = new Map();

function parseCallbackTarget(redirectUri) {
  const parsed = new URL(redirectUri);
  if (parsed.protocol !== "http:") {
    const err = new Error("当前 worker 只支持 http:// 本地回调");
    err.code = "UNSUPPORTED_REDIRECT_URI";
    throw err;
  }
  if (!["localhost", "127.0.0.1", "::1"].includes(parsed.hostname)) {
    const err = new Error("当前 worker 只支持 localhost/127.0.0.1 回调");
    err.code = "UNSUPPORTED_REDIRECT_URI";
    throw err;
  }
  return {
    origin: `${parsed.protocol}//${parsed.host}`,
    bindHost: parsed.hostname === "::1" ? "::1" : "127.0.0.1",
    port: Number(parsed.port || 80),
    pathname: parsed.pathname || "/auth/callback",
  };
}

function parseCallbackParams(urlString) {
  try {
    const url = new URL(urlString);
    return {
      code: url.searchParams.get("code") || "",
      state: url.searchParams.get("state") || "",
      error: url.searchParams.get("error") || "",
      errorDescription: url.searchParams.get("error_description") || "",
    };
  } catch {
    return { code: "", state: "", error: "", errorDescription: "" };
  }
}

function renderCallbackHtml(ok, target, customHint) {
  const hint = customHint || (ok
    ? "可以关闭此页面，回到上号工作台查看结果。"
    : "回调缺少 code/state 或带有 error 参数，请回到工作台查看失败原因。");
  return `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OAuth 回调已捕获</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f172a;color:#e2e8f0;font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:640px;padding:32px;border:1px solid #334155;border-radius:18px;background:#111c33;box-shadow:0 20px 60px rgba(0,0,0,.35)}
h1{margin:0 0 12px;font-size:22px;color:${ok ? "#86efac" : "#fca5a5"}}
p{margin:8px 0;color:#cbd5e1}
code{word-break:break-all;color:#93c5fd}
</style></head>
<body><main>
<h1>${ok ? "OAuth 回调已捕获" : "OAuth 回调失败"}</h1>
<p>${hint}</p>
<p><code>${ok ? target.origin + target.pathname : "error"}</code></p>
</main></body></html>`;
}

function createSharedServer(bindKey, target) {
  const entry = {
    bindKey,
    target,
    server: null,
    listeners: new Map(), // listenerId -> { pathname, state, onCallback, log }
    readyPromise: null,
    closing: false,
  };

  const server = http.createServer((req, res) => {
    let parsedPath;
    try {
      parsedPath = new URL(req.url, "http://localhost");
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    const matchingPath = [...entry.listeners.values()].filter(
      (l) => l.pathname === parsedPath.pathname,
    );
    if (matchingPath.length === 0) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const callbackUrl = `${target.origin}${req.url.startsWith("/") ? req.url : `/${req.url}`}`;
    const params = parseCallbackParams(callbackUrl);
    const ok = Boolean(params.code && !params.error);

    let matched = null;
    if (params.state) {
      matched = matchingPath.find((l) => l.state && l.state === params.state) || null;
    }
    if (!matched && matchingPath.length === 1) {
      matched = matchingPath[0];
    }

    res.writeHead(ok ? 200 : 400, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(renderCallbackHtml(ok, target, matched?.hint));

    if (matched) {
      matched.log?.(
        ok ? `本地 ${target.port} 已收到 OAuth 回调` : "本地回调收到错误参数",
        ok ? "success" : "warn",
      );
      try {
        matched.onCallback({ url: callbackUrl, ...params });
      } catch {}
    }
  });

  entry.server = server;
  entry.readyPromise = new Promise((resolve, reject) => {
    const onError = (error) => {
      serversByBindKey.delete(bindKey);
      if (error.code === "EADDRINUSE") {
        const wrapped = new Error(`回调端口 ${target.port} 已被其他进程占用`);
        wrapped.code = "CALLBACK_PORT_IN_USE";
        reject(wrapped);
      } else {
        reject(error);
      }
    };
    server.once("error", onError);
    server.listen(target.port, target.bindHost, () => {
      server.off("error", onError);
      resolve(entry);
    });
  });

  serversByBindKey.set(bindKey, entry);
  return entry;
}

let nextListenerId = 1;

async function registerCallbackListener({ redirectUri, state = "", onCallback, log, hint }) {
  const target = parseCallbackTarget(redirectUri);
  const bindKey = `${target.bindHost}:${target.port}`;
  let entry = serversByBindKey.get(bindKey);
  if (!entry || entry.closing) {
    entry = createSharedServer(bindKey, target);
  }
  await entry.readyPromise;

  const id = nextListenerId;
  nextListenerId += 1;
  entry.listeners.set(id, {
    id,
    pathname: target.pathname,
    state: String(state || ""),
    onCallback,
    log,
    hint,
  });

  let closed = false;
  return {
    port: target.port,
    bindHost: target.bindHost,
    close(cb) {
      if (closed) {
        if (typeof cb === "function") cb();
        return Promise.resolve();
      }
      closed = true;
      entry.listeners.delete(id);
      if (entry.listeners.size === 0 && serversByBindKey.get(bindKey) === entry) {
        entry.closing = true;
        serversByBindKey.delete(bindKey);
        return new Promise((resolve) => {
          entry.server.close(() => {
            if (typeof cb === "function") cb();
            resolve();
          });
        });
      }
      if (typeof cb === "function") cb();
      return Promise.resolve();
    },
  };
}

module.exports = {
  parseCallbackParams,
  parseCallbackTarget,
  registerCallbackListener,
};
