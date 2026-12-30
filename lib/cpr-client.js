const crypto = require("node:crypto");

const DEFAULT_TIMEOUT_MS = 30000;

class CprError extends Error {
  constructor(message, options = {}) {
    super(message);
    this.name = "CprError";
    this.status = options.status;
    this.code = options.code || "CPR_ERROR";
    this.details = options.details;
  }
}

function proxyUrlForCpr(proxy) {
  const scheme = proxy.protocol === "socks5" ? "socks5h" : proxy.protocol;
  const host = proxy.host.includes(":") ? `[${proxy.host}]` : proxy.host;
  const auth = proxy.hasAuth
    ? `${encodeURIComponent(proxy.username || "")}:${encodeURIComponent(proxy.password || "")}@`
    : "";
  return `${scheme}://${auth}${host}:${proxy.port}`;
}

function endpointHostPort(endpoint) {
  try {
    const parsed = new URL(endpoint);
    const proto = parsed.protocol.toLowerCase();
    const defaultPort =
      proto === "https:"
        ? "443"
        : proto === "socks5:" || proto === "socks5h:"
          ? "1080"
          : "80";
    const port = parsed.port || defaultPort;
    return `${parsed.hostname.toLowerCase()}:${port}`;
  } catch {
    return "";
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

class CprClient {
  constructor({ apiUrl, adminKey, publicUrl } = {}) {
    this.apiUrl = String(apiUrl || "").trim().replace(/\/+$/, "");
    this.adminKey = String(adminKey || "").trim();
    this.publicUrl = String(publicUrl || this.apiUrl || "").trim().replace(/\/+$/, "");
    if (!this.apiUrl) {
      throw new Error("CPR_API_URL 未配置");
    }
    if (!this.adminKey) {
      throw new Error("CPR_ADMIN_KEY 未配置");
    }
  }

  async request(pathname, options = {}) {
    const method = options.method || "GET";
    const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    let text = "";
    try {
      response = await fetch(`${this.apiUrl}${pathname}`, {
        method,
        headers: {
          Accept: "application/json, text/plain, */*",
          "x-api-key": this.adminKey,
          Referer: `${this.publicUrl}/accounts`,
          ...(options.body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
      });
      text = await response.text();
    } catch (error) {
      throw new CprError(`CPR 请求失败: ${error.name === "AbortError" ? "timeout" : error.message}`);
    } finally {
      clearTimeout(timer);
    }

    let payload = null;
    try {
      payload = text ? JSON.parse(text) : null;
    } catch {
      payload = null;
    }
    const envelopeCode = Number(payload?.code);
    const message =
      String(payload?.message || payload?.error?.message || payload?.error || "").trim()
      || `HTTP ${response.status}`;
    if (!response.ok || (Number.isFinite(envelopeCode) && ![0, 200, 201, 202, 204].includes(envelopeCode))) {
      throw new CprError(message, {
        status: response.status,
        code: payload?.code ? `CPR_${payload.code}` : "CPR_HTTP_ERROR",
        details: payload?.data,
      });
    }
    if (payload && typeof payload === "object" && "data" in payload) {
      return payload.data;
    }
    return payload;
  }

  async listAllProxies() {
    const items = [];
    for (let page = 1; page <= 20; page += 1) {
      const data = await this.request(`/api/admin/proxies?page=${page}&pageSize=200`);
      const batch = Array.isArray(data?.items) ? data.items : [];
      items.push(...batch);
      if (batch.length < 200) {
        break;
      }
    }
    return items;
  }

  async ensureManagedProxy(proxy, options = {}) {
    if (!proxy) {
      throw new CprError("导入 CPR 需要提供代理 URL");
    }
    const log = typeof options.log === "function" ? options.log : () => {};
    if (options.cprProxyId) {
      return {
        id: String(options.cprProxyId),
        name: null,
        reused: true,
        source: "configured",
      };
    }

    const allProxies = await this.listAllProxies();
    const target = `${String(proxy.host).toLowerCase()}:${proxy.port}`;
    const endpointMatches = allProxies.filter(
      (item) => item && item.enabled !== false && endpointHostPort(item.endpoint) === target,
    );
    if (endpointMatches.length > 0) {
      const preferredProtocol = proxy.protocol === "socks5" ? "socks5" : "http";
      const preferred = endpointMatches.filter((item) => {
        const scheme = String(item.endpoint || "").split(":")[0].toLowerCase();
        return preferredProtocol === "socks5"
          ? scheme === "socks5" || scheme === "socks5h"
          : scheme === "http";
      });
      const picked = preferred[0] || endpointMatches[0];
      return {
        id: picked.id,
        name: picked.name,
        reused: true,
        source: preferred.length ? "endpoint-match" : "endpoint-match-cross-protocol",
      };
    }

    const proxyUrl = proxyUrlForCpr(proxy);
    const name = `fp-${crypto.createHash("sha256").update(proxyUrl).digest("hex").slice(0, 12)}`;
    log(`CPR 中未找到 ${proxy.host}:${proxy.port} 的受管代理，创建 ${name}`);
    let created;
    try {
      const data = await this.request("/api/admin/proxies/create", {
        method: "POST",
        body: [{ name, proxyUrl }],
      });
      created = Array.isArray(data) ? data[0] : data?.items?.[0] || data?.[0];
    } catch (error) {
      // A concurrent request may have created the same URL; re-check the list.
      const retryList = await this.listAllProxies().catch(() => []);
      const retryMatch = retryList.find(
        (item) => item && item.enabled !== false && endpointHostPort(item.endpoint) === target,
      );
      if (retryMatch) {
        return {
          id: retryMatch.id,
          name: retryMatch.name,
          reused: true,
          source: "endpoint-match-after-create-error",
        };
      }
      throw error;
    }
    const record = created?.data?.record || created?.record;
    if (created?.status !== "succeeded" || !record?.id) {
      throw new CprError(
        `创建 CPR 受管代理失败: ${created?.message || JSON.stringify(created || {}).slice(0, 300)}`,
        { status: created?.httpStatus, code: "CPR_PROXY_CREATE_FAILED" },
      );
    }
    return {
      id: record.id,
      name: record.name || name,
      reused: false,
      source: "created",
    };
  }

  async startOpenAiOAuth({ outboundProxyId, name = "" } = {}) {
    if (!outboundProxyId) {
      throw new CprError("CPR OAuth start 缺少 outboundProxyId");
    }
    const data = await this.request("/api/admin/accounts/oauth/start", {
      method: "POST",
      body: {
        provider: "openai",
        name: String(name || ""),
        outboundProxyId,
      },
    });
    if (!data?.flowId || !data?.authorizationUrl) {
      throw new CprError("CPR OAuth start 返回缺少 flowId 或 authorizationUrl");
    }
    return {
      flowId: String(data.flowId),
      authorizationUrl: String(data.authorizationUrl),
      expiresAt: data.expiresAt || null,
    };
  }

  async completeOpenAiOAuth({ flowId, callbackUrl } = {}) {
    if (!flowId || !callbackUrl) {
      throw new CprError("CPR OAuth complete 缺少 flowId 或 callbackUrl");
    }
    const body = {
      provider: "openai",
      flowId,
      callbackUrl,
    };
    let lastError = null;
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      try {
        const data = await this.request("/api/admin/accounts/oauth/complete", {
          method: "POST",
          body,
        });
        if (!data?.accountId) {
          throw new CprError("CPR OAuth complete 返回缺少 accountId");
        }
        return {
          accountId: String(data.accountId),
          attempts: attempt,
        };
      } catch (error) {
        lastError = error;
        const retryable = error instanceof CprError
          && (error.status === 409 || (Number(error.status) >= 500 && Number(error.status) < 600) || error.code === "CPR_ERROR");
        if (!retryable || attempt >= 2) {
          break;
        }
        await sleep(1500);
      }
    }
    throw lastError;
  }
}

module.exports = {
  CprClient,
  CprError,
  endpointHostPort,
  proxyUrlForCpr,
};
