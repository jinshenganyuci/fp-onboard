const { fetchImapMailboxJson } = require("./imap");
const { decodeHtmlEntities, htmlToText } = require("./mail-text");
const { normalizeText, sleep } = require("./util");

const OTP_CONTEXT_PATTERN =
  /(?:verification code|login code|security code|one[\s-]*time code|one[\s-]*time password|temporary code|code is|code:|otp|验证码|驗證碼|認証コード)[^\d]{0,36}(\d{4,8}|\d{3,4}[ -]\d{3,4})(?!\d)/gi;
const CODE_BEFORE_CONTEXT_PATTERN =
  /(?:^|[^\d])(\d{4,8}|\d{3,4}[ -]\d{3,4})(?:\s+is\s+your|\s*(?:是|為|为)(?:您的|你的)?)[^\n]{0,24}(?:verification|login|security|one[\s-]*time|code|验证码|驗證碼)/gi;
const PATH_HINT_PATTERN = /(?:^|[._[\]-])(?:code|otp|pin|passcode|verif(?:ication)?|auth(?:entication)?)(?:$|[._\]-])/i;
const METADATA_PATH_PATTERN = /(?:^|[._[\]-])(?:id|uid|mid|timestamp|time|server_?time|date|created_?at|updated_?at|expires?_?(?:at|in)|ttl|port|status|http_?status|size|bytes|length|count|total|page|limit|offset|seq|version|request_?id|trace_?id|message_?id|msg_?id)(?:$|[._\]-])/i;
const MESSAGE_PATH_PATTERN = /(?:body|text|content|subject|snippet|html|message|mail)/i;
const OPENAI_PATTERN = /\bopenai\b|\bchatgpt\b/i;

function collectJsonLeaves(value, out, path = "$", depth = 0) {
  if (depth > 12) return;
  if (value === null || value === undefined) return;
  if (typeof value === "string") {
    out.push({ text: value, path });
    return;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    if (Number.isInteger(value) && value >= 0) {
      out.push({ text: String(value), path });
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => collectJsonLeaves(item, out, `${path}[${index}]`, depth + 1));
    return;
  }
  if (typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      collectJsonLeaves(item, out, `${path}.${key}`, depth + 1);
    }
  }
}

function buildTextEntries(raw) {
  const text = String(raw || "");
  const entries = [];
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      const leaves = [];
      collectJsonLeaves(parsed, leaves);
      leaves.forEach((leaf, index) => {
        entries.push({ ...leaf, order: index, source: "json" });
        if (/<[a-z][\s\S]*>/i.test(leaf.text)) {
          entries.push({
            text: htmlToText(leaf.text),
            path: `${leaf.path}#text`,
            order: index,
            source: "json-html",
          });
        }
      });
      return entries;
    } catch {
      // Fall through to raw / HTML extraction for malformed JSON responses.
    }
  }
  entries.push({ text, path: "$raw", order: 0, source: "raw" });
  if (/<[a-z][\s\S]*>/i.test(text)) {
    entries.push({ text: htmlToText(text), path: "$html-text", order: 1, source: "html" });
  }
  return entries;
}

function addMatch(candidates, code, score, entry, context) {
  const compact = String(code || "").replace(/[\s-]+/g, "");
  if (!/^\d{4,8}$/.test(compact)) return;
  code = compact;
  if (/^(?:19|20)\d{2}$/.test(code) && score < 60) return;
  const cleanContext = normalizeText(context).slice(0, 180);
  candidates.push({
    code,
    score,
    path: entry.path,
    source: entry.source,
    order: entry.order,
    context: cleanContext,
  });
}

function extractOtpCandidates(raw, options = {}) {
  const excluded = new Set(
    (Array.isArray(options.exclude) ? options.exclude : options.exclude ? [options.exclude] : []).map(
      (item) => String(item),
    ),
  );
  const entries = buildTextEntries(raw);
  const candidates = [];

  for (const entry of entries) {
    const text = String(entry.text || "");
    if (!text) continue;
    const pathLooksLikeCode =
      PATH_HINT_PATTERN.test(entry.path) &&
      !/(?:message|messages|body|html|text)$/i.test(entry.path);
    const pathLooksLikeMetadata =
      entry.source === "json" && !pathLooksLikeCode && METADATA_PATH_PATTERN.test(entry.path);
    const pathLooksLikeMessage = MESSAGE_PATH_PATTERN.test(entry.path);
    const hasOpenAi = OPENAI_PATTERN.test(text);

    if (pathLooksLikeMetadata) continue;

    if (pathLooksLikeCode) {
      const direct = text.trim().match(/^["']?(\d{4,8}|\d{3,4}[ -]\d{3,4})["']?$/);
      if (direct) {
        addMatch(candidates, direct[1], 92 + (hasOpenAi ? 4 : 0), entry, text);
      }
      for (const match of text.matchAll(/(\d{4,8}|\d{3,4}[ -]\d{3,4})(?!\d)/g)) {
        addMatch(candidates, match[1], 76, entry, text.slice(Math.max(0, match.index - 40), match.index + 60));
      }
    }

    for (const match of text.matchAll(OTP_CONTEXT_PATTERN)) {
      const start = Math.max(0, match.index - 30);
      addMatch(
        candidates,
        match[1],
        82 + (pathLooksLikeMessage ? 4 : 0) + (hasOpenAi ? 6 : 0),
        entry,
        text.slice(start, match.index + match[0].length + 30),
      );
    }
    for (const match of text.matchAll(CODE_BEFORE_CONTEXT_PATTERN)) {
      const start = Math.max(0, match.index - 30);
      addMatch(
        candidates,
        match[1],
        78 + (pathLooksLikeMessage ? 4 : 0) + (hasOpenAi ? 6 : 0),
        entry,
        text.slice(start, match.index + match[0].length + 30),
      );
    }
    for (const match of text.matchAll(/(?:^|[^\d])(\d{6}|\d{3}[ -]\d{3})(?!\d)/g)) {
      const start = Math.max(0, match.index - 36);
      const context = text.slice(start, match.index + match[0].length + 36);
      const contextBonus = /(?:openai|chatgpt|verify|verification|code|login|security|验证码|驗證碼)/i.test(
        context,
      )
        ? 20
        : 0;
      const baseScore =
        entry.source === "json" && !pathLooksLikeMessage && contextBonus === 0 ? 15 : 30;
      addMatch(
        candidates,
        match[1],
        baseScore + contextBonus + (pathLooksLikeMessage ? 6 : 0),
        entry,
        context,
      );
    }
    for (const match of text.matchAll(/(?:^|[^\d])(\d{4,8}|\d{3,4}[ -]\d{3,4})(?!\d)/g)) {
      const start = Math.max(0, match.index - 36);
      addMatch(candidates, match[1], 10, entry, text.slice(start, match.index + match[0].length + 36));
    }
  }

  const bestByCode = new Map();
  for (const candidate of candidates) {
    if (excluded.has(candidate.code)) continue;
    const existing = bestByCode.get(candidate.code);
    if (!existing || candidate.score > existing.score) {
      bestByCode.set(candidate.code, candidate);
    }
  }
  return [...bestByCode.values()].sort((a, b) => {
    const scoreDiff = b.score - a.score;
    if (scoreDiff !== 0) return scoreDiff;
    return a.order - b.order;
  });
}

function extractCode(raw, options = {}) {
  return extractOtpCandidates(raw, options)[0]?.code || null;
}

function collectCodes(raw) {
  return new Set(extractOtpCandidates(raw).map((item) => item.code));
}

async function fetchMailboxRaw(url, options = {}) {
  const timeoutMs = Math.max(1000, Number(options.timeoutMs || 15000));
  const response = await fetch(String(url), {
    method: "GET",
    redirect: "follow",
    headers: {
      Accept: "application/json, text/html, text/plain;q=0.9, */*;q=0.8",
      "Cache-Control": "no-cache",
      Pragma: "no-cache",
      "User-Agent": "Mozilla/5.0 (compatible; fp-mfa-rotator/1.0; +local-mailbox)",
      ...(options.headers || {}),
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await response.text();
  if (!response.ok) {
    const error = new Error(`邮箱验证码地址返回 HTTP ${response.status}`);
    error.code = "MAIL_HTTP_ERROR";
    error.details = { status: response.status };
    throw error;
  }
  if (text.length > 3_000_000) {
    return text.slice(0, 3_000_000);
  }
  return text;
}

class MailCodeWatcher {
  constructor({ url, imap, log, checkCancel, pollIntervalMs = 2500, fetchTimeoutMs = 15000 } = {}) {
    this.url = url || null;
    this.imap = imap || null;
    this.log = typeof log === "function" ? log : () => {};
    this.checkCancel = typeof checkCancel === "function" ? checkCancel : () => {};
    this.pollIntervalMs = this.imap ? Math.max(3500, pollIntervalMs) : pollIntervalMs;
    this.fetchTimeoutMs = this.imap ? Math.max(18000, fetchTimeoutMs) : fetchTimeoutMs;
    this.seen = new Set();
    this.hasPrimed = false;
  }

  get configured() {
    return Boolean(this.url || this.imap);
  }

  get modeLabel() {
    if (this.imap) return `IMAP（${this.imap.host}:${this.imap.port}）`;
    if (this.url) return "邮箱取码地址";
    return "未配置";
  }

  async fetchRaw() {
    if (this.imap) {
      return fetchImapMailboxJson(this.imap, { timeoutMs: this.fetchTimeoutMs });
    }
    return fetchMailboxRaw(this.url, { timeoutMs: this.fetchTimeoutMs });
  }

  async primeBaseline(force = false) {
    if (!this.configured || (this.hasPrimed && !force)) return;
    try {
      const raw = await this.fetchRaw();
      const codes = collectCodes(raw);
      for (const code of codes) this.seen.add(code);
      this.hasPrimed = true;
      this.log(`${this.modeLabel} 基线已记录（忽略 ${codes.size} 个历史验证码）`);
    } catch (error) {
      this.log(`${this.modeLabel} 预检失败：${String(error.message || error).slice(0, 160)}`, "warn");
      this.hasPrimed = true;
    }
  }

  async waitForCode({ timeoutMs = 120000, onSlow } = {}) {
    if (!this.configured) {
      const error = new Error("该任务没有配置邮箱取码地址或 IMAP 密码");
      error.code = "MAIL_URL_MISSING";
      throw error;
    }
    const startedAt = Date.now();
    const deadline = startedAt + timeoutMs;
    let lastError = null;
    let lastErrorLogAt = 0;
    let slowNotified = false;
    while (Date.now() < deadline) {
      this.checkCancel();
      try {
        const raw = await this.fetchRaw();
        const trimmed = String(raw || "").trim();
        const isBareCodeBody = /^["']?(?:\d{4,8}|\d{3,4}[ -]\d{3,4})["']?$/.test(trimmed);
        const minScore = isBareCodeBody ? 10 : 30;
        const candidates = extractOtpCandidates(raw).filter(
          (item) => item.score >= minScore && !this.seen.has(item.code),
        );
        const allCodes = collectCodes(raw);
        for (const code of allCodes) this.seen.add(code);
        if (candidates.length > 0) {
          return candidates[0].code;
        }
        lastError = null;
      } catch (error) {
        if (error?.fatal || error?.code === "IMAP_AUTH_FAILED") {
          throw error;
        }
        lastError = error;
        if (Date.now() - lastErrorLogAt > 15000) {
          lastErrorLogAt = Date.now();
          this.log(`轮询${this.modeLabel}失败：${String(error.message || error).slice(0, 160)}`, "warn");
        }
      }
      if (!slowNotified && Date.now() - startedAt > 15000) {
        slowNotified = true;
        if (typeof onSlow === "function") {
          await Promise.resolve(onSlow()).catch(() => {});
        }
      }
      await sleep(this.pollIntervalMs);
    }
    if (lastError) {
      const error = new Error(`等待邮箱验证码超时：${lastError.message || lastError}`);
      error.code = "MAIL_WAIT_TIMEOUT";
      throw error;
    }
    return null;
  }
}

module.exports = {
  MailCodeWatcher,
  collectCodes,
  decodeHtmlEntities,
  extractCode,
  extractOtpCandidates,
  fetchMailboxRaw,
  htmlToText,
};
