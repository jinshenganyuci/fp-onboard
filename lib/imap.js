const { ImapFlow } = require("imapflow");
const { htmlToText } = require("./mail-text");

const BUILTIN_IMAP_HOSTS = {
  // GMX (DACH + International)
  "gmx.ch": { host: "imap.gmx.net", port: 993, secure: true },
  "gmx.de": { host: "imap.gmx.net", port: 993, secure: true },
  "gmx.net": { host: "imap.gmx.net", port: 993, secure: true },
  "gmx.at": { host: "imap.gmx.net", port: 993, secure: true },
  "gmx.li": { host: "imap.gmx.net", port: 993, secure: true },
  "gmx.com": { host: "imap.gmx.com", port: 993, secure: true },
  "gmx.us": { host: "imap.gmx.com", port: 993, secure: true },
  "gmx.co.uk": { host: "imap.gmx.com", port: 993, secure: true },
  "gmx.fr": { host: "imap.gmx.com", port: 993, secure: true },
  "gmx.es": { host: "imap.gmx.com", port: 993, secure: true },
  // Web.de
  "web.de": { host: "imap.web.de", port: 993, secure: true },
  // Rambler
  "rambler.ru": { host: "imap.rambler.ru", port: 993, secure: true },
  "lenta.ru": { host: "imap.rambler.ru", port: 993, secure: true },
  "autorambler.ru": { host: "imap.rambler.ru", port: 993, secure: true },
  "myrambler.ru": { host: "imap.rambler.ru", port: 993, secure: true },
  "ro.ru": { host: "imap.rambler.ru", port: 993, secure: true },
  "rambler.ua": { host: "imap.rambler.ru", port: 993, secure: true },
  // Firstmail / common bulk mail domains
  "firstmail.ltd": { host: "imap.firstmail.ltd", port: 993, secure: true },
  "fmailler.com": { host: "imap.firstmail.ltd", port: 993, secure: true },
  "fmailler.net": { host: "imap.firstmail.ltd", port: 993, secure: true },
  "fmaillerbox.net": { host: "imap.firstmail.ltd", port: 993, secure: true },
  "dfirstmail.com": { host: "imap.firstmail.ltd", port: 993, secure: true },
  "notletters.com": { host: "imap.notletters.com", port: 993, secure: true },
  // Mail.ru
  "mail.ru": { host: "imap.mail.ru", port: 993, secure: true },
  "bk.ru": { host: "imap.mail.ru", port: 993, secure: true },
  "inbox.ru": { host: "imap.mail.ru", port: 993, secure: true },
  "list.ru": { host: "imap.mail.ru", port: 993, secure: true },
  "internet.ru": { host: "imap.mail.ru", port: 993, secure: true },
  // Yandex
  "yandex.ru": { host: "imap.yandex.com", port: 993, secure: true },
  "yandex.com": { host: "imap.yandex.com", port: 993, secure: true },
  "ya.ru": { host: "imap.yandex.com", port: 993, secure: true },
  // Major providers
  "outlook.com": { host: "outlook.office365.com", port: 993, secure: true },
  "hotmail.com": { host: "outlook.office365.com", port: 993, secure: true },
  "live.com": { host: "outlook.office365.com", port: 993, secure: true },
  "msn.com": { host: "outlook.office365.com", port: 993, secure: true },
  "gmail.com": { host: "imap.gmail.com", port: 993, secure: true },
  "googlemail.com": { host: "imap.gmail.com", port: 993, secure: true },
  "icloud.com": { host: "imap.mail.me.com", port: 993, secure: true },
  "me.com": { host: "imap.mail.me.com", port: 993, secure: true },
  "mac.com": { host: "imap.mail.me.com", port: 993, secure: true },
  "qq.com": { host: "imap.qq.com", port: 993, secure: true },
  "foxmail.com": { host: "imap.qq.com", port: 993, secure: true },
  "163.com": { host: "imap.163.com", port: 993, secure: true },
  "126.com": { host: "imap.126.com", port: 993, secure: true },
  "yeah.net": { host: "imap.yeah.net", port: 993, secure: true },
  "yahoo.com": { host: "imap.mail.yahoo.com", port: 993, secure: true },
  "zoho.com": { host: "imap.zoho.com", port: 993, secure: true },
  "fastmail.com": { host: "imap.fastmail.com", port: 993, secure: true },
  "fastmail.fm": { host: "imap.fastmail.com", port: 993, secure: true },
};

function parseCustomDomainMap(text) {
  const map = {};
  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const domain = line.slice(0, eq).trim().toLowerCase().replace(/^@/, "");
    const target = line.slice(eq + 1).trim();
    if (!domain || !target) continue;
    const match = target.match(/^(?:(imaps?):\/\/)?([^:/\s]+)(?::(\d+))?$/i);
    if (!match) continue;
    const scheme = (match[1] || "imaps").toLowerCase();
    const host = match[2];
    const port = Number(match[3] || (scheme === "imap" ? 143 : 993));
    if (!Number.isInteger(port) || port <= 0 || port > 65535) continue;
    map[domain] = { host, port, secure: scheme !== "imap" && port !== 143 };
  }
  return map;
}

function parseImapUrl(rawUrl, fallbackEmail = "") {
  const parsed = new URL(String(rawUrl || "").trim());
  const protocol = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (!["imap", "imaps"].includes(protocol)) {
    throw new Error("IMAP 地址仅支持 imap:// 或 imaps://");
  }
  if (!parsed.hostname) {
    throw new Error("IMAP 地址缺少主机名");
  }
  const secure = protocol === "imaps";
  const port = Number(parsed.port || (secure ? 993 : 143));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error("IMAP 端口无效");
  }
  const user = parsed.username ? decodeURIComponent(parsed.username) : String(fallbackEmail || "").trim();
  const pass = parsed.password ? decodeURIComponent(parsed.password) : "";
  if (!user) throw new Error("IMAP 地址缺少登录用户名");
  if (!pass) throw new Error("IMAP 地址缺少邮箱密码");
  return {
    host: parsed.hostname,
    port,
    secure,
    user,
    pass,
  };
}

function resolveImapConfig({ email, mailImapUrl, mailPassword, customMapText = "" } = {}) {
  if (mailImapUrl) {
    return parseImapUrl(mailImapUrl, email);
  }
  if (!mailPassword) return null;
  const normalizedEmail = String(email || "").trim().toLowerCase();
  const at = normalizedEmail.lastIndexOf("@");
  if (at <= 0) {
    throw new Error("无法从邮箱地址解析域名用于 IMAP 连接");
  }
  const domain = normalizedEmail.slice(at + 1);
  const customMap = parseCustomDomainMap(customMapText);
  const entry =
    customMap[domain] ||
    BUILTIN_IMAP_HOSTS[domain] || {
      host: `imap.${domain}`,
      port: 993,
      secure: true,
    };
  return {
    host: entry.host,
    port: entry.port,
    secure: entry.secure,
    user: normalizedEmail,
    pass: String(mailPassword),
  };
}

function decodeQuotedPrintable(input) {
  const cleaned = String(input || "").replace(/=\r?\n/g, "");
  const bytes = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    if (cleaned[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(cleaned.slice(i + 1, i + 3))) {
      bytes.push(Number.parseInt(cleaned.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(cleaned.charCodeAt(i) & 0xff);
    }
  }
  return Buffer.from(bytes).toString("utf8");
}

function decodeRfc2047(value) {
  return String(value || "").replace(/=\?([^?]+)\?([BQ])\?([^?]+)\?=/gi, (_, _charset, enc, payload) => {
    try {
      if (enc.toUpperCase() === "B") {
        return Buffer.from(payload, "base64").toString("utf8");
      }
      return decodeQuotedPrintable(payload.replace(/_/g, " "));
    } catch {
      return payload;
    }
  });
}

function parseHeadersAndBody(rawPart) {
  const match = rawPart.match(/\r?\n\r?\n/);
  if (!match) return { headers: {}, body: rawPart };
  const headText = rawPart.slice(0, match.index).replace(/\r?\n[ \t]+/g, " ");
  const body = rawPart.slice(match.index + match[0].length);
  const headers = {};
  for (const line of headText.split(/\r?\n/)) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    headers[key] = headers[key] ? `${headers[key]}; ${val}` : val;
  }
  return { headers, body };
}

function decodeTransferBody(body, encoding) {
  const enc = String(encoding || "").trim().toLowerCase();
  if (enc === "base64") {
    try {
      return Buffer.from(String(body || "").replace(/\s+/g, ""), "base64").toString("utf8");
    } catch {
      return String(body || "");
    }
  }
  if (enc === "quoted-printable") {
    return decodeQuotedPrintable(body);
  }
  return String(body || "");
}

function collectMimeTextParts(raw, out, depth = 0) {
  if (depth > 6 || !raw) return;
  const { headers, body } = parseHeadersAndBody(raw);
  const contentType = String(headers["content-type"] || "text/plain");
  const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  if (/^multipart\//i.test(contentType) && boundaryMatch) {
    const boundary = boundaryMatch[1] || boundaryMatch[2];
    const parts = body.split(`--${boundary}`);
    for (let i = 1; i < parts.length; i += 1) {
      const part = parts[i];
      if (!part || part.startsWith("--")) continue;
      collectMimeTextParts(part.replace(/^\r?\n/, ""), out, depth + 1);
    }
    return;
  }
  if (/^text\/html/i.test(contentType)) {
    const decoded = decodeTransferBody(body, headers["content-transfer-encoding"]);
    out.push(htmlToText(decoded));
    return;
  }
  if (/^text\//i.test(contentType) || !headers["content-type"]) {
    const decoded = decodeTransferBody(body, headers["content-transfer-encoding"]);
    out.push(decoded);
  }
}

function extractTextFromRawEmail(source) {
  const raw = Buffer.isBuffer(source) ? source.toString("latin1") : String(source || "");
  const { headers } = parseHeadersAndBody(raw);
  const subject = decodeRfc2047(headers.subject || "");
  const from = decodeRfc2047(headers.from || "");
  const parts = [];
  collectMimeTextParts(raw, parts, 0);
  const bodyText = parts.join("\n").trim();
  return {
    subject,
    from,
    body: bodyText.slice(0, 60000),
  };
}

function isImapAuthError(error) {
  const text = `${error?.responseText || ""} ${error?.message || ""} ${error?.authenticationFailed ? "authfailed" : ""}`;
  return (
    Boolean(error?.authenticationFailed) ||
    /authenticationfailed|invalid credentials|login failed|authfailed|imap access.*disabled|pop3\/imap|authenticate/i.test(
      text,
    )
  );
}

async function fetchImapMailboxJson(config, options = {}) {
  const maxMessages = Math.max(1, Math.min(20, Number(options.maxMessages || 8)));
  const timeoutMs = Math.max(5000, Number(options.timeoutMs || 18000));
  const client = new ImapFlow({
    host: config.host,
    port: config.port,
    secure: config.secure !== false,
    auth: {
      user: config.user,
      pass: config.pass,
    },
    logger: false,
    connectionTimeout: timeoutMs,
    greetingTimeout: timeoutMs,
    socketTimeout: timeoutMs,
  });

  const messages = [];
  try {
    await client.connect();
    let folders = ["INBOX"];
    try {
      const list = await client.list();
      const junk = list.find(
        (box) =>
          box.specialUse === "\\Junk" ||
          /^(?:spam|junk|spamverdacht|bulk|垃圾邮件|垃圾箱)$/i.test(String(box.name || "").trim()),
      );
      if (junk?.path && !folders.includes(junk.path)) {
        folders.push(junk.path);
      }
    } catch {}

    for (const folder of folders) {
      let lock = null;
      try {
        lock = await client.getMailboxLock(folder, { readOnly: true });
        const total = Number(client.mailbox?.exists || 0);
        if (total <= 0) continue;
        const startSeq = Math.max(1, total - maxMessages + 1);
        const range = `${startSeq}:${total}`;
        const batch = [];
        for await (const msg of client.fetch(range, { envelope: true, source: true })) {
          const parsed = extractTextFromRawEmail(msg.source || "");
          const envSubject = msg.envelope?.subject ? decodeRfc2047(msg.envelope.subject) : "";
          const envFrom = (msg.envelope?.from || [])
            .map((a) => `${a.name || ""} <${a.address || ""}>`.trim())
            .join(", ");
          batch.push({
            folder,
            seq: msg.seq,
            subject: envSubject || parsed.subject,
            from: envFrom || parsed.from,
            body: parsed.body,
          });
        }
        batch.reverse();
        messages.push(...batch);
      } catch {
        // Ignore inaccessible secondary folders (e.g. Spam missing).
      } finally {
        if (lock) lock.release();
      }
    }
    return JSON.stringify({ messages });
  } catch (error) {
    if (isImapAuthError(error)) {
      const wrapped = new Error(
        `IMAP 登录失败（${config.host}:${config.port}）：邮箱密码错误或该邮箱未开启 POP3/IMAP 收信权限`,
      );
      wrapped.code = "IMAP_AUTH_FAILED";
      wrapped.fatal = true;
      throw wrapped;
    }
    const wrapped = new Error(
      `IMAP 连接失败（${config.host}:${config.port}）：${String(error?.message || error).slice(0, 140)}`,
    );
    wrapped.code = "IMAP_ERROR";
    throw wrapped;
  } finally {
    try {
      await client.logout();
    } catch {
      try {
        client.close();
      } catch {}
    }
  }
}

module.exports = {
  BUILTIN_IMAP_HOSTS,
  decodeQuotedPrintable,
  decodeRfc2047,
  extractTextFromRawEmail,
  fetchImapMailboxJson,
  isImapAuthError,
  parseCustomDomainMap,
  parseImapUrl,
  resolveImapConfig,
};
