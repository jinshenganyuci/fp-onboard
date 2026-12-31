const { isHttpUrl } = require("./util");
const { parseImapUrl } = require("./imap");
const { parseOtpAuthUri } = require("./totp");

const DELIMITER = "----";

function isPlaceholderTotp(value) {
  const normalized = String(value || "").trim().toLowerCase();
  return !normalized || ["-", "none", "null", "no", "无", "未开启"].includes(normalized);
}

function isPlaceholderMail(value) {
  const normalized = String(value || "").trim().toLowerCase();
  return !normalized || ["-", "none", "null", "no", "无"].includes(normalized);
}

function splitAccountLine(line) {
  if (line.includes(DELIMITER)) {
    return line.split(DELIMITER);
  }
  if (line.includes("\t")) {
    return line.split("\t");
  }
  return null;
}

function parseAccountLine(rawLine, lineNo = 1) {
  const line = String(rawLine || "").replace(/^\uFEFF/, "").trim();
  if (!line || line.startsWith("#")) {
    return null;
  }
  const fields = splitAccountLine(line);
  if (!fields) {
    throw new Error("缺少分隔符，应为 邮箱----密码----2FA----邮箱验证码地址");
  }
  if (fields.length < 3 || fields.length > 4) {
    throw new Error(`字段数量为 ${fields.length}，应为 3 或 4 段（邮箱----密码----2FA----邮箱验证码地址）`);
  }
  const email = fields[0].trim().toLowerCase();
  const password = fields[1];
  const totpRaw = fields[2].trim();
  const mailFieldRaw = fields[3] !== undefined ? fields[3].trim() : "";

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error("邮箱地址格式无效");
  }
  if (!password) {
    throw new Error("密码为空");
  }
  if (password.length > 1024) {
    throw new Error("密码长度超过 1024");
  }

  let mailType = null;
  let mailUrl = null;
  let mailImapUrl = null;
  let mailPassword = null;
  let mailRaw = null;

  if (!isPlaceholderMail(mailFieldRaw)) {
    if (mailFieldRaw.length > 2048) {
      throw new Error("第 4 段（邮箱取码地址/密码）长度超过 2048");
    }
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(mailFieldRaw)) {
      if (isHttpUrl(mailFieldRaw)) {
        mailType = "http";
        mailUrl = mailFieldRaw;
        mailRaw = mailFieldRaw;
      } else if (/^imaps?:\/\//i.test(mailFieldRaw)) {
        try {
          parseImapUrl(mailFieldRaw, email);
        } catch (error) {
          throw new Error(`IMAP 地址无效：${error.message}`);
        }
        mailType = "imap";
        mailImapUrl = mailFieldRaw;
        mailRaw = mailFieldRaw;
      } else {
        throw new Error("邮箱取码 URL 仅支持 http://、https://、imap:// 或 imaps://（也可直接填写邮箱 IMAP 密码）");
      }
    } else {
      // Plain password string -> direct IMAP login using account email
      mailType = "imap";
      mailPassword = mailFieldRaw;
      mailRaw = mailFieldRaw;
    }
  }

  let totp = null;
  if (!isPlaceholderTotp(totpRaw)) {
    try {
      totp = parseOtpAuthUri(totpRaw);
    } catch (error) {
      throw new Error(`2FA 字段无效：${error.message}`);
    }
  }

  return {
    lineNo,
    email,
    password,
    oldTotpSecret: totp?.secret || null,
    oldTotpDigits: totp?.digits || 6,
    oldTotpPeriod: totp?.period || 30,
    oldTotpAlgorithm: totp?.algorithm || "sha1",
    oldTotpIssuer: totp?.issuer || "",
    oldTotpAccount: totp?.accountName || "",
    oldTotpRawUri: totp?.rawUri || null,
    mailType,
    mailUrl,
    mailImapUrl,
    mailPassword,
    mailRaw,
  };
}

function parseAccountsText(text) {
  const lines = String(text || "").replace(/^\uFEFF/, "").split(/\r?\n/);
  const accounts = [];
  const errors = [];
  const seenEmails = new Map();
  let skipped = 0;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].trim();
    if (!line || line.startsWith("#")) {
      skipped += 1;
      continue;
    }
    try {
      const parsed = parseAccountLine(lines[index], index + 1);
      if (!parsed) {
        skipped += 1;
        continue;
      }
      if (seenEmails.has(parsed.email)) {
        throw new Error(`与第 ${seenEmails.get(parsed.email)} 行邮箱重复`);
      }
      seenEmails.set(parsed.email, parsed.lineNo);
      accounts.push(parsed);
    } catch (error) {
      errors.push({ lineNo: index + 1, message: error.message });
    }
  }
  return {
    accounts,
    errors,
    stats: {
      totalLines: lines.length,
      valid: accounts.length,
      invalid: errors.length,
      skipped,
    },
  };
}

function buildExportLine(email, password, newTotpSecret, fourthField = null) {
  const base = `${email}----${password}----${newTotpSecret}`;
  return fourthField ? `${base}----${fourthField}` : base;
}

module.exports = {
  buildExportLine,
  parseAccountLine,
  parseAccountsText,
};
