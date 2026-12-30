const LOCALE_BY_COUNTRY = {
  US: "en-US",
  GB: "en-GB",
  CA: "en-CA",
  AU: "en-AU",
  NZ: "en-NZ",
  SG: "en-SG",
  IE: "en-IE",
  IN: "en-IN",
  DE: "de-DE",
  AT: "de-AT",
  CH: "de-CH",
  FR: "fr-FR",
  BE: "fr-BE",
  ES: "es-ES",
  MX: "es-MX",
  AR: "es-AR",
  IT: "it-IT",
  NL: "nl-NL",
  SE: "sv-SE",
  NO: "nb-NO",
  DK: "da-DK",
  FI: "fi-FI",
  PL: "pl-PL",
  PT: "pt-PT",
  BR: "pt-BR",
  JP: "ja-JP",
  KR: "ko-KR",
  CN: "zh-CN",
  TW: "zh-TW",
  HK: "zh-HK",
  ID: "id-ID",
  VN: "vi-VN",
  TH: "th-TH",
  PH: "en-PH",
  MY: "en-MY",
  TR: "tr-TR",
  RU: "ru-RU",
  UA: "uk-UA",
  IL: "he-IL",
  AE: "ar-AE",
  SA: "ar-SA",
  ZA: "en-ZA",
};

function normalizeLocale(value, fallback = "en-US") {
  const candidate = String(value || "").trim() || fallback;
  try {
    new Intl.DateTimeFormat(candidate);
    return candidate;
  } catch {
    throw new Error(`无效 locale: ${candidate}`);
  }
}

function normalizeTimezone(value, fallback = "UTC") {
  const candidate = String(value || "").trim() || fallback;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: candidate }).format(new Date());
    return candidate;
  } catch {
    throw new Error(`无效 timezone: ${candidate}`);
  }
}

function localeForCountry(countryCode) {
  return LOCALE_BY_COUNTRY[String(countryCode || "").toUpperCase()] || "en-US";
}

function acceptLanguageFor(locale) {
  const normalized = normalizeLocale(locale);
  const base = normalized.split("-")[0];
  return base && base !== normalized ? `${normalized},${base}` : normalized;
}

function parseIpwho(data) {
  if (!data || data.success === false) {
    return null;
  }
  const ip = String(data.ip || "").trim();
  if (!ip) {
    return null;
  }
  return {
    ip,
    countryCode: String(data.country_code || "").toUpperCase(),
    country: String(data.country || ""),
    region: String(data.region || ""),
    city: String(data.city || ""),
    timezone: String(data.timezone?.id || ""),
    source: "ipwho.is",
  };
}

function parseIpapi(data) {
  if (!data || data.error) {
    return null;
  }
  const ip = String(data.ip || "").trim();
  if (!ip) {
    return null;
  }
  return {
    ip,
    countryCode: String(data.country_code || "").toUpperCase(),
    country: String(data.country_name || ""),
    region: String(data.region || ""),
    city: String(data.city || ""),
    timezone: String(data.timezone || ""),
    source: "ipapi.co",
  };
}

function parseIpinfo(data) {
  if (!data || data.error) {
    return null;
  }
  const ip = String(data.ip || "").trim();
  if (!ip) {
    return null;
  }
  const [city = "", region = ""] = String(data.city || "").split(",").map((s) => s.trim());
  return {
    ip,
    countryCode: String(data.country || "").toUpperCase(),
    country: "",
    region,
    city,
    timezone: String(data.timezone || ""),
    source: "ipinfo.io",
  };
}

const GEO_SOURCES = [
  { url: "https://ipwho.is/", parse: parseIpwho },
  { url: "https://ipapi.co/json/", parse: parseIpapi },
  { url: "https://ipinfo.io/json", parse: parseIpinfo },
];

async function detectGeoViaBrowser(context, log) {
  const errors = [];
  for (const source of GEO_SOURCES) {
    let page;
    try {
      page = await context.newPage();
      const response = await page.goto(source.url, {
        waitUntil: "domcontentloaded",
        timeout: 30000,
      });
      await page.waitForTimeout(500);
      const text = (await page.locator("body").innerText()).trim();
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        throw new Error(`响应不是 JSON（HTTP ${response?.status() ?? "?"}）`);
      }
      const parsed = source.parse(data);
      if (!parsed) {
        throw new Error("响应缺少 IP 信息");
      }
      await page.close().catch(() => {});
      return parsed;
    } catch (error) {
      errors.push(`${source.url}: ${error.message}`);
      log?.(`出口探测源不可用：${source.url}（${error.message}）`);
      await page?.close().catch(() => {});
    }
  }
  throw new Error(`无法通过当前代理探测出口信息：${errors.join("; ")}`);
}

module.exports = {
  GEO_SOURCES,
  acceptLanguageFor,
  detectGeoViaBrowser,
  localeForCountry,
  normalizeLocale,
  normalizeTimezone,
  parseIpapi,
  parseIpinfo,
  parseIpwho,
};
