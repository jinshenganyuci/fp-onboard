const $ = (id) => document.getElementById(id);

const FINISHED = new Set(["succeeded", "failed", "cancelled"]);
const STEP_ORDER = [
  "launching",
  "geo",
  "login",
  "email",
  "password",
  "2fa",
  "consent",
  "callback",
  "done",
];
const STEP_LABELS = {
  launching: "启动",
  geo: "出口预检",
  login: "授权页",
  email: "邮箱",
  password: "密码",
  "2fa": "验证/2FA",
  consent: "确认授权",
  callback: "捕获回调",
  done: "完成",
};
const STATUS_LABELS = {
  idle: "空闲",
  queued: "排队中",
  running: "运行中",
  waiting_input: "等待输入验证码",
  succeeded: "已捕获回调",
  failed: "失败",
  cancelled: "已取消",
};

let currentJobId = null;
let pollTimer = null;
let elapsedTimer = null;
let lastJob = null;
let lastScreenshotVersion = -1;
let lastPendingKey = null;
let manualPhoneChannel = "sms";
let cprPublicUrl = "";
let cprConfigured = false;
let relayEnabledGlobal = false;
let relaySummaryGlobal = null;
let proxyInputMode = "manual"; // "cpr" | "manual"
let cprProxyState = {
  items: [],
  enabledCount: 0,
  unusedCount: 0,
  allUsed: false,
  autoSelectedId: null,
  error: null,
};
let recentJobs = [];
let activeServerJobId = null;
let serverQueuedCount = 0;
let batchAccounts = [];
let submittingJob = false;
let clearCprKeyFlag = false;
let clearRelayFlag = false;
let bootedWorkspace = false;

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(message, type = "ok") {
  const region = $("toastRegion");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  region.appendChild(el);
  requestAnimationFrame(() => el.classList.add("show"));
  setTimeout(() => {
    el.classList.remove("show");
    setTimeout(() => el.remove(), 220);
  }, 2200);
}

async function copyText(text, successMsg = "已复制到剪贴板") {
  const value = String(text || "");
  if (!value) return false;
  try {
    await navigator.clipboard.writeText(value);
    showToast(successMsg, "ok");
    return true;
  } catch {
    const textarea = document.createElement("textarea");
    textarea.value = value;
    textarea.className = "sr-copy-area";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {}
    document.body.removeChild(textarea);
    showToast(ok ? successMsg : "复制失败，请手动复制", ok ? "ok" : "err");
    return ok;
  }
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    cache: "no-store",
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {}),
    },
  });
  let data = null;
  try {
    data = await response.json();
  } catch {}
  if (response.status === 401 && !path.startsWith("/api/auth/")) {
    showAuthGate(data?.error?.code !== "SETUP_REQUIRED");
  }
  if (!response.ok) {
    const message = data?.error?.message || `HTTP ${response.status}`;
    const error = new Error(message);
    error.code = data?.error?.code || "HTTP_ERROR";
    error.status = response.status;
    throw error;
  }
  return data;
}

/* 主题切换 */
function initTheme() {
  const saved = localStorage.getItem("fp-onboard-theme");
  const theme = saved === "light" || saved === "dark" ? saved : "dark";
  document.documentElement.dataset.theme = theme;
}

$("themeToggle").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("fp-onboard-theme", next);
});

/* 访问密码鉴权与首次初始化 */
function showAuthGate(initialized) {
  clearTimeout(pollTimer);
  clearInterval(elapsedTimer);
  $("appShell").hidden = true;
  $("settingsModal").hidden = true;
  $("authGate").hidden = false;
  if (initialized) {
    $("authTitle").textContent = "解锁 fp-onboard";
    $("authSubtitle").textContent = "请输入访问密码进入指纹浏览器上号工作台";
    $("setupForm").hidden = true;
    $("loginForm").hidden = false;
    $("loginError").hidden = true;
    $("loginPassword").value = "";
    setTimeout(() => $("loginPassword").focus(), 40);
  } else {
    $("authTitle").textContent = "初始化 fp-onboard";
    $("authSubtitle").textContent = "首次启动，请先设置一个访问密码保护本工作台";
    $("loginForm").hidden = true;
    $("setupForm").hidden = false;
    $("setupError").hidden = true;
    setTimeout(() => $("setupPassword").focus(), 40);
  }
}

async function enterWorkspace() {
  $("authGate").hidden = true;
  $("appShell").hidden = false;
  await Promise.all([loadConfig(true), loadHealth()]);
  await loadJobList(!bootedWorkspace);
  bootedWorkspace = true;
}

$("toggleLoginPwdBtn").addEventListener("click", () => {
  const input = $("loginPassword");
  const btn = $("toggleLoginPwdBtn");
  const reveal = input.type === "password";
  input.type = reveal ? "text" : "password";
  btn.classList.toggle("revealed", reveal);
});

$("setupForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errEl = $("setupError");
  errEl.hidden = true;
  const pwd = $("setupPassword").value;
  const confirm = $("setupPasswordConfirm").value;
  if (pwd.length < 4) {
    errEl.hidden = false;
    errEl.textContent = "访问密码至少需要 4 位";
    return;
  }
  if (pwd !== confirm) {
    errEl.hidden = false;
    errEl.textContent = "两次输入的密码不一致";
    return;
  }
  $("setupSubmitBtn").disabled = true;
  try {
    await api("/api/auth/setup", {
      method: "POST",
      body: JSON.stringify({
        password: pwd,
        cprApiUrl: $("setupCprUrl").value.trim(),
        cprAdminKey: $("setupCprKey").value.trim(),
      }),
    });
    $("setupPassword").value = "";
    $("setupPasswordConfirm").value = "";
    $("setupCprKey").value = "";
    showToast("初始化完成，欢迎使用", "ok");
    await enterWorkspace();
  } catch (error) {
    errEl.hidden = false;
    errEl.textContent = error.message || "初始化失败";
  } finally {
    $("setupSubmitBtn").disabled = false;
  }
});

$("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errEl = $("loginError");
  errEl.hidden = true;
  const pwd = $("loginPassword").value;
  if (!pwd) return;
  $("loginSubmitBtn").disabled = true;
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ password: pwd }),
    });
    $("loginPassword").value = "";
    await enterWorkspace();
  } catch (error) {
    errEl.hidden = false;
    errEl.textContent = error.message || "密码错误";
    $("loginPassword").select();
  } finally {
    $("loginSubmitBtn").disabled = false;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } catch {}
  showAuthGate(true);
  showToast("已锁定工作台", "ok");
});

/* 全 Web 设置弹窗 */
function setPlatformValue(val) {
  $("platform").value = val;
  for (const item of $("platformSegmented").querySelectorAll(".seg-btn")) {
    const active = item.dataset.value === val;
    item.classList.toggle("active", active);
    item.setAttribute("aria-checked", String(active));
  }
}

function formatRelaySummary(summary) {
  if (!summary) return "未配置";
  const proto = String(summary.protocol || "").toUpperCase();
  const label = summary.name && summary.name !== `${summary.host}:${summary.port}`
    ? `${summary.name} (${summary.host}:${summary.port})`
    : `${summary.host}:${summary.port}`;
  return `${proto} · ${label}`;
}

async function openSettingsModal() {
  $("cprTestResult").hidden = true;
  $("relayTestResult").hidden = true;
  clearCprKeyFlag = false;
  clearRelayFlag = false;
  $("setCprAdminKey").value = "";
  $("setRelayUri").value = "";
  $("curAccessPwd").value = "";
  $("newAccessPwd").value = "";
  $("newAccessPwdConfirm").value = "";
  $("settingsModal").hidden = false;
  try {
    const data = await api("/api/settings");
    const s = data.settings || {};
    $("setCprApiUrl").value = s.cprApiUrl || "";
    $("setCprPublicUrl").value = s.cprPublicUrl && s.cprPublicUrl !== s.cprApiUrl ? s.cprPublicUrl : "";
    $("cprKeyStatus").textContent = s.cprAdminKeySet
      ? `已保存 (${s.cprAdminKeyMasked})`
      : "未配置";
    $("clearCprKeyBtn").hidden = !s.cprAdminKeySet;
    $("setCprProxyId").value = s.cprProxyId || "";

    $("setRelayEnabled").checked = Boolean(s.relayEnabled);
    $("relayStatus").textContent = s.relaySet
      ? `已保存 (${formatRelaySummary(s.relaySummary)})`
      : "未配置";
    $("clearRelayBtn").hidden = !s.relaySet;
    $("testLandingProxy").value = $("proxy").value.trim() || s.defaultProxy || "";

    $("setDefaultProxy").value = s.defaultProxy || "";
    $("setDefaultPlatform").value = s.defaultPlatform || "macos";
    $("setDefaultBrand").value = s.defaultBrand || "Chrome";
    $("setMacosVersion").value = s.macosDefaultVersion || "27.3.1";
    $("setDefaultLocale").value = s.defaultLocale || "en-US";
    $("setProfileRetention").value = s.profileRetention || "burn";
    $("setJobTimeoutSec").value = String(s.jobTimeoutSec || 420);
    $("setManualTimeoutSec").value = String(s.manualInputTimeoutSec || 240);
  } catch (error) {
    showToast(error.message || "读取设置失败", "err");
  }
}

function closeSettingsModal() {
  $("settingsModal").hidden = true;
}

$("openSettingsBtn").addEventListener("click", openSettingsModal);
$("inlineConfigCprBtn").addEventListener("click", openSettingsModal);
$("inlineConfigRelayBtn").addEventListener("click", openSettingsModal);
$("closeSettingsBtn").addEventListener("click", closeSettingsModal);
$("settingsBackdrop").addEventListener("click", closeSettingsModal);

$("clearCprKeyBtn").addEventListener("click", () => {
  clearCprKeyFlag = true;
  $("setCprAdminKey").value = "";
  $("cprKeyStatus").textContent = "保存后将清空 Key";
  $("clearCprKeyBtn").hidden = true;
});

$("clearRelayBtn").addEventListener("click", () => {
  clearRelayFlag = true;
  $("setRelayUri").value = "";
  $("setRelayEnabled").checked = false;
  $("relayStatus").textContent = "保存后将清空前置节点";
  $("clearRelayBtn").hidden = true;
});

$("setRelayUri").addEventListener("input", () => {
  if ($("setRelayUri").value.trim()) {
    clearRelayFlag = false;
    $("setRelayEnabled").checked = true;
  }
});

$("testRelayBtn").addEventListener("click", async () => {
  const resultEl = $("relayTestResult");
  resultEl.hidden = false;
  resultEl.className = "cpr-test-result";
  resultEl.textContent = "正在通过 sing-box 建立前置链路并探测出口 IP…";
  $("testRelayBtn").disabled = true;
  try {
    const res = await api("/api/settings/test-relay", {
      method: "POST",
      body: JSON.stringify({
        relayUri: $("setRelayUri").value.trim(),
        landingProxy: $("testLandingProxy").value.trim(),
      }),
    });
    resultEl.className = "cpr-test-result ok";
    const modeLabel = res.mode === "chained"
      ? `链式打通（前置 ${formatRelaySummary(res.relay)} → 落地 ${res.landing?.host}:${res.landing?.port}）`
      : `前置节点打通（${formatRelaySummary(res.relay)}）`;
    const geoParts = [res.countryCode, res.timezone].filter(Boolean).join(" · ");
    resultEl.textContent = `${modeLabel} · 实测出口 IP：${res.exitIp}${geoParts ? ` (${geoParts})` : ""}`;
  } catch (error) {
    resultEl.className = "cpr-test-result err";
    resultEl.textContent = error.message || "前置链路测试失败";
  } finally {
    $("testRelayBtn").disabled = false;
  }
});

$("testCprBtn").addEventListener("click", async () => {
  const resultEl = $("cprTestResult");
  resultEl.hidden = false;
  resultEl.className = "cpr-test-result";
  resultEl.textContent = "正在连接测试…";
  $("testCprBtn").disabled = true;
  try {
    const res = await api("/api/settings/test-cpr", {
      method: "POST",
      body: JSON.stringify({
        cprApiUrl: $("setCprApiUrl").value.trim(),
        cprPublicUrl: $("setCprPublicUrl").value.trim(),
        cprAdminKey: $("setCprAdminKey").value.trim(),
      }),
    });
    resultEl.className = "cpr-test-result ok";
    resultEl.textContent = `连接成功：${res.apiUrl}（读取到 ${res.proxyCount} 条受管代理）`;
  } catch (error) {
    resultEl.className = "cpr-test-result err";
    resultEl.textContent = error.message || "连接测试失败";
  } finally {
    $("testCprBtn").disabled = false;
  }
});

$("settingsForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("saveSettingsBtn").disabled = true;
  try {
    const payload = {
      cprApiUrl: $("setCprApiUrl").value.trim(),
      cprPublicUrl: $("setCprPublicUrl").value.trim(),
      cprProxyId: $("setCprProxyId").value.trim(),
      relayEnabled: $("setRelayEnabled").checked,
      defaultProxy: $("setDefaultProxy").value.trim(),
      defaultPlatform: $("setDefaultPlatform").value,
      defaultBrand: $("setDefaultBrand").value,
      macosDefaultVersion: $("setMacosVersion").value.trim(),
      defaultLocale: $("setDefaultLocale").value.trim(),
      profileRetention: $("setProfileRetention").value,
      jobTimeoutSec: Number($("setJobTimeoutSec").value || 420),
      manualInputTimeoutSec: Number($("setManualTimeoutSec").value || 240),
    };
    if (clearCprKeyFlag) {
      payload.clearCprAdminKey = true;
    } else if ($("setCprAdminKey").value.trim()) {
      payload.cprAdminKey = $("setCprAdminKey").value.trim();
    }
    if (clearRelayFlag) {
      payload.clearRelayUri = true;
    } else if ($("setRelayUri").value.trim()) {
      payload.relayUri = $("setRelayUri").value.trim();
    }
    const res = await api("/api/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    clearCprKeyFlag = false;
    clearRelayFlag = false;
    $("setCprAdminKey").value = "";
    $("setRelayUri").value = "";
    const s = res.settings || {};
    $("cprKeyStatus").textContent = s.cprAdminKeySet
      ? `已保存 (${s.cprAdminKeyMasked})`
      : "未配置";
    $("clearCprKeyBtn").hidden = !s.cprAdminKeySet;
    $("setRelayEnabled").checked = Boolean(s.relayEnabled);
    $("relayStatus").textContent = s.relaySet
      ? `已保存 (${formatRelaySummary(s.relaySummary)})`
      : "未配置";
    $("clearRelayBtn").hidden = !s.relaySet;
    await Promise.all([loadConfig(true), loadHealth()]);
    showToast("设置已保存并立即生效", "ok");
  } catch (error) {
    showToast(error.message || "保存失败", "err");
  } finally {
    $("saveSettingsBtn").disabled = false;
  }
});

$("passwordForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const currentPassword = $("curAccessPwd").value;
  const newPassword = $("newAccessPwd").value;
  const confirm = $("newAccessPwdConfirm").value;
  if (newPassword !== confirm) {
    showToast("两次输入的新密码不一致", "err");
    return;
  }
  $("savePwdBtn").disabled = true;
  try {
    await api("/api/auth/password", {
      method: "POST",
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    $("curAccessPwd").value = "";
    $("newAccessPwd").value = "";
    $("newAccessPwdConfirm").value = "";
    showToast("访问密码已更新", "ok");
  } catch (error) {
    showToast(error.message || "修改密码失败", "err");
  } finally {
    $("savePwdBtn").disabled = false;
  }
});

function setFormError(message) {
  const box = $("formError");
  if (!message) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  box.hidden = false;
  box.textContent = message;
}

/* 密码显隐 */
$("togglePwdBtn").addEventListener("click", () => {
  const input = $("password");
  const btn = $("togglePwdBtn");
  const reveal = input.type === "password";
  input.type = reveal ? "text" : "password";
  btn.classList.toggle("revealed", reveal);
});

/* Platform 分段控制 */
$("platformSegmented").addEventListener("click", (event) => {
  const btn = event.target.closest(".seg-btn");
  if (!btn) return;
  setPlatformValue(btn.dataset.value);
});

/* 代理 URL 实时预览解析 */
function updateProxyBadge() {
  const raw = $("proxy").value.trim();
  const badge = $("proxyBadge");
  if (!raw) {
    badge.className = "proxy-badge";
    badge.textContent = "直连";
    return;
  }
  try {
    const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
    const u = new URL(candidate);
    const proto = u.protocol.replace(/:$/, "").toLowerCase();
    if (!["http", "socks5", "socks5h"].includes(proto)) {
      badge.className = "proxy-badge bad";
      badge.textContent = "仅支持 http / socks5";
      return;
    }
    if (!u.hostname) {
      badge.className = "proxy-badge bad";
      badge.textContent = "缺少主机名";
      return;
    }
    const port = u.port || (proto === "http" ? "80" : "1080");
    const hasAuth = Boolean(u.username || u.password);
    badge.className = "proxy-badge ok";
    badge.textContent = `${proto.toUpperCase()} · ${u.hostname}:${port}${hasAuth ? " · 认证" : ""}`;
  } catch {
    badge.className = "proxy-badge bad";
    badge.textContent = "格式无效";
  }
}

$("proxy").addEventListener("input", updateProxyBadge);

/* CPR 代理池选择、自动空闲命中与本地账密补录 */
function setProxyInputMode(mode) {
  const next = mode === "cpr" && cprConfigured ? "cpr" : "manual";
  proxyInputMode = next;
  $("cprProxyPane").hidden = next !== "cpr";
  $("manualProxyPane").hidden = next !== "manual";
  $("proxyBadge").hidden = next === "cpr";
  for (const btn of $("proxyModeTabs").querySelectorAll(".mini-tab")) {
    btn.classList.toggle("active", btn.dataset.mode === next);
  }
  updateCprProxyHint();
}

$("proxyModeTabs").addEventListener("click", (event) => {
  const btn = event.target.closest(".mini-tab");
  if (!btn) return;
  setProxyInputMode(btn.dataset.mode);
});

function formatCprProxyOption(item) {
  const parts = [item.name];
  if (item.location) parts.push(item.location);
  const countLabel =
    item.accountCount === 0
      ? "0 账号 · 空闲"
      : `${item.accountCount} 账号`;
  parts.push(`[${countLabel}]`);
  if (!item.enabled) {
    parts.push("[已禁用]");
  } else if (item.hasAuth && !item.credentialsReady) {
    parts.push("🔒 需补账密");
  } else if (item.hasAuth && item.credentialsReady) {
    parts.push("🔒✓");
  }
  return parts.join(" · ");
}

function getEffectiveSelectedCprProxy() {
  const val = $("cprProxySelect").value;
  if (!val || val === "__auto__") {
    if (!cprProxyState.autoSelectedId) return null;
    return cprProxyState.items.find((i) => i.id === cprProxyState.autoSelectedId) || null;
  }
  return cprProxyState.items.find((i) => i.id === val) || null;
}

function updateCprProxyHint() {
  const hint = $("cprProxyHint");
  const credBox = $("inlineCredBox");
  if (proxyInputMode !== "cpr" || !cprConfigured) {
    hint.hidden = true;
    credBox.hidden = true;
    return;
  }
  if (cprProxyState.error) {
    hint.hidden = false;
    hint.className = "cpr-proxy-hint err";
    hint.textContent = cprProxyState.error;
    credBox.hidden = true;
    return;
  }
  const val = $("cprProxySelect").value;
  const isAuto = !val || val === "__auto__";
  const target = getEffectiveSelectedCprProxy();

  if (isAuto) {
    if (cprProxyState.enabledCount === 0) {
      hint.hidden = false;
      hint.className = "cpr-proxy-hint warn";
      hint.textContent = "CPR 中暂无已启用的代理，请先去 CPR 添加代理，或切换到「手动输入」。";
      credBox.hidden = true;
      return;
    }
    if (cprProxyState.allUsed) {
      hint.hidden = false;
      hint.className = "cpr-proxy-hint warn";
      hint.textContent = `CPR 中全部 ${cprProxyState.enabledCount} 条已启用代理均已绑定账号，请在上方下拉框手动指定一条代理后再开始。`;
      credBox.hidden = true;
      return;
    }
    if (target) {
      hint.hidden = false;
      hint.className = target.credentialsReady ? "cpr-proxy-hint ok" : "cpr-proxy-hint warn";
      hint.textContent = target.credentialsReady
        ? `自动命中空闲代理：「${target.name}」(0 账号) · ${target.endpoint}`
        : `自动命中空闲代理：「${target.name}」(0 账号)，但需要补录认证账密`;
    }
  } else if (target) {
    hint.hidden = false;
    hint.className = target.credentialsReady ? "cpr-proxy-hint" : "cpr-proxy-hint warn";
    hint.textContent = `已手动指定：「${target.name}」(已绑定 ${target.accountCount} 个账号) · ${target.endpoint}`;
  } else {
    hint.hidden = true;
  }

  if (target && target.hasAuth && !target.credentialsReady) {
    credBox.hidden = false;
    $("inlineCredTitle").textContent =
      `「${target.name}」(${target.endpoint}) 需要认证，CPR 接口不返回密码，请补录一次完整代理链接（自动保存）：`;
    $("inlineCredInput").dataset.proxyId = target.id;
    $("inlineCredInput").dataset.endpoint = target.endpoint;
  } else {
    credBox.hidden = true;
  }
}

function renderCprProxySelect(preserveSelection = true) {
  const select = $("cprProxySelect");
  const prev = preserveSelection ? select.value : "__auto__";
  const options = [];

  if (cprProxyState.error) {
    options.push(`<option value="__auto__">拉取 CPR 代理失败（点击右侧刷新重试）</option>`);
  } else if (cprProxyState.enabledCount === 0) {
    options.push(`<option value="__auto__">CPR 中暂无已启用代理</option>`);
  } else if (cprProxyState.allUsed) {
    options.push(`<option value="__auto__">⚠ 所有代理均已绑定账号（请手动选择下方代理）</option>`);
  } else {
    options.push(
      `<option value="__auto__">自动选择未使用代理（当前 ${cprProxyState.unusedCount} 条空闲 / 共 ${cprProxyState.enabledCount} 条）</option>`,
    );
  }

  for (const item of cprProxyState.items) {
    const dis = item.enabled ? "" : " disabled";
    options.push(
      `<option value="${escapeHtml(item.id)}"${dis}>${escapeHtml(formatCprProxyOption(item))}</option>`,
    );
  }
  select.innerHTML = options.join("");
  if (prev && [...select.options].some((o) => o.value === prev && !o.disabled)) {
    select.value = prev;
  } else {
    select.value = "__auto__";
  }
  updateCprProxyHint();
}

async function loadCprProxies(preserveSelection = true) {
  if (!cprConfigured) {
    cprProxyState = { items: [], enabledCount: 0, unusedCount: 0, allUsed: false, autoSelectedId: null, error: null };
    return;
  }
  try {
    const data = await api("/api/cpr/proxies");
    cprProxyState = {
      items: Array.isArray(data.items) ? data.items : [],
      enabledCount: Number(data.enabledCount || 0),
      unusedCount: Number(data.unusedCount || 0),
      allUsed: Boolean(data.allUsed),
      autoSelectedId: data.autoSelectedId || null,
      error: null,
    };
  } catch (error) {
    cprProxyState = {
      items: [],
      enabledCount: 0,
      unusedCount: 0,
      allUsed: false,
      autoSelectedId: null,
      error: error.message || "无法拉取 CPR 代理列表",
    };
  }
  renderCprProxySelect(preserveSelection);
}

$("cprProxySelect").addEventListener("change", updateCprProxyHint);

$("refreshCprProxiesBtn").addEventListener("click", async () => {
  await loadCprProxies(true);
  showToast(cprProxyState.error ? cprProxyState.error : `已刷新（${cprProxyState.unusedCount} 条空闲 / 共 ${cprProxyState.enabledCount} 条）`, cprProxyState.error ? "err" : "ok");
});

$("saveInlineCredBtn").addEventListener("click", async () => {
  const input = $("inlineCredInput");
  const raw = input.value.trim();
  const proxyId = input.dataset.proxyId || "";
  const endpoint = input.dataset.endpoint || "";
  if (!raw) {
    showToast("请先粘贴包含用户名和密码的完整代理 URL", "err");
    input.focus();
    return;
  }
  $("saveInlineCredBtn").disabled = true;
  try {
    await api("/api/cpr/proxies/credentials", {
      method: "POST",
      body: JSON.stringify({ proxyId, endpoint, proxyUrl: raw }),
    });
    input.value = "";
    await loadCprProxies(true);
    showToast("代理账密已保存并配对成功", "ok");
  } catch (error) {
    showToast(error.message || "保存失败", "err");
  } finally {
    $("saveInlineCredBtn").disabled = false;
  }
});

/* 批量导入代理账密弹窗 */
function closeCredModal() {
  $("credModal").hidden = true;
}

$("openCredModalBtn").addEventListener("click", () => {
  $("credBatchInput").value = "";
  $("credModal").hidden = false;
  setTimeout(() => $("credBatchInput").focus(), 40);
});
$("closeCredModalBtn").addEventListener("click", closeCredModal);
$("credModalBackdrop").addEventListener("click", closeCredModal);

$("credImportForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const rawText = $("credBatchInput").value.trim();
  if (!rawText) {
    showToast("请粘贴至少一条完整代理链接", "err");
    return;
  }
  $("credImportSubmitBtn").disabled = true;
  try {
    const res = await api("/api/cpr/proxies/credentials", {
      method: "POST",
      body: JSON.stringify({ rawText }),
    });
    closeCredModal();
    await loadCprProxies(true);
    showToast(`已导入 ${res.imported || 0} 条带认证代理账密并自动配对`, "ok");
  } catch (error) {
    showToast(error.message || "导入失败", "err");
  } finally {
    $("credImportSubmitBtn").disabled = false;
  }
});

/* 实时登录模式提示 */
function updateModeBanner() {
  const hasPwd = Boolean($("password").value);
  const hasTotp = Boolean($("totpSecret").value.trim() || $("twoFactorCode").value.trim());
  const banner = $("modeBanner");
  const text = $("modeBannerText");
  if (hasPwd && hasTotp) {
    banner.className = "mode-banner auto";
    text.textContent = "密码登录 · 2FA 自动填写（全程免值守）";
  } else if (hasPwd && !hasTotp) {
    banner.className = "mode-banner manual";
    text.textContent = "密码登录 · 到达 2FA 时暂停，在右侧手动填入验证器码";
  } else if (!hasPwd && hasTotp) {
    banner.className = "mode-banner manual";
    text.textContent = "无密码邮箱验证码登录 · 手动填邮箱码，后续 2FA 自动填";
  } else {
    banner.className = "mode-banner manual";
    text.textContent = "无密码邮箱验证码登录 · 到邮箱码 / 2FA 时暂停由你手动填";
  }
}

for (const id of ["password", "totpSecret", "twoFactorCode"]) {
  $(id).addEventListener("input", updateModeBanner);
}

/* 快捷导入框（支持单行填表 + 多行批量排队；自动识别前置备注、后置邮箱URL等） */
function isEmailToken(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());
}

function isHttpUrlToken(value) {
  return /^https?:\/\//i.test(String(value || "").trim());
}

function classifyTotpToken(value) {
  const raw = String(value || "").trim();
  if (!raw || isHttpUrlToken(raw)) return null;
  if (/^otpauth:\/\//i.test(raw)) {
    return { totpSecret: raw, twoFactorCode: "" };
  }
  const compact = raw.replace(/[\s-]+/g, "");
  if (/^\d{6,10}$/.test(compact)) {
    return { totpSecret: "", twoFactorCode: compact };
  }
  const upper = compact.toUpperCase().replace(/=+$/g, "");
  if (upper.length >= 16 && upper.length <= 128 && /^[A-Z2-7]+$/.test(upper)) {
    return { totpSecret: upper, twoFactorCode: "" };
  }
  return null;
}

function splitAccountFields(line) {
  if (line.includes("----")) {
    return line.split("----").map((s) => s.trim());
  }
  if (line.includes("\t")) {
    return line.split("\t").map((s) => s.trim());
  }
  if (line.includes("|")) {
    return line.split("|").map((s) => s.trim());
  }
  if (line.includes(":") && !/:\/\//.test(line)) {
    return line.split(":").map((s) => s.trim());
  }
  // Fallback: whitespace separated tokens if line contains an email
  if (/\s+/.test(line)) {
    const tokens = line.split(/\s+/).map((s) => s.trim()).filter(Boolean);
    if (tokens.some(isEmailToken)) {
      return tokens;
    }
  }
  return [line];
}

function tryParseAccountLine(text) {
  const line = String(text || "").trim();
  if (!line || line.startsWith("#") || line.startsWith("```")) return null;
  const parts = splitAccountFields(line);
  const emailIdx = parts.findIndex(isEmailToken);
  if (emailIdx < 0) {
    return null;
  }
  const email = parts[emailIdx];
  const rest = parts.slice(emailIdx + 1).filter((s) => s.length > 0);

  let password = "";
  let totpSecret = "";
  let twoFactorCode = "";

  if (rest.length > 0) {
    const first = rest[0];
    const firstAsTotp = rest.length === 1 ? classifyTotpToken(first) : null;
    if (!isHttpUrlToken(first) && !(firstAsTotp && /^otpauth:\/\//i.test(first))) {
      password = first;
    }
    const totpCandidates = password ? rest.slice(1) : rest;
    for (const token of totpCandidates) {
      const classified = classifyTotpToken(token);
      if (classified) {
        totpSecret = classified.totpSecret;
        twoFactorCode = classified.twoFactorCode;
        break;
      }
    }
  }

  return {
    email,
    password,
    totpSecret,
    twoFactorCode,
  };
}

function accountModeTag(acc) {
  if (acc.password && (acc.totpSecret || acc.twoFactorCode)) return "密码+自动2FA";
  if (acc.password) return "密码+手填2FA";
  if (acc.totpSecret || acc.twoFactorCode) return "邮箱码+自动2FA";
  return "邮箱码登录";
}

function applySingleAccount(parsed, silent = false) {
  $("email").value = parsed.email;
  $("password").value = parsed.password || "";
  $("totpSecret").value = parsed.totpSecret || "";
  $("twoFactorCode").value = parsed.twoFactorCode || "";
  updateModeBanner();
  if (!silent) {
    showToast("已自动填入账号信息", "ok");
  }
}

function updateSubmitButton() {
  const btn = $("startBtn");
  btn.disabled = Boolean(submittingJob);
  $("btnSpinner").hidden = !submittingJob;
  $("btnArrow").hidden = Boolean(submittingJob);
  if (submittingJob) {
    $("startBtnText").textContent = "提交中…";
    return;
  }
  const isQueueBusy = Boolean(activeServerJobId || serverQueuedCount > 0);
  if (batchAccounts.length >= 2) {
    $("startBtnText").textContent = isQueueBusy
      ? `追加批量排队（${batchAccounts.length} 个账号）`
      : `批量排队上号（${batchAccounts.length} 个账号）`;
  } else if (isQueueBusy) {
    $("startBtnText").textContent = "加入排队";
  } else {
    $("startBtnText").textContent = "开始上号";
  }
}

function renderBatchPreview(validList, invalidCount) {
  const preview = $("batchPreview");
  const singleFields = $("singleAccountFields");
  if (validList.length < 2) {
    preview.hidden = true;
    preview.innerHTML = "";
    singleFields.hidden = false;
    return;
  }
  singleFields.hidden = true;
  preview.hidden = false;
  const shown = validList.slice(0, 5);
  const rows = shown
    .map(
      (acc, i) => `<div class="batch-preview-item">
        <span class="batch-preview-email">${i + 1}. ${escapeHtml(acc.email)}</span>
        <span class="batch-preview-tag">${escapeHtml(accountModeTag(acc))}</span>
      </div>`,
    )
    .join("");
  const moreParts = [];
  if (validList.length > shown.length) {
    moreParts.push(`还有 ${validList.length - shown.length} 个账号将按顺序串行排队`);
  }
  if (invalidCount > 0) {
    moreParts.push(`已忽略 ${invalidCount} 行无法识别的内容`);
  }
  const moreHtml = moreParts.length
    ? `<div class="batch-preview-more">${escapeHtml(moreParts.join(" · "))}</div>`
    : "";
  preview.innerHTML = rows + moreHtml;
}

function handleQuickImportInput(silent = true) {
  const box = $("quickImport").closest(".quick-import");
  const status = $("importStatus");
  const raw = $("quickImport").value;
  const nonEmptyLines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));

  if (!nonEmptyLines.length) {
    batchAccounts = [];
    box.classList.remove("parsed");
    status.hidden = true;
    status.textContent = "";
    renderBatchPreview([], 0);
    updateSubmitButton();
    return false;
  }

  const valid = [];
  let invalid = 0;
  for (const line of nonEmptyLines) {
    const parsed = tryParseAccountLine(line);
    if (parsed) valid.push(parsed);
    else invalid += 1;
  }

  if (valid.length === 0) {
    batchAccounts = [];
    box.classList.remove("parsed");
    status.hidden = false;
    status.className = "import-status bad";
    status.textContent = "格式未识别";
    renderBatchPreview([], invalid);
    updateSubmitButton();
    return false;
  }

  if (valid.length === 1) {
    batchAccounts = [];
    applySingleAccount(valid[0], silent);
    const tags = ["邮箱"];
    if (valid[0].password) tags.push("密码");
    if (valid[0].totpSecret || valid[0].twoFactorCode) tags.push("2FA");
    box.classList.add("parsed");
    status.hidden = false;
    status.className = "import-status";
    status.textContent = `已解析：${tags.join(" + ")}`;
    renderBatchPreview([], 0);
    updateSubmitButton();
    return true;
  }

  batchAccounts = valid;
  box.classList.add("parsed");
  status.hidden = false;
  status.className = "import-status";
  status.textContent = invalid
    ? `批量模式 · ${valid.length} 个账号（忽略 ${invalid} 行）`
    : `批量模式 · ${valid.length} 个账号`;
  renderBatchPreview(valid, invalid);
  updateSubmitButton();
  return true;
}

$("quickImport").addEventListener("input", () => handleQuickImportInput(true));
$("quickImport").addEventListener("paste", () => {
  setTimeout(() => handleQuickImportInput(true), 0);
});

$("email").addEventListener("paste", (event) => {
  const pasted = event.clipboardData?.getData("text") || "";
  if (pasted.includes("\n") || pasted.includes("----") || pasted.includes("\t") || pasted.includes("|")) {
    const lines = pasted.split(/\r?\n/).filter((l) => l.trim());
    if (lines.length > 1 || tryParseAccountLine(pasted)) {
      event.preventDefault();
      $("quickImport").value = pasted.trim();
      handleQuickImportInput(false);
    }
  }
});

/* 健康检查 & 配置同步 */
async function loadHealth() {
  const pill = $("health");
  const text = $("healthText");
  try {
    const data = await api("/api/health");
    activeServerJobId = data.activeJobId || null;
    serverQueuedCount = Number(data.queuedCount || 0);
    updateQueueBar();
    updateSubmitButton();
    if (data.browserExists) {
      pill.className = "health-pill ok";
      text.textContent = data.activeJobId
        ? (serverQueuedCount > 0 ? `执行中 · 排队 ${serverQueuedCount}` : "执行中")
        : "浏览器就绪";
    } else {
      pill.className = "health-pill bad";
      text.textContent = "浏览器缺失";
    }
    if (data.callbackUri) {
      pill.title = `Browser: ${data.browser}\nCallback: ${data.callbackUri}`;
      $("callbackHint").textContent = data.callbackUri;
    }
  } catch {
    pill.className = "health-pill bad";
    text.textContent = "服务不可达";
  }
}

function updateQueueBar() {
  const bar = $("queueBar");
  const pill = $("queueMiniPill");
  if (serverQueuedCount > 0) {
    bar.hidden = false;
    $("queueBarText").textContent = activeServerJobId
      ? `串行队列运行中 · 当前执行 1 个，后方还有 ${serverQueuedCount} 个排队`
      : `队列中有 ${serverQueuedCount} 个账号等待启动`;
    pill.textContent = `排队 ${serverQueuedCount}`;
  } else {
    bar.hidden = true;
    pill.textContent = activeServerJobId ? "执行中" : "串行队列";
  }
}

async function loadConfig(applyDefaults = false) {
  try {
    const data = await api("/api/config");
    cprPublicUrl = String(data.cprPublicUrl || "").replace(/\/+$/, "");
    cprConfigured = Boolean(data.cprConfigured);
    relayEnabledGlobal = Boolean(data.relayEnabled);
    relaySummaryGlobal = data.relaySummary || null;

    if (relayEnabledGlobal && relaySummaryGlobal) {
      $("relayStrip").hidden = false;
      $("relayStripText").textContent = `前置 ${formatRelaySummary(relaySummaryGlobal)} → 落地代理`;
    } else {
      $("relayStrip").hidden = true;
    }

    if (data.macosDefaultVersion) {
      $("platformVersion").placeholder = `默认 ${data.macosDefaultVersion}`;
    }
    if (data.defaultLocale) {
      $("locale").placeholder = `默认 ${data.defaultLocale}`;
    }

    if (applyDefaults) {
      if (data.defaultPlatform) setPlatformValue(data.defaultPlatform);
      if (data.defaultBrand) $("brand").value = data.defaultBrand;
      if (data.defaultProxy && !$("proxy").value.trim()) {
        $("proxy").value = data.defaultProxy;
        updateProxyBadge();
      }
    }

    const cprSwitch = $("importToCpr");
    const cprHint = $("cprTargetHint");
    if (cprConfigured) {
      cprSwitch.disabled = false;
      cprSwitch.checked = true;
      cprHint.textContent = `推送至 ${data.cprApiUrl} · 自动绑定所选 CPR 代理`;
      $("proxyModeTabs").hidden = false;
      if (applyDefaults) {
        setProxyInputMode("cpr");
      }
      await loadCprProxies(true);
      if (cprPublicUrl) {
        $("topCprLink").href = `${cprPublicUrl}/accounts`;
        $("topCprLink").hidden = false;
      } else {
        $("topCprLink").hidden = true;
      }
    } else {
      cprSwitch.checked = false;
      cprSwitch.disabled = true;
      cprHint.textContent = "尚未配置 CPR 地址与 Key，点击「配置地址」设置";
      $("proxyModeTabs").hidden = true;
      setProxyInputMode("manual");
      $("topCprLink").hidden = true;
    }
  } catch {}
}

/* 历史任务列表 */
function formatShortTime(value) {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
}

function formatFullTime(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function formatLogTime(value) {
  if (!value) return "--:--:--";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "--:--:--";
  return d.toLocaleTimeString("zh-CN", { hour12: false });
}

function formatDuration(job) {
  const start = new Date(job.startedAt || job.createdAt).getTime();
  const end = job.finishedAt ? new Date(job.finishedAt).getTime() : Date.now();
  if (!Number.isFinite(start) || !Number.isFinite(end)) return "—";
  const seconds = Math.max(0, Math.floor((end - start) / 1000));
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}

function renderHistory() {
  const list = $("historyList");
  $("historyCount").textContent = String(recentJobs.length);
  const clearableCount = recentJobs.filter((item) => FINISHED.has(item.status)).length;
  $("clearHistoryBtn").hidden = clearableCount === 0;
  if (!recentJobs.length) {
    list.innerHTML = `<span class="history-empty">暂无任务记录</span>`;
    return;
  }
  list.innerHTML = recentJobs
    .map((item) => {
      const active = item.id === currentJobId ? " active" : "";
      const emailShort = String(item.email || "").split("@")[0] || item.id;
      const status = item.status || "idle";
      return `<button type="button" class="history-chip${active}" data-job-id="${escapeHtml(item.id)}" title="${escapeHtml(item.email)} (${escapeHtml(item.id)})">
        <span class="chip-dot ${escapeHtml(status)}"></span>
        <span class="chip-email">${escapeHtml(emailShort)}</span>
        <span class="chip-time">${escapeHtml(formatShortTime(item.createdAt))}</span>
      </button>`;
    })
    .join("");
}

async function loadJobList(autoSelectFirst = false) {
  try {
    const data = await api("/api/jobs?limit=30");
    recentJobs = Array.isArray(data.items) ? data.items : [];
    activeServerJobId = data.activeJobId || null;
    serverQueuedCount = Number(data.queuedCount || 0);
    updateQueueBar();
    updateSubmitButton();
    renderHistory();
    if (autoSelectFirst && recentJobs.length > 0 && !currentJobId) {
      await selectJob(activeServerJobId || recentJobs[0].id);
    }
  } catch {}
}

async function selectJob(jobId) {
  clearTimeout(pollTimer);
  clearInterval(elapsedTimer);
  try {
    const data = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
    lastScreenshotVersion = -1;
    renderJob(data.job);
    renderHistory();
    if (!FINISHED.has(data.job.status)) {
      schedulePoll(data.job.id, 1000);
      startElapsedTicker();
    }
  } catch (error) {
    showToast(error.message || "加载任务失败", "err");
  }
}

$("historyList").addEventListener("click", (event) => {
  const chip = event.target.closest(".history-chip");
  if (!chip) return;
  const id = chip.dataset.jobId;
  if (id && id !== currentJobId) {
    selectJob(id);
  }
});

$("refreshJobsBtn").addEventListener("click", async () => {
  await loadJobList(false);
  if (currentJobId) {
    await selectJob(currentJobId);
  }
  await loadHealth();
  showToast("已刷新", "ok");
});

$("clearHistoryBtn").addEventListener("click", async () => {
  const clearable = recentJobs.filter((item) => FINISHED.has(item.status));
  if (!clearable.length) return;
  if (!window.confirm(`清除全部 ${clearable.length} 条已完成的历史记录、截图和日志？删除后无法恢复。`)) {
    return;
  }
  try {
    const res = await api("/api/jobs", { method: "DELETE" });
    await loadJobList(false);
    if (currentJobId && !recentJobs.some((item) => item.id === currentJobId)) {
      clearTimeout(pollTimer);
      clearInterval(elapsedTimer);
      currentJobId = null;
      lastJob = null;
      if (recentJobs.length > 0) {
        await selectJob(recentJobs[0].id);
      } else {
        $("jobView").hidden = true;
        $("emptyState").hidden = false;
        setBusy(false);
      }
    }
    showToast(`已清除 ${res.deletedCount || 0} 条历史记录`, "ok");
  } catch (error) {
    showToast(error.message || "清除失败", "err");
  }
});

$("clearQueueBtn").addEventListener("click", async () => {
  if (!window.confirm(`清空队列中尚未开始的 ${serverQueuedCount} 个排队任务？（当前正在执行的任务不受影响）`)) {
    return;
  }
  try {
    const res = await api("/api/jobs/queue/clear", {
      method: "POST",
      body: JSON.stringify({ cancelActive: false }),
    });
    await loadJobList(false);
    await loadHealth();
    showToast(`已取消 ${res.cancelledQueued || 0} 个排队任务`, "ok");
  } catch (error) {
    showToast(error.message || "清空队列失败", "err");
  }
});

/* 任务渲染 */
function setBusy(busy, errorText) {
  submittingJob = Boolean(busy);
  updateSubmitButton();
  if (errorText) {
    setFormError(errorText);
  }
}

function renderSteps(job) {
  const currentIndex = STEP_ORDER.indexOf(job.step);
  const failed = job.status === "failed" || job.status === "cancelled";
  const succeeded = job.status === "succeeded";
  $("steps").innerHTML = STEP_ORDER.map((step, index) => {
    let cls = "";
    let mark = String(index + 1);
    if (succeeded || index < currentIndex) {
      cls = "done";
      mark = "✓";
    } else if (!failed && index === currentIndex) {
      cls = "active";
    } else if (failed && index === currentIndex) {
      cls = "failed";
      mark = "✕";
    }
    return `<li class="${cls}">
      <span class="step-idx">${mark}</span>
      <span class="step-name">${escapeHtml(STEP_LABELS[step] || step)}</span>
    </li>`;
  }).join("");
}

function renderFingerprint(job) {
  const fp = job.fingerprint || {};
  const proxyStr = job.proxy
    ? `${job.proxy.server}${job.proxy.hasAuth ? " (auth)" : ""}`
    : "直连";
  const profileText = job.profile?.burned
    ? `${job.profile.id} · 已销毁`
    : `${job.profile?.id || "—"}${job.profile?.reused ? " · 复用" : " · 临时"}`;
  $("profilePill").textContent = profileText;

  const wdOk = fp.webdriver === false;
  const rtcLeak = Array.isArray(fp.webrtcIps) && fp.webrtcIps.length > 0;
  const securityVal =
    fp.webdriver === null || fp.webdriver === undefined
      ? "待预检"
      : wdOk && !rtcLeak
        ? "通过"
        : !wdOk
          ? "WebDriver 异常"
          : "WebRTC 告警";
  const securityCls =
    fp.webdriver === null || fp.webdriver === undefined
      ? ""
      : wdOk && !rtcLeak
        ? " ok"
        : " warn";

  const metrics = [
    {
      label: "出口 IP",
      value: fp.exitIp || "待探测",
      sub: fp.countryCode ? `国家/地区: ${fp.countryCode}` : "通过浏览器实测",
    },
    {
      label: "时区 / 语言",
      value: fp.timezone || "待解析",
      sub: fp.locale || "en-US",
    },
    {
      label: "独立指纹",
      value: fp.seed ? `#${fp.seed}` : "—",
      sub: `${fp.platform || "—"} ${fp.platformVersion || ""} · ${fp.brand || "—"}`.trim(),
    },
    {
      label: "反检测预检",
      value: securityVal,
      sub: rtcLeak ? `WebRTC: ${fp.webrtcIps.join(", ")}` : "WebDriver=false · 无泄漏",
      cls: securityCls,
    },
  ];

  $("metricRow").innerHTML = metrics
    .map(
      (m) => `<div class="metric-card">
        <span class="metric-label">${escapeHtml(m.label)}</span>
        <strong class="metric-value${m.cls || ""}" title="${escapeHtml(m.value)}">${escapeHtml(m.value)}</strong>
        <span class="metric-sub" title="${escapeHtml(m.sub)}">${escapeHtml(m.sub)}</span>
      </div>`,
    )
    .join("");

  const details = [
    ["落地出站代理", proxyStr],
    ["前置中转代理", job.relay ? formatRelaySummary(job.relay) : "未启用（直连）"],
    ["Profile 状态", profileText],
    ["Accept-Languages", Array.isArray(fp.languages) ? fp.languages.join(", ") : "待预检"],
    ["WebRTC 候选 IP", rtcLeak ? fp.webrtcIps.join(", ") : "未探测到公网候选"],
    ["User-Agent", fp.userAgent || "待预检", true],
  ];

  $("fpGrid").innerHTML = details
    .map(
      ([k, v, wide]) => `<div class="fp-row${wide ? " wide" : ""}">
        <dt>${escapeHtml(k)}</dt>
        <dd>${escapeHtml(v)}</dd>
      </div>`,
    )
    .join("");
}

function renderLogs(job) {
  const logs = Array.isArray(job.logs) ? job.logs : [];
  const box = $("logs");
  if (!logs.length) {
    box.innerHTML = `<div class="log-line"><span class="log-time">--:--:--</span><span class="log-msg">暂无日志</span></div>`;
    return;
  }
  box.innerHTML = logs
    .map((entry) => {
      const level = ["success", "warn", "error"].includes(entry.level) ? entry.level : "info";
      return `<div class="log-line ${level}"><span class="log-time">${escapeHtml(formatLogTime(entry.ts))}</span><span class="log-msg">${escapeHtml(entry.message)}</span></div>`;
    })
    .join("");
  box.scrollTop = box.scrollHeight;
}

function renderResults(job) {
  const cpr = job.cpr;
  const showCpr = Boolean(cpr && cpr.enabled);
  const showCb = Boolean(job.callbackUrl);
  $("resultStack").hidden = !showCpr && !showCb;

  const cprBox = $("cprBox");
  cprBox.hidden = !showCpr;
  if (showCpr) {
    const status = cpr.status || "pending";
    cprBox.className = `callout cpr${status === "imported" ? " imported" : status === "failed" ? " failed" : ""}`;
    const dot = $("cprDot");
    dot.className = `status-dot${status === "imported" ? " ok" : status === "failed" ? " bad" : ""}`;

    let title = "CPR 自动导入";
    let summary = "等待进入执行队列…";
    if (status === "imported" && cpr.accountId) {
      title = "已成功导入 CPR";
      summary = `账号已入库：${cpr.accountId}`;
    } else if (status === "failed") {
      title = "CPR 导入失败";
      summary = cpr.error?.message || job.error?.message || "导入过程出错";
    } else if (status === "completing") {
      title = "正在写入 CPR…";
      summary = "回调已捕获，CPR 正在完成 token 交换并保存账号";
    } else if (status === "waiting_auth") {
      title = "等待浏览器登录授权";
      summary = "CPR OAuth 流程已就绪，正在自动执行登录流程";
    } else if (status === "starting") {
      title = "正在准备 CPR 出站隧道";
      summary = "复用或创建受管代理，并请求 OAuth 授权链接";
    }
    $("cprTitle").textContent = title;
    $("cprSummary").textContent = summary;

    const pills = [];
    if (cpr.apiUrl) pills.push(["目标", cpr.apiUrl]);
    if (cpr.proxyId) {
      const reuse = cpr.proxyReused === true ? "复用" : cpr.proxyReused === false ? "新建" : "";
      pills.push(["隧道", `${cpr.proxyName || "未命名"} · ${cpr.proxyId}${reuse ? ` (${reuse})` : ""}`]);
    }
    if (cpr.flowId) pills.push(["Flow", cpr.flowId.slice(0, 14) + "…"]);
    if (cpr.accountId) pills.push(["Account", cpr.accountId]);
    $("cprMeta").innerHTML = pills
      .map(([k, v]) => `<span class="kv-pill">${escapeHtml(k)}: <strong>${escapeHtml(v)}</strong></span>`)
      .join("");

    $("copyAccountIdBtn").hidden = !cpr.accountId;
    const base = String(cpr.publicUrl || cprPublicUrl || "").replace(/\/+$/, "");
    if (base) {
      $("cprLink").href = `${base}/accounts`;
      $("cprLink").hidden = false;
    } else {
      $("cprLink").hidden = true;
    }
  }

  const cbBox = $("callbackBox");
  cbBox.hidden = !showCb;
  if (showCb) {
    $("callbackUrl").textContent = job.callbackUrl;
    $("oauthMeta").textContent = JSON.stringify(
      { callbackUrl: job.callbackUrl, oauth: job.oauth || {} },
      null,
      2,
    );
  }
}

function updateManualCountdown() {
  const pending = lastJob?.pendingInput;
  if (!pending || lastJob?.status !== "waiting_input") {
    return;
  }
  const leftMs = new Date(pending.expiresAt).getTime() - Date.now();
  const secs = Math.max(0, Math.floor(leftMs / 1000));
  const m = Math.floor(secs / 60);
  const s = String(secs % 60).padStart(2, "0");
  $("manualTimer").textContent = `剩余 ${m}:${s}`;
}

function renderManualInput(job) {
  const box = $("manualInputBox");
  const pending = job.pendingInput;
  if (job.status !== "waiting_input" || !pending) {
    box.hidden = true;
    lastPendingKey = null;
    return;
  }
  box.hidden = false;
  const isPhone = pending.kind === "phone_number";
  $("manualTitle").textContent =
    pending.title
    || (isPhone
      ? "请输入要绑定的手机号"
      : pending.kind === "sms_otp"
        ? "请输入手机短信验证码"
        : pending.kind === "email_otp"
          ? "请输入邮箱验证码"
          : "请输入 2FA 验证码");
  $("manualPrompt").textContent = pending.prompt || "";
  $("manualChannelRow").hidden = !isPhone;
  const errEl = $("manualError");
  if (pending.error) {
    errEl.hidden = false;
    errEl.textContent = pending.error;
  } else {
    errEl.hidden = true;
    errEl.textContent = "";
  }
  updateManualCountdown();

  const key = `${job.id}:${pending.requestedAt}`;
  if (lastPendingKey !== key) {
    lastPendingKey = key;
    const input = $("manualCodeInput");
    input.value = "";
    input.disabled = false;
    input.classList.toggle("phone-mode", isPhone);
    input.inputMode = isPhone ? "tel" : "numeric";
    input.maxLength = isPhone ? 24 : 10;
    $("manualSubmitBtn").disabled = false;
    $("manualSubmitBtn").textContent = isPhone ? "发送验证码 →" : "提交验证码 →";
    if (isPhone) {
      input.placeholder = "带国家区号，如 +14155550123 或 +8613800138000";
    } else if (pending.kind === "sms_otp") {
      input.placeholder = "输入收到的 6 位手机短信验证码";
    } else if (pending.kind === "email_otp") {
      input.placeholder = "输入收到的邮箱验证码";
    } else {
      input.placeholder = "输入 Google Authenticator 6 位码";
    }
    setTimeout(() => input.focus(), 60);
  }
}

function renderJob(job) {
  lastJob = job;
  currentJobId = job.id;
  $("emptyState").hidden = true;
  $("jobView").hidden = false;

  const badge = $("statusBadge");
  badge.className = `status-badge ${job.status}`;
  if (job.status === "waiting_input") {
    const kind = job.pendingInput?.kind;
    badge.textContent =
      kind === "phone_number"
        ? "等待填手机号"
        : kind === "sms_otp"
          ? "等待输入短信码"
          : kind === "email_otp"
            ? "等待输入邮箱码"
            : "等待输入 2FA";
  } else if (job.status === "succeeded" && job.cpr?.status === "imported") {
    badge.textContent = "已导入 CPR";
  } else {
    badge.textContent = STATUS_LABELS[job.status] || job.status;
  }

  $("jobId").textContent = job.id;
  $("jobEmail").textContent = job.email;
  $("jobElapsed").textContent = formatDuration(job);
  $("jobCreatedAt").textContent = formatFullTime(job.createdAt);

  const errorBox = $("errorBox");
  if (job.error) {
    errorBox.hidden = false;
    $("errorCode").textContent = job.error.code || "ERROR";
    $("errorMessage").textContent = job.error.message || "";
  } else {
    errorBox.hidden = true;
  }

  renderSteps(job);
  renderManualInput(job);
  renderResults(job);
  renderFingerprint(job);
  renderLogs(job);

  const isRunning = !FINISHED.has(job.status);
  $("cancelBtn").hidden = !isRunning;
  $("cancelBtn").textContent = job.status === "queued" ? "取消排队" : "取消任务";
  $("deleteBtn").hidden = isRunning;
  updateSubmitButton();

  if (job.hasScreenshot) {
    $("shotWrap").hidden = false;
    if (lastScreenshotVersion !== job.screenshotVersion) {
      lastScreenshotVersion = job.screenshotVersion;
      const src = `/api/jobs/${encodeURIComponent(job.id)}/screenshot?v=${job.screenshotVersion || Date.now()}`;
      $("jobShot").src = src;
      $("lightboxImg").src = src;
    }
  } else {
    $("shotWrap").hidden = true;
  }

  const idx = recentJobs.findIndex((item) => item.id === job.id);
  const summary = {
    id: job.id,
    status: job.status,
    email: job.email,
    createdAt: job.createdAt,
  };
  if (idx >= 0) {
    recentJobs[idx] = { ...recentJobs[idx], ...summary };
  } else {
    recentJobs.unshift(summary);
  }
  renderHistory();
}

function startElapsedTicker() {
  clearInterval(elapsedTimer);
  elapsedTimer = setInterval(() => {
    if (!lastJob || FINISHED.has(lastJob.status)) {
      clearInterval(elapsedTimer);
      return;
    }
    $("jobElapsed").textContent = formatDuration(lastJob);
    updateManualCountdown();
  }, 1000);
}

function schedulePoll(jobId, delay = 1000) {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(async () => {
    if (currentJobId !== jobId) return;
    try {
      const data = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
      activeServerJobId = data.activeJobId || null;
      serverQueuedCount = Number(data.queuedCount || 0);
      updateQueueBar();
      updateSubmitButton();
      renderJob(data.job);
      if (!FINISHED.has(data.job.status)) {
        schedulePoll(jobId, 1000);
      } else {
        clearInterval(elapsedTimer);
        await loadHealth();
        await loadJobList(false);
        if (cprConfigured) {
          loadCprProxies(true);
        }
        // Auto-follow the next active job in the serial queue
        if ($("autoFollowCheck").checked) {
          if (activeServerJobId && activeServerJobId !== jobId) {
            await selectJob(activeServerJobId);
          } else if (serverQueuedCount > 0) {
            setTimeout(async () => {
              await loadJobList(false);
              if ($("autoFollowCheck").checked && activeServerJobId && activeServerJobId !== jobId) {
                await selectJob(activeServerJobId);
              }
            }, 400);
          }
        }
      }
    } catch (error) {
      if (error.status !== 401) {
        schedulePoll(jobId, 2500);
      }
    }
  }, delay);
}

function buildCommonPayload() {
  const payload = {
    platform: $("platform").value,
    brand: $("brand").value,
    importToCpr: $("importToCpr").checked,
    useRelay: relayEnabledGlobal && !$("skipRelayCheck").checked,
  };
  if (proxyInputMode === "cpr" && cprConfigured) {
    const selected = $("cprProxySelect").value;
    if (!selected || selected === "__auto__") {
      payload.proxyMode = "auto";
    } else {
      payload.proxyMode = "cpr";
      payload.cprProxyId = selected;
    }
  } else {
    payload.proxyMode = "manual";
    payload.proxy = $("proxy").value.trim();
  }
  const optional = {
    timezone: $("timezone").value.trim(),
    locale: $("locale").value.trim(),
    emailOtp: $("emailOtp").value.trim(),
    profileId: $("profileId").value.trim(),
    platformVersion: $("platformVersion").value.trim(),
    cprApiUrl: $("cprApiUrlOverride").value.trim(),
  };
  for (const [key, value] of Object.entries(optional)) {
    if (value) payload[key] = value;
  }
  return payload;
}

$("jobForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  setFormError("");

  if ($("quickImport").value.trim() && batchAccounts.length < 2 && !$("email").value.trim()) {
    handleQuickImportInput(true);
  }

  const common = buildCommonPayload();
  if (common.proxyMode === "auto" && cprProxyState.allUsed) {
    setFormError("CPR 中所有已启用代理均已绑定账号，请在上方下拉列表中手动指定一条代理后再开始");
    $("cprProxySelect").focus();
    return;
  }
  if (common.importToCpr && common.proxyMode === "manual" && !common.proxy) {
    setFormError("开启自动导入 CPR 时请选择一条 CPR 代理，或填写手动落地代理 URL");
    return;
  }

  // 批量排队模式（≥ 2 个账号）
  if (batchAccounts.length >= 2) {
    if (common.proxyMode === "auto" && cprProxyState.unusedCount > 0 && batchAccounts.length > cprProxyState.unusedCount) {
      showToast(`提示：当前有 ${cprProxyState.unusedCount} 条空闲 CPR 代理，超出数量的账号在排到时会提示代理已用完`, "ok");
    }
    setBusy(true);
    try {
      const data = await api("/api/jobs/batch", {
        method: "POST",
        body: JSON.stringify({ ...common, accounts: batchAccounts }),
      });
      const count = data.count || batchAccounts.length;
      $("quickImport").value = "";
      batchAccounts = [];
      handleQuickImportInput(true);
      $("email").value = "";
      $("password").value = "";
      $("totpSecret").value = "";
      $("twoFactorCode").value = "";
      $("emailOtp").value = "";
      updateModeBanner();
      await loadJobList(false);
      await loadHealth();
      if (!activeServerJobId || (data.jobs && data.jobs[0] && !currentJobId) || FINISHED.has(lastJob?.status)) {
        await selectJob(activeServerJobId || data.jobId);
      }
      showToast(`已将 ${count} 个账号加入串行队列`, "ok");
    } catch (error) {
      setFormError(error.message);
    } finally {
      setBusy(false);
    }
    return;
  }

  // 单号模式（立即执行或加入排队）
  const email = $("email").value.trim();
  if (!email) {
    setFormError("邮箱为必填项");
    return;
  }
  const singlePayload = {
    ...common,
    email,
    password: $("password").value,
  };
  if ($("totpSecret").value.trim()) singlePayload.totpSecret = $("totpSecret").value.trim();
  if ($("twoFactorCode").value.trim()) singlePayload.twoFactorCode = $("twoFactorCode").value.trim();

  setBusy(true);
  try {
    const wasIdle = !activeServerJobId && serverQueuedCount === 0;
    const data = await api("/api/jobs", {
      method: "POST",
      body: JSON.stringify(singlePayload),
    });
    $("quickImport").value = "";
    handleQuickImportInput(true);
    $("email").value = "";
    $("password").value = "";
    $("totpSecret").value = "";
    $("twoFactorCode").value = "";
    $("emailOtp").value = "";
    updateModeBanner();
    await loadJobList(false);
    await loadHealth();
    if (wasIdle || !currentJobId || FINISHED.has(lastJob?.status)) {
      lastScreenshotVersion = -1;
      lastPendingKey = null;
      renderJob(data.job);
      startElapsedTicker();
      schedulePoll(data.job.id, 400);
      showToast("任务已提交，正在启动指纹浏览器", "ok");
    } else {
      showToast(`已加入排队：${email}（当前排队 ${data.queuedCount || serverQueuedCount} 个）`, "ok");
    }
  } catch (error) {
    setFormError(error.message);
  } finally {
    setBusy(false);
  }
});

/* 提交人工手机号或验证码 */
$("manualChannelTabs").addEventListener("click", (event) => {
  const btn = event.target.closest(".mini-tab");
  if (!btn) return;
  manualPhoneChannel = btn.dataset.channel === "whatsapp" ? "whatsapp" : "sms";
  for (const item of $("manualChannelTabs").querySelectorAll(".mini-tab")) {
    item.classList.toggle("active", item.dataset.channel === manualPhoneChannel);
  }
});

$("manualCodeInput").addEventListener("input", () => {
  const input = $("manualCodeInput");
  const isPhone = lastJob?.pendingInput?.kind === "phone_number";
  if (isPhone) {
    const cleaned = input.value.replace(/[^\d+\s-]/g, "");
    if (input.value !== cleaned) input.value = cleaned;
  } else {
    const cleaned = input.value.replace(/[^\d]/g, "");
    if (input.value !== cleaned) input.value = cleaned;
  }
});

$("manualInputBox").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!currentJobId) return;
  const isPhone = lastJob?.pendingInput?.kind === "phone_number";
  const rawVal = $("manualCodeInput").value.trim();

  let reqBody;
  if (isPhone) {
    const cleanedPhone = rawVal.replace(/[\s\-().]+/g, "");
    if (!/^\+\d{7,15}$/.test(cleanedPhone)) {
      $("manualError").hidden = false;
      $("manualError").textContent = "请输入带国家区号的完整号码（必须以 + 开头，例如 +14155550123 或 +8613800138000）";
      $("manualCodeInput").focus();
      return;
    }
    reqBody = { phone: cleanedPhone, channel: manualPhoneChannel };
  } else {
    const code = rawVal.replace(/\s+/g, "");
    if (!/^\d{4,10}$/.test(code)) {
      $("manualError").hidden = false;
      $("manualError").textContent = "请输入 4-10 位数字验证码";
      $("manualCodeInput").focus();
      return;
    }
    reqBody = { code };
  }

  $("manualError").hidden = true;
  $("manualCodeInput").disabled = true;
  $("manualSubmitBtn").disabled = true;
  $("manualSubmitBtn").textContent = isPhone ? "发送中…" : "提交中…";
  try {
    await api(`/api/jobs/${encodeURIComponent(currentJobId)}/input`, {
      method: "POST",
      body: JSON.stringify(reqBody),
    });
    showToast(isPhone ? "手机号已提交，正在发送验证码…" : "验证码已提交，继续登录中…", "ok");
    schedulePoll(currentJobId, 300);
  } catch (error) {
    $("manualCodeInput").disabled = false;
    $("manualSubmitBtn").disabled = false;
    $("manualSubmitBtn").textContent = isPhone ? "发送验证码 →" : "提交验证码 →";
    $("manualError").hidden = false;
    $("manualError").textContent = error.message || "提交失败";
  }
});

$("cancelBtn").addEventListener("click", async () => {
  if (!currentJobId) return;
  try {
    await api(`/api/jobs/${encodeURIComponent(currentJobId)}/cancel`, { method: "POST" });
    showToast("已发送取消请求", "ok");
    await loadJobList(false);
    await loadHealth();
    schedulePoll(currentJobId, 300);
  } catch (error) {
    showToast(error.message, "err");
  }
});

$("deleteBtn").addEventListener("click", async () => {
  if (!currentJobId) return;
  if (!window.confirm("删除这条任务记录、截图和日志？删除后无法恢复。")) {
    return;
  }
  const targetId = currentJobId;
  try {
    await api(`/api/jobs/${encodeURIComponent(targetId)}`, { method: "DELETE" });
    clearTimeout(pollTimer);
    clearInterval(elapsedTimer);
    recentJobs = recentJobs.filter((item) => item.id !== targetId);
    currentJobId = null;
    lastJob = null;
    renderHistory();
    if (recentJobs.length > 0) {
      await selectJob(recentJobs[0].id);
    } else {
      $("jobView").hidden = true;
      $("emptyState").hidden = false;
      setBusy(false);
    }
    showToast("任务记录已删除", "ok");
  } catch (error) {
    showToast(error.message, "err");
  }
});

/* 复制按钮 */
$("jobIdBtn").addEventListener("click", () => {
  if (currentJobId) copyText(currentJobId, "已复制任务 ID");
});

$("copyAccountIdBtn").addEventListener("click", () => {
  if (lastJob?.cpr?.accountId) copyText(lastJob.cpr.accountId, "已复制 CPR Account ID");
});

$("copyCallbackBtn").addEventListener("click", () => {
  copyText($("callbackUrl").textContent || "", "已复制回调地址");
});

$("copyOauthBtn").addEventListener("click", () => {
  copyText($("oauthMeta").textContent || "", "已复制 OAuth 元数据");
});

$("copyLogsBtn").addEventListener("click", () => {
  if (!lastJob?.logs?.length) return;
  const text = lastJob.logs
    .map((l) => `${formatLogTime(l.ts)} [${l.level}] ${l.message}`)
    .join("\n");
  copyText(text, "已复制运行日志");
});

/* 截图灯箱 */
function closeLightbox() {
  $("lightbox").hidden = true;
}

$("shotOpenBtn").addEventListener("click", () => {
  if ($("jobShot").src) {
    $("lightbox").hidden = false;
  }
});

$("lightboxBackdrop").addEventListener("click", closeLightbox);
$("lightboxCloseBtn").addEventListener("click", closeLightbox);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    if (!$("lightbox").hidden) closeLightbox();
    if (!$("settingsModal").hidden) closeSettingsModal();
    if (!$("credModal").hidden) closeCredModal();
  }
});

$("jobShot").addEventListener("error", () => {
  $("shotWrap").hidden = true;
});

async function bootstrap() {
  initTheme();
  updateProxyBadge();
  updateModeBanner();
  try {
    const auth = await api("/api/auth/status");
    if (!auth.initialized) {
      showAuthGate(false);
      return;
    }
    if (!auth.authenticated) {
      showAuthGate(true);
      return;
    }
    await enterWorkspace();
  } catch {
    showAuthGate(true);
  }
}

bootstrap();
