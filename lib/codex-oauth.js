// Native Codex Desktop OAuth login entry, reused from fp-onboard so the
// browser starts from the same first-party flow as the user's proven project.
const crypto = require("node:crypto");
const { parseCallbackTarget, registerCallbackListener } = require("./callback-mux");

function deriveCodexStableId(uuid) {
  const bytes = Buffer.from(String(uuid).replace(/-/g, ""), "hex");
  const digest = crypto
    .createHash("sha256")
    .update("openai/codex-desktop/surface-stable-id/v1\0")
    .update(bytes)
    .digest()
    .subarray(0, 16);
  digest[6] = (digest[6] & 0x0f) | 0x40;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function buildCodexOAuthStart(env = process.env) {
  const issuer = String(env.OAUTH_ISSUER || "https://auth.openai.com").replace(/\/+$/, "");
  const clientId = env.OAUTH_CLIENT_ID || "app_EMoamEEZ73f0CkXaXp7hrann";
  const redirectUri = env.OAUTH_REDIRECT_URI || "http://localhost:1455/auth/callback";
  const scope =
    env.OAUTH_SCOPE ||
    "openid profile email offline_access api.connectors.read api.connectors.invoke";
  const version = env.CODEX_DESKTOP_VERSION || "26.803.81509";
  const originator = env.CODEX_DESKTOP_ORIGINATOR || "Codex Desktop";
  const state = crypto.randomBytes(32).toString("base64url");
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
  const stableId = deriveCodexStableId(crypto.randomUUID());
  const authorizeParams = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    id_token_add_organizations: "true",
    codex_cli_simplified_flow: "true",
    state,
    originator,
    codex_app_version: version,
    source_surface_stable_id: stableId,
    codex_origin_stable_id: stableId,
    codex_streamlined_login: "true",
  });
  const authorizeUrl = `${issuer}/oauth/authorize?${authorizeParams.toString()}`;
  const desktopParams = new URLSearchParams({
    authorize_url: authorizeUrl,
    codex_streamlined_login: "true",
    no_universal_links: "1",
  });
  return {
    authUrl: `https://chatgpt.com/codex/desktop-auth?${desktopParams.toString()}`,
    authorizeUrl,
    state,
    codeVerifier,
    redirectUri,
    tokenEndpoint: `${issuer}/oauth/token`,
    clientId,
  };
}

function startCodexCallbackListener({ redirectUri, state, onCallback, log }) {
  return registerCallbackListener({
    redirectUri,
    state,
    onCallback,
    log,
    hint: "工作台已捕获 Codex 原生 OAuth 回调，正在继续流程。",
  });
}

module.exports = {
  buildCodexOAuthStart,
  deriveCodexStableId,
  parseCallbackTarget,
  startCodexCallbackListener,
};
