#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FP_VERSION="${FP_VERSION:-158.0.8127.107}"
BROWSER_DIR="$ROOT/browser"
BROWSER_BIN="$BROWSER_DIR/ungoogled-chromium-${FP_VERSION}-1-x86_64_linux/chrome"

for cmd in node npm curl tar; do
  command -v "$cmd" >/dev/null 2>&1 || {
    echo "缺少命令: $cmd" >&2
    exit 1
  }
done

if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
  echo "[+] 已生成 .env，请编辑并填写 CPR_ADMIN_KEY"
else
  chmod 600 .env
fi

echo "[+] 安装 Node 依赖"
npm ci --no-audit --no-fund

if [[ ! -x "$BROWSER_BIN" ]]; then
  echo "[+] 下载 Fingerprint Chromium ${FP_VERSION}"
  mkdir -p "$BROWSER_DIR"
  ARCHIVE="$BROWSER_DIR/fingerprint-chromium-${FP_VERSION}.tar.xz"
  URL="https://github.com/adryfish/fingerprint-chromium/releases/download/${FP_VERSION}/ungoogled-chromium-${FP_VERSION}-1-x86_64_linux.tar.xz"
  curl -fL --retry 3 --connect-timeout 15 "$URL" -o "$ARCHIVE"
  tar -xf "$ARCHIVE" -C "$BROWSER_DIR"
  rm -f "$ARCHIVE"
  chmod +x "$BROWSER_BIN"
fi

if ldd "$BROWSER_BIN" 2>/dev/null | grep -q "not found"; then
  echo "[!] 浏览器缺少共享库，请先安装 Chromium 运行依赖：" >&2
  ldd "$BROWSER_BIN" | grep "not found" >&2
  exit 1
fi

echo "[+] 初始化完成"
echo "    1. 编辑 $ROOT/.env"
echo "    2. 配置 systemd 单元或直接运行: node server.js"
echo "    3. 访问: http://<主机IP>:18080"
