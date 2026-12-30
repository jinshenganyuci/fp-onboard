# fp-onboard

给 `codex-proxy-rs`（CPR）使用的独立 Fingerprint Chromium 自动上号工作台（`v0.4.0`）。

## 核心特性

- **全 Web 配置（无需改 Compose 或 `.env`）**：
  - 首次打开网页初始化访问密码（随机盐 `scrypt` 加密落盘，30 天 `HttpOnly` Session，带错误限流）；
  - 右上角「设置」可自定义推送的 **CPR 地址、Admin Key、前置链式代理、默认代理、平台/品牌/系统版本、Profile 策略、超时时间**，支持一键测试 CPR 连通性与前置链路出口 IP；
  - 所有配置持久化保存在 `/app/data/settings.json`（`0600` 权限），修改实时生效。
- **CPR 代理池直连 & 自动分配空闲代理**：
  - 直接拉取 CPR 受管代理列表，按已启用 & 已绑定账号数排序，并在每条代理后方显示地区与已绑定账号数；
  - 默认自动选择未绑定任何账号（`0 账号`）的空闲代理，所有代理均已使用时自动拦截并提醒手动指定；
  - 内置本地代理账密映射池（🔑 一键批量粘贴完整代理 URL 自动按主机端口配对并 `0600` 保存）。
- **前置链式代理（内置 `sing-box`）**：
  - 支持 `anytls://`、`vless://`、`trojan://`、`ss://`、`hysteria2://` / `hy2://`、`socks5://`、`http://` 作为前置中转节点；
  - 本地浏览器自动走 `Chromium → 前置节点 → 落地代理 → OpenAI`，推送给 CPR 仍保持原始落地代理本身；不启用前置时直接走 HTTP/SOCKS5。
- **批量排队 & 全场景人工交互验证**：
  - 顶部「快捷导入」支持单行自动填表与**多行批量串行排队**（最多 50 个），自动以邮箱列为锚点兼容 `邮箱----密码----2FA`、`备注----邮箱----密码----2FA` 及尾部带 `http://` 邮箱解码链接等格式；
  - 支持 **自动 TOTP 2FA**、**手动输入手机 Google Authenticator 2FA**、**无密码邮箱一次性验证码登录**，以及 **首次绑定手机号 + SMS / WhatsApp 短信验证码**（接码被拒支持原地换号重试）；
  - 单浏览器严格串行，运行中实时刷新页面画面（点击灯箱放大），支持多工作区选择、一键清除历史记录与清空排队。

## Docker 快速部署（推荐）

只需挂载 `/app/data`，**不用写任何 `.env`**：

### Docker Run

```bash
docker run -d \
  --name fp-onboard \
  --restart unless-stopped \
  -p 18080:18080 \
  -v fp-onboard-data:/app/data \
  --shm-size=1g \
  --add-host=host.docker.internal:host-gateway \
  jinshenganyuci/fp-onboard:latest
```

### Docker Compose

```yaml
services:
  fp-onboard:
    image: jinshenganyuci/fp-onboard:latest
    container_name: fp-onboard
    restart: unless-stopped
    ports:
      - "18080:18080"
    volumes:
      - ./data:/app/data
    shm_size: "1gb"
    extra_hosts:
      - "host.docker.internal:host-gateway"
```

更新镜像：

```bash
docker compose pull && docker compose up -d
```

## 裸机 / 开发测试

```bash
bash scripts/bootstrap.sh
npm test
npm run test:socks
```
