# fp-onboard

给 `codex-proxy-rs`（CPR）使用的独立 Fingerprint Chromium 多并发自动上号 & 新号首登换 2FA 工作台（`v0.5.0`）。

## 核心特性

- **多任务并发上号（默认 5 并发，可自定义 1–20）**：
  - 内置共享 `1455` OAuth 回调复用器（按 `state` 精准路由，多浏览器并发绝不端口冲突）与 CPR 空闲代理互斥占位锁（多并发自动选代理绝不撞线）；
  - 顶部设置可随时调整最大并发数（1–20），实时任务栏支持一键切换任意并发任务详情，遇到需要人工填码的任务自动高亮提醒。
- **「新号首登」一键换 2FA + 踢设备 + 同代理推送 CPR**：
  - 上号区独立勾选开关（默认关闭，不勾选与原普通上号完全一致）；
  - 勾选后自动锁定已选代理执行两阶段闭环：阶段 1 走普通 ChatGPT 登录 → 关旧 2FA → 抓密钥/解二维码绑新 2FA（实时落盘防丢号）→ 断连应用授权 → 退出所有设备；阶段 2 用新 2FA 走同一条代理完成 Codex OAuth 上号并推送 CPR；
  - 顶部「导出新号」支持按邮箱去重、可选保留第 4 段（IMAP 密码 / 接码地址），一键复制或下载 `.txt` / `.json`（含恢复码）。
- **四段快捷导入 & 原生 IMAP / HTTP 自动取码**：
  - 支持单行填表与多行批量粘贴（最多 50 个），自动识别前置备注、旧 2FA、邮箱 IMAP 密码或 HTTP/HTTPS 接码地址；
  - 内置 GMX / Firstmail / Rambler / Gmail / Outlook / iCloud / QQ / 163 等常见邮箱 IMAP 映射（支持自定义域名映射），遇到邮箱验证码自动取码，未配置或失败自动降级人工输入。
- **全 Web 配置（无需改 Compose 或 `.env`）**：
  - 首次打开网页初始化访问密码（随机盐 `scrypt` 加密落盘，30 天 `HttpOnly` Session，带错误限流）；
  - 右上角「设置」可自定义推送的 **CPR 地址、Admin Key、前置链式代理、最大并发数、慢代理省流模式、IMAP 映射、默认代理、平台/品牌/系统版本、Profile 策略、超时时间**；
  - 所有配置持久化保存在 `/app/data/settings.json`（`0600` 权限），修改实时生效。
- **CPR 代理池直连 & 前置链式代理（内置 `sing-box`）**：
  - 直接拉取 CPR 受管代理列表，默认自动选择未绑定任何账号（`0 账号`）的空闲代理，并内置本地代理账密映射池（🔑 批量导入自动配对）；
  - 支持 `anytls://`、`vless://`、`trojan://`、`ss://`、`hysteria2://` / `hy2://`、`socks5://`、`http://` 作为前置中转节点，本地浏览器走 `前置 → 落地`，推送给 CPR 仍保持原始落地代理本身。
- **全场景人工交互验证**：
  - 支持自动 TOTP 2FA、手动输入手机 Google Authenticator 2FA、无密码邮箱验证码登录、首次绑定手机号 + SMS / WhatsApp 短信验证码、以及多工作区选择（新号首登阶段 1 默认个人，推 CPR 时弹窗选择工作区）。
  - 历史记录栏支持「展开全部 / 收起」及滚轮横向滚动，运行中实时刷新页面画面（点击灯箱放大）。

## Docker 快速部署（推荐，仅 `linux/amd64`）

只需挂载 `/app/data`，**不用写任何 `.env`**：

### Docker Run

```bash
docker run -d \
  --name fp-onboard \
  --restart unless-stopped \
  -p 18080:18080 \
  -v fp-onboard-data:/app/data \
  --shm-size=2g \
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
    shm_size: "2gb"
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
