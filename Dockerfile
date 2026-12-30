# syntax=docker/dockerfile:1
FROM --platform=linux/amd64 node:22-bookworm-slim

ARG FP_VERSION=158.0.8127.107
ARG SING_BOX_VERSION=1.14.12

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production \
    ONBOARD_HOST=0.0.0.0 \
    ONBOARD_PORT=18080 \
    DATA_DIR=/app/data \
    FP_VERSION=${FP_VERSION} \
    FP_BROWSER=/app/browser/ungoogled-chromium-${FP_VERSION}-1-x86_64_linux/chrome \
    SING_BOX_BIN=/usr/local/bin/sing-box

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      dumb-init \
      xz-utils \
      xvfb \
      xauth \
      fonts-liberation \
      fonts-wqy-zenhei \
      libasound2 \
      libatk-bridge2.0-0 \
      libatk1.0-0 \
      libatspi2.0-0 \
      libcairo2 \
      libcups2 \
      libdbus-1-3 \
      libdrm2 \
      libexpat1 \
      libfontconfig1 \
      libgbm1 \
      libglib2.0-0 \
      libgtk-3-0 \
      libnspr4 \
      libnss3 \
      libpango-1.0-0 \
      libx11-6 \
      libx11-xcb1 \
      libxcb-dri3-0 \
      libxcb1 \
      libxcomposite1 \
      libxdamage1 \
      libxext6 \
      libxfixes3 \
      libxkbcommon0 \
      libxrandr2 \
      libxshmfence1 \
      xdg-utils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install sing-box for AnyTLS / VLESS / Trojan / SS / Hysteria2 chained relay support.
RUN curl -fL --retry 3 --connect-timeout 20 \
      "https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-amd64.tar.gz" \
      -o /tmp/sing-box.tar.gz \
    && tar -xzf /tmp/sing-box.tar.gz -C /tmp \
    && mv "/tmp/sing-box-${SING_BOX_VERSION}-linux-amd64/sing-box" /usr/local/bin/sing-box \
    && chmod +x /usr/local/bin/sing-box \
    && rm -rf /tmp/sing-box.tar.gz "/tmp/sing-box-${SING_BOX_VERSION}-linux-amd64" \
    && /usr/local/bin/sing-box version

# Download Fingerprint Chromium once into the image so container startup is instant.
RUN mkdir -p /app/browser \
    && curl -fL --retry 3 --connect-timeout 20 \
      "https://github.com/adryfish/fingerprint-chromium/releases/download/${FP_VERSION}/ungoogled-chromium-${FP_VERSION}-1-x86_64_linux.tar.xz" \
      -o /tmp/fp-chromium.tar.xz \
    && tar -xf /tmp/fp-chromium.tar.xz -C /app/browser \
    && rm -f /tmp/fp-chromium.tar.xz \
    && chmod +x "${FP_BROWSER}" \
    && (! ldd "${FP_BROWSER}" | grep -q "not found")

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

COPY server.js ./
COPY lib ./lib
COPY public ./public
COPY scripts/docker-entrypoint.sh ./scripts/docker-entrypoint.sh

RUN chmod +x /app/scripts/docker-entrypoint.sh \
    && mkdir -p /app/data

VOLUME ["/app/data"]
EXPOSE 18080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:18080/api/health || exit 1

ENTRYPOINT ["/usr/bin/dumb-init", "--", "/app/scripts/docker-entrypoint.sh"]
