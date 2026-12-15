# 本地多阶段编译 Dockerfile（无需拉取远程 Docker Hub 镜像）。
# 默认基于宿主机本地已存在的 Debian 13 基础镜像（redis:latest，仅作干净 Debian trixie 底座，
# 也可通过 --build-arg BASE_IMAGE=... 或 ARTEX_BASE_IMAGE 替换为其他 Debian 镜像），
# 在容器内完成：
#   Stage 1 (frontend-builder): 安装 Node.js 并静态导出 Next.js 前端 (web/out)
#   Stage 2 (backend-builder):  安装 Go 工具链并编译内嵌前端的 Linux 单二进制 (-tags embedui)
#   Stage 3 (runtime):          仅保留 Python3/常用工具/Playwright/Chromium 与 /app/artex 二进制
ARG BASE_IMAGE=redis:latest

FROM ${BASE_IMAGE} AS base-debian
ARG APT_MIRROR=mirrors.tuna.tsinghua.edu.cn
ENV DEBIAN_FRONTEND=noninteractive
RUN sed -i "s|deb.debian.org|${APT_MIRROR}|g; s|security.debian.org|${APT_MIRROR}|g" \
      /etc/apt/sources.list.d/* /etc/apt/sources.list 2>/dev/null || true \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
    && rm -rf /var/lib/apt/lists/*

FROM base-debian AS node-base
ARG TARGETARCH
ARG NODE_VERSION=22.22.2
ARG NODE_MIRROR=https://npmmirror.com/mirrors/node
ARG NODE_MIRROR_FALLBACK=https://mirrors.tuna.tsinghua.edu.cn/nodejs-release
ENV PATH=/usr/local/node/bin:${PATH}
RUN case "${TARGETARCH:-amd64}" in \
      amd64) node_arch="x64" ;; \
      arm64) node_arch="arm64" ;; \
      *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && url_path="v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" \
    && (curl -fsSL "${NODE_MIRROR}/${url_path}" -o /tmp/node.tar.xz \
        || curl -fsSL "${NODE_MIRROR_FALLBACK}/${url_path}" -o /tmp/node.tar.xz) \
    && mkdir -p /usr/local/node \
    && tar -xJf /tmp/node.tar.xz -C /usr/local/node --strip-components=1 \
    && rm -f /tmp/node.tar.xz \
    && node -v && npm -v

FROM node-base AS frontend-builder
ARG NPM_REGISTRY=https://registry.npmmirror.com
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm config set registry "${NPM_REGISTRY}" \
    && npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build:static

FROM base-debian AS backend-builder
ARG TARGETARCH
ARG GO_VERSION=1.26.3
ARG GO_MIRROR=https://golang.google.cn/dl
ARG GO_MIRROR_FALLBACK=https://mirrors.aliyun.com/golang
ARG GOPROXY_URL=https://goproxy.cn,direct
ARG ARTEX_BUILD_VERSION=docker
ENV GOPROXY=${GOPROXY_URL} \
    CGO_ENABLED=0 \
    PATH=/usr/local/go/bin:${PATH}
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && arch="${TARGETARCH:-amd64}" \
    && tar_name="go${GO_VERSION}.linux-${arch}.tar.gz" \
    && (curl -fsSL "${GO_MIRROR}/${tar_name}" -o /tmp/go.tgz \
        || curl -fsSL "${GO_MIRROR_FALLBACK}/${tar_name}" -o /tmp/go.tgz) \
    && rm -rf /usr/local/go \
    && tar -C /usr/local -xzf /tmp/go.tgz \
    && rm -f /tmp/go.tgz \
    && go version
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=frontend-builder /src/web/out ./server/webui/dist
RUN GOOS=linux GOARCH="${TARGETARCH:-amd64}" \
    go build -tags embedui -trimpath \
      -ldflags "-s -w -buildid= -X main.version=${ARTEX_BUILD_VERSION}" \
      -o /out/artex ./cmd/artex

FROM base-debian AS runtime
ARG NPM_REGISTRY=https://registry.npmmirror.com
ARG PLAYWRIGHT_MIRROR=https://npmmirror.com/mirrors/playwright
ENV PATH=/usr/local/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PLAYWRIGHT_DOWNLOAD_HOST=${PLAYWRIGHT_MIRROR} \
    PLAYWRIGHT_SKIP_BROWSER_GC=1
# 安装 Python3 及 ARTEX 运行所需系统工具链。
RUN rm -rf /app && mkdir -p /app /app/data \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
         python3 ripgrep wget vim git jq unzip \
         dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap iptables \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node-base /usr/local/node /usr/local/node
# 预装 Playwright MCP 与 CLI（全局）及 Chromium 浏览器和系统依赖，容器内首次启动即用。
RUN npm config set registry "${NPM_REGISTRY}" \
    && npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && npm cache clean --force \
    && ln -sf /usr/local/node/bin/* /usr/local/bin/ \
    && playwright-cli --help >/dev/null \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* /root/.npm /tmp/*
WORKDIR /app
COPY --from=backend-builder /out/artex /app/artex
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，并转发 SIGTERM 做优雅关闭。
COPY start.sh /app/start.sh
COPY deploy/ /app/deploy/
RUN chmod +x /app/artex /app/start.sh /app/deploy/egress-lockdown.sh
COPY skills/ /app/skills/
# data/（SQLite + jwt.key）持久化点
USER root
STOPSIGNAL SIGTERM
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
