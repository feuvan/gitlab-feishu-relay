# GitLab Feishu Relay

一个零第三方依赖的单文件 Go Webhook 中转服务，基于 Go 1.27 `encoding/json/v2`，将 GitLab 项目与群组事件转换为清晰的飞书消息卡片。支持 `relay.json` 多路由配置、`SIGHUP` 热加载、GitLab Signing Token（Standard Webhooks HMAC-SHA256）校验与旧版 `X-Gitlab-Token` 兼容、飞书签名、重试、按路由隔离去重、健康检查与调试日志。

A dependency-free, single-file Go webhook relay built with Go 1.27 `encoding/json/v2` that turns GitLab project and group events into readable Feishu cards. Supports multi-route `relay.json` configuration, `SIGHUP` hot reload, GitLab Standard Webhooks signing token verification (with legacy `X-Gitlab-Token` compatibility), Feishu signing, retries, per-route deduplication, health checks, and debug logs.

社区交流 / Community: [LINUX DO](https://linux.do/t/topic/2686329)

## Features

- 独立解析 GitLab 19.1 各类 Webhook Payload，避免不同事件的同名字段类型冲突。
- 为 Push、Merge Request、Pipeline、Job、Note、Deployment 等事件生成专属飞书卡片。
- 支持项目与群组 Webhook，包括 Issue、Wiki、Release、Milestone、Token 到期和漏洞事件。
- 支持多路由分发（`/webhooks/gitlab/{route}` 与默认路由 `/webhooks/gitlab`），单进程服务多个飞书群。
- 支持 `SIGHUP` 热加载 `relay.json`（校验失败时保留原有配置不中断服务）。
- 支持飞书 HMAC-SHA256 签名，以及按路由可选配置的 GitLab Signing Token（Standard Webhooks HMAC-SHA256 + ±5 分钟防重放窗口）与旧版 `X-Gitlab-Token` 兼容。
- 提供有限重试、按路由隔离的事件 UUID 内存去重、请求体限制和优雅退出。
- 仅使用 Go 标准库（`encoding/json/v2` 与 `http.ServeMux`），全部服务代码位于一个 `main.go` 文件中。

## Requirements

- Go 1.27 或更高版本（使用标准库 `encoding/json/v2` 与 `http.ServeMux` 路径参数）。
- 一个或多个飞书群自定义机器人 Webhook。
- 一个或多个可配置 Webhook 的 GitLab 项目或群组。

## Build

```bash
go build -trimpath -o gitlab-feishu-relay main.go
```

## Configuration (`relay.json`)

服务完全通过 JSON 配置文件运行（不再读取环境变量）。不指定 `-config` 时，默认读取**二进制文件同目录**下的 `relay.json`。配置解析启用 `RejectUnknownMembers`，任何未知字段或非法值都会在启动/校验/热加载时被拒绝。

示例 `relay.json`：

```json
{
  "addr": ":8080",
  "max_commits": 5,
  "retries": 2,
  "debug": false,
  "routes": {
    "default": {
      "feishu_webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/xxx",
      "feishu_secret": "replace-with-the-feishu-signing-secret",
      "gitlab_signing_token": "whsec_replace_with_base64_signing_token"
    },
    "backend": {
      "feishu_webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/yyy",
      "feishu_secret": "replace-with-another-signing-secret",
      "gitlab_signing_token": "whsec_replace_with_another_signing_token",
      "max_commits": 10,
      "retries": 3
    }
  }
}
```

### Top-level Fields

| Field | Required | Default | Description |
| --- | --- | --- | --- |
| `addr` | No | `":8080"` | HTTP 监听地址，例如 `127.0.0.1:9000`。修改后需重启进程生效。 |
| `max_commits` | No | `5` | 全局默认 Push 卡片展示的最大提交数，范围 0–20。 |
| `retries` | No | `2` | 全局默认飞书投递失败重试次数，范围 0–5。 |
| `debug` | No | `false` | 为 `true` 时记录 400 请求正文和解析错误；支持 `SIGHUP` 热切换。 |
| `routes` | Yes | — | 路由映射表，至少定义一个路由。路由名允许 1–64 个 `[A-Za-z0-9._-]` 字符（不能为 `.` 或 `..`）。 |

### Route Fields (`routes.<name>`)

| Field | Required | Default | Description |
| --- | --- | --- | --- |
| `feishu_webhook` | Yes | — | 飞书自定义机器人的 Webhook 地址（`http://` 或 `https://`）。 |
| `feishu_secret` | No | `""` | 飞书机器人签名密钥；设置后自动附加时间戳和签名。 |
| `gitlab_signing_token` | No | `""` | **推荐**。GitLab Signing Token（`whsec_<base64>`），按 Standard Webhooks 规范校验 `webhook-id`、`webhook-timestamp`（±5 分钟）和 `webhook-signature`（HMAC-SHA256）。 |
| `gitlab_token` | No | `""` | 兼容旧版 GitLab Secret Token（校验 `X-Gitlab-Token`）。若同时配置了 `gitlab_signing_token` 与 `gitlab_token`，请求含 `webhook-signature` 时按签名校验，否则回退校验 `X-Gitlab-Token`，便于零停机迁移。 |
| `max_commits` | No | 继承顶层 | 覆盖当前路由的最大提交展示数，范围 0–20。 |
| `retries` | No | 继承顶层 | 覆盖当前路由的重试次数，范围 0–5。 |

`debug` 会记录无效请求的正文，可能包含项目内部信息，仅建议在排障期间短暂启用。它不会记录请求头或 GitLab Token。

## Run & CLI Flags

| Flag | Description |
| --- | --- |
| `-config <path>` | 指定配置文件路径；省略时默认读取二进制同目录的 `relay.json`。 |
| `-check` | 校验配置文件格式与字段后退出（不启动监听）。 |
| `-self-test` | 运行内置事件解析、卡片生成、路由分发与热加载自测后退出。 |

运行示例：

```bash
# 读取同目录下的 relay.json
./gitlab-feishu-relay

# 指定配置文件路径
./gitlab-feishu-relay -config /etc/gitlab-feishu-relay/relay.json

# 校验配置
./gitlab-feishu-relay -check -config /etc/gitlab-feishu-relay/relay.json
```

### Hot Reload (`SIGHUP`)

向运行中的进程发送 `SIGHUP` 信号即可无停机重载 `routes`、`max_commits`、`retries` 与 `debug`：

```bash
kill -HUP <pid>
# 或使用 systemd
sudo systemctl reload gitlab-feishu-relay
```

- 新配置通过全部校验后原子替换，正在处理中的请求不受影响。
- 若新配置存在语法错误、未知字段或非法值，服务会记录错误日志并**保持原配置继续运行**。
- 修改 `addr` 不会重新绑定端口，需要重启服务生效。

## Systemd Deployment

示例单元文件 `/etc/systemd/system/gitlab-feishu-relay.service`：

```ini
[Unit]
Description=GitLab to Feishu Webhook Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=relay
Group=relay
ExecStartPre=/usr/local/bin/gitlab-feishu-relay -check -config /etc/gitlab-feishu-relay/relay.json
ExecStart=/usr/local/bin/gitlab-feishu-relay -config /etc/gitlab-feishu-relay/relay.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

建议将配置文件权限设为仅运行用户可读：

```bash
sudo chmod 600 /etc/gitlab-feishu-relay/relay.json
sudo systemctl daemon-reload
sudo systemctl enable --now gitlab-feishu-relay
```

## GitLab Setup

在项目或群组的 Webhook 设置中填写：

```text
URL (默认路由): http(s)://relay.example.com/webhooks/gitlab
URL (命名路由): http(s)://relay.example.com/webhooks/gitlab/<route>
Signing token (推荐): 与对应路由的 gitlab_signing_token 相同；未使用时留空
Secret token (旧版兼容): 与对应路由的 gitlab_token 相同；未使用时留空
Custom webhook template: 留空
```

按需启用事件，然后使用 GitLab 的 Test 功能验证投递。中转服务需要接收 GitLab 原始完整 Payload，因此不要配置 Custom webhook template。

## Feishu Setup

1. 在目标飞书群中添加自定义机器人。
2. 将机器人 Webhook 地址填入对应路由的 `feishu_webhook`。
3. 如果机器人启用了签名校验，将签名密钥填入 `feishu_secret`。
4. 如果启用了关键词校验，建议添加 `GitLab` 关键词。

飞书自定义机器人限制单次请求体不超过 20 KB。服务会限制提交展示数量，并在内置测试中检查卡片大小。

## Endpoints

| Method | Path | Success response | Purpose |
| --- | --- | --- | --- |
| `POST` | `/webhooks/gitlab` | `204 No Content` | 分发至 `default` 路由（未定义时返回 `404`）。 |
| `POST` | `/webhooks/gitlab/{route}` | `204 No Content` | 分发至指定命名路由（未定义时返回 `404`）。 |
| `GET` | `/healthz` | `204 No Content` | 健康检查。 |

## Supported Events

- Push and tag push
- Issues and work items
- Comments/notes on commits, merge requests, issues, and snippets
- Merge requests
- Wiki pages
- Pipelines and jobs
- Deployments
- Feature flags
- Releases and milestones
- Emoji awards
- Project/group access token and deploy token expiry
- Vulnerabilities
- Group member, project, and subgroup lifecycle events

事件会先根据 `object_kind`、`event_name` 和 `event_type` 识别，再使用对应的独立结构二次解析。卡片会根据动作、状态或严重等级选择颜色，并提供相关 GitLab 页面链接。

## Self-test

```bash
go run main.go -self-test
```

静态检查与编译：

```bash
gofmt -w main.go
go vet main.go
go build -trimpath -o gitlab-feishu-relay main.go
```

## Security

- 推荐为每个路由同时配置 `gitlab_signing_token`（优于旧版明文 `gitlab_token`）和 `feishu_secret`。
- 未配置任何 GitLab 鉴权令牌时，应通过内网、防火墙、IP 白名单、mTLS 或反向代理保护入口。
- 将 `relay.json` 权限限制为 `0600`，不要把飞书 Webhook、签名密钥或 GitLab Token 提交到代码仓库。
- 内存去重按路由隔离，但不跨进程或重启持久化；多实例部署需要外部共享存储才能实现全局去重。

## License

MIT License. See [`LICENSE`](LICENSE).
