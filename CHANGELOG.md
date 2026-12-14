# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 的结构，
版本号使用 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added

- **单二进制**：新增 `cmd/autopeer`（`serve` / `agent` / `version`），
  `cmd/control` 与 `cmd/agent` 变为薄壳；单个产物同时包含控制面与 agent。
- **首次启动引导**：`/setup` 向导创建首个管理员；`-bootstrap-admin user:password`
  用于非交互初始化；未初始化时全站重定向到向导（API、健康检查与演示登录除外）。
- **账户全生命周期**：本地注册/登录/改密，会话列表与吊销，停用与删除；
  PBKDF2-SHA256 口令哈希；会话与 API 令牌只存摘要；Kioubit 登录保留并按 ASN
  自动绑定账户，可设置本地密码后脱离 Kioubit。
- **API 令牌**：`/account` 与 `POST /api/v1/me/tokens` 创建，Bearer 鉴权。
- **管理后台**：用户管理、节点审批、节点与 token、系统设置、审计；会话鉴权，
  保留 `-api-token` Basic 兼容入口。
- **系统设置**：站点名、公开域名、开放注册、会话时长、公告；存 SQLite，即时生效。
- **审计日志**：登录、注册、改密、会话吊销、用户增删改、设置变更、节点审批、
  token 轮换、对端增删，带操作者、来源 IP 与详情。
- **API 契约**：统一错误码 `{"error":{"code","message"}}`、`limit/offset/meta`
  分页、`Idempotency-Key` 幂等、请求 ID；新增账户、令牌、用户管理、设置、
  审计、统计端点；文档见 `docs/api.md`。
- **测试**：账户生命周期、权限边界、API 错误码/分页/幂等、管理流程、完整 Web
  流程（初始化 → 注册 → 节点申请 → 审批 → 建对端 → 改设置）。
- **交付**：`scripts/quickstart.sh`、`deploy/compose/docker-compose.quick.yml`、
  `deploy/docker/autopeer.Dockerfile`；README 重写为「从零到可用」。

### Added（账户安全）

- **邮箱验证**：注册自动签发一次性令牌（只存摘要、24 小时有效），
  `POST /api/v1/auth/verify-email`、`POST /api/v1/auth/resend-verification`（60 秒
  冷却）与 `/verify-email` 页面；系统设置新增「未验证邮箱不能提交节点申请」，开启后
  注册必须填写邮箱，管理员可标记已验证。
- **可替换邮件发送器**：`internal/mail` 定义 `Sender` 接口，默认 `LogSender` 把
  验证邮件写入服务日志；接入 SMTP 无需改动业务代码。
- **TOTP 二次验证**：绑定返回密钥、`otpauth://` 链接、文本与 PNG 二维码；启用时
  一次性返回 10 个恢复码（只存摘要、单次使用）；登录增加密码 + 动态码/恢复码两步，
  挑战 5 分钟一次性；支持关闭、重新生成恢复码，管理员可强制重置。
- **自助删除账户**：密码 +（启用时）动态码确认，同一事务内吊销会话、删除 API 令牌
  与恢复码，最后一个可用管理员禁止删除，全程审计。
- **管理后台**：用户列表显示邮箱验证/2FA 状态，新增「重置 2FA」「标记邮箱已验证」。
- **API**：以上能力的完整端点、`/api/auth/*` 短别名、`rate_limited` 错误码；
  `docs/api.md` 增补两步验证登录与账户安全示例。
- **测试**：TOTP RFC 6238 向量、邮箱令牌生命周期、恢复码、登录挑战、删除清理、
  Web 两步登录与 API 全流程。

### Changed

- 会话表改为按账户存储并记录来源 IP/客户端/最近活动；升级后需重新登录一次。
- 顶栏改为 56px、卡片 8px 圆角、补充状态色与焦点环变量，贴合 `--ds-*` 规范。
- 管理页从静态 token 单页改为多页控制台。

## [0.1.0] - 2026-12-15

首个可运行版本：控制面 + agent 两进程的 dn42 自动对等系统。详细范围、验证记录与
已知限制见 [docs/release-notes/v0.1.0.md](docs/release-notes/v0.1.0.md)。

### Added

- **控制面 `control`**
  - SQLite 持久化（纯 Go 驱动 `modernc.org/sqlite`），节点/对端/任务/会话模型。
  - 每节点单调递增 revision，任务队列支持 latest-wins、退避、死信与租约回收。
  - agent API：长轮询领取 work、结果/漂移/崩溃 journal 回报、token 鉴权。
  - 管理 API `/api/v1`（Bearer token）：节点创建/查询、对端增删、节点申请审批、
    token 轮换、手动 reconcile、死信查询。
  - registry feed：git 快照为主、whois 兜底，定期刷新，暴露就绪与快照年龄。
  - ROA 交叉校验、as-set 展开、对端可用性判定（缺 `aut-num` 时跳过单个对端）。
  - 用户门户 `/portal` 与 Kioubit ASN 登录 `/login`；管理页 `/admin`（Basic auth）。
  - Prometheus 文本指标 `/metrics`，零外部依赖；`/healthz` 健康检查。
  - 可选 TLS 与 mTLS；会话/挑战定期清理。
- **agent**
  - 长轮询 work，带 revision、deadline、幂等 work id。
  - 六段式 apply：precheck / stage / commit / activate / verify / rollback。
  - 崩溃 journal 恢复；托管文件头部标记，只改写自己管理的文件。
  - 漂移检测与回报；命令超时；私钥缺失或格式错误时启动失败。
- **期望态与渲染**
  - 声明式 desired state 编译（节点 + 对端 + registry 事实）。
  - WireGuard 配置渲染；BIRD `node.conf` / `policy.conf` / 对端配置渲染。
  - 导入/导出过滤，拒绝 dn42 空间外、过长前缀与 ROA invalid 路由。
- **运维工具**
  - `dn42ctl`：`version`、`facts dump`。
  - `scripts/backup.sh` / `restore.sh`：在线快照、完整性检查、恢复保护。
  - `scripts/release.sh`：linux/amd64 + linux/arm64 静态产物、gzip 与 `SHA256SUMS`。
  - `scripts/demo.sh`：本地端到端演示（临时 registry/ROA、stub 命令）。
  - `scripts/drill.sh`：备份 → 恢复 → 对账演练。
  - `scripts/bird-check.sh`：用真实 BIRD 解析配置样例。
- **部署与 CI**
  - systemd 单元（control/agent）与环境文件样例。
  - Dockerfile 与 docker compose 样例（未在 v0.1.0 实际验证）。
  - GitHub Actions：build/test、golangci-lint v2.1.6、BIRD 解析检查。

### Security

- 管理 API 使用独立 Bearer token；节点 token 可轮换，轮换后旧 token 立即失效。
- 支持 mTLS；纯 HTTP 控制通道需显式开启，仅用于本地演示。
- 生产环境禁止 `-demo-asn`、`-cookie-insecure` 与 `allow_plaintext_control`。
- 仓库不包含私钥、证书、数据库或构建产物；相关路径已加入 `.gitignore`。

### Known limitations

- 未验证 systemd 单元的实际启停、Docker/compose 镜像构建与运行。
- 未验证真实 WireGuard 隧道与 BGP 会话建立（测试使用 stub 命令与 BIRD 解析）。
- arm64 产物仅交叉编译，未在 arm64 主机上运行。
- SQLite 单写者，多控制面副本需要迁移到 PostgreSQL。
- 数据面只有 WireGuard；对端由门户/管理 API 产生，registry 只用于校验与 as-set 展开。

[Unreleased]: https://github.com/rock339/autopeer/compare/release/v0.1.0...HEAD
[0.1.0]: docs/release-notes/v0.1.0.md
