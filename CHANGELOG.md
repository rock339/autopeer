# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 的结构，
版本号使用 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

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
