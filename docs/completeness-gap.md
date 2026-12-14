# 完整性缺口清单（v0.1.0 → 可独立安装产品）

对照基准：本次任务的六条底线。判定口径：

- **有**：功能存在且可用，有测试或脚本覆盖。
- **半**：有相关实现，但缺少关键环节（例如只有单一静态 token、只有 ASN 会话）。
- **无**：没有实现。

结论：控制面/agent 的数据面已经完整（期望态编译、六段式 apply、registry/ROA、
队列与死信），缺的是**产品化外壳**：身份、账户生命周期、管理后台、API 契约与交付路径。

## 1. 单二进制 + SQLite 开箱启动，首次启动引导管理员

| 子项 | 现状 | 证据 |
| --- | --- | --- |
| SQLite 内嵌 | 有 | `go.mod` 使用 `modernc.org/sqlite`（纯 Go）；`internal/control/store/store.go:101-112` |
| 单二进制 | 无 | 三个入口：`cmd/control/main.go:33`、`cmd/agent/main.go:26`、`cmd/dn42ctl/main.go` |
| 开箱启动 | 半 | 不传 `-api-token` 就没有 `/api/v1` 与 `/admin`（`cmd/control/main.go:230-246`）；用户登录必须 `-kioubit-key` 或 `-demo-asn`（`cmd/control/main.go:168-181, 249-251`） |
| 首次启动引导管理员 | 无 | `/admin` 是 Basic auth + 静态 token（`internal/control/portal/admin.go:188-196`），没有 `/setup` |

## 2. 账户全生命周期

| 子项 | 现状 | 证据 |
| --- | --- | --- |
| 注册 | 无 | 无路由、无 users 表 |
| 登录 | 半 | 只有 Kioubit 粘贴式签名登录与 demo ASN（`internal/control/portal/user.go:116-167`） |
| 改密 | 无 | — |
| 会话列表与吊销 | 半 | `sessions` 只有 `token/asn/created/expires`（`internal/control/store/schema.go:69-75`）；仅登出时删除当前会话（`user.go:169-175`） |
| 停用与删除 | 无 | 无用户记录的概念 |
| 保留 Kioubit 登录 | 有 | `internal/auth/kioubit/kioubit.go`，ECDSA + 域名 + 回放窗口 |
| 脱离 Kioubit 独立使用 | 无 | 无本地口令体系 |

## 3. 管理后台

| 子项 | 现状 | 证据 |
| --- | --- | --- |
| 用户管理 | 无 | `adminBody` 只有节点申请与 token 轮换（`admin.go:198-258`） |
| 节点审批 | 有 | `admin.go:41-48`、`api.go:182-197` |
| 系统设置 | 无 | 所有配置只能靠进程参数，落库无入口 |
| 审计 | 无 | 无 audit 表，登录/审批/下发均无操作留痕 |
| `--ds-*` 规范 | 半 | 变量已齐（`pages.go:52-111`），但卡片圆角用 `--ds-radius-4`（规范 1.5.1 要求 8px）、顶栏 64px（规范 2.5 要求 56px）、无状态色变量、无焦点环、无导航 |

## 4. API

| 子项 | 现状 | 证据 |
| --- | --- | --- |
| 鉴权 | 半 | 单一静态 `-api-token`（`api.go:52-63`），无用户身份、无角色边界 |
| 统一错误码 | 无 | 只有 `{"error": "字符串"}`（`api.go:340-342`） |
| 分页 | 无 | 列表全量返回（`api.go:97-104`） |
| 幂等 | 无 | POST 重放会重复写入/重复下发 |
| API 文档 | 无 | README 只有 curl 片段 |
| 账户/设置/审计端点 | 无 | `api.go:36-50` 仅节点、对端、审批 |

## 5. 测试

| 子项 | 现状 | 证据 |
| --- | --- | --- |
| 后端 httptest 主端点 | 有 | `api_test.go`、`admin_test.go`、`user_test.go`、`store_test.go` |
| 权限边界 | 半 | 只验证 token 有无（`api_test.go:60-75`），无角色/归属边界 |
| Web 端流程测试 | 半 | 登录 + 建对端（`user_test.go:193-254`），无注册/改密/管理流程 |
| 新功能测试 | 无 | — |

## 6. 一键启动与文档

| 子项 | 现状 | 证据 |
| --- | --- | --- |
| compose | 半 | 强制 `ADMIN_TOKEN`、TLS 证书、registry 镜像（`deploy/compose/docker-compose.yml:14-30`），不是开箱路径 |
| 一键脚本 | 无 | `scripts/` 只有 demo/drill/release/backup/restore |
| README 从零到可用 | 半 | 内容是 agent 生产部署手册（`README.md:19-311`），缺账户、后台、API、最少步骤 |

## 本次实现映射

| 缺口 | 本次落点 |
| --- | --- |
| 单二进制 | 新增 `cmd/autopeer`（`serve`/`agent`/`version`），`cmd/control`、`cmd/agent` 变薄壳；逻辑下沉到 `internal/cli` |
| 引导管理员 | `/setup` 向导 + `-bootstrap-admin user:pass`（无用户时生效）；全站 gate 重定向到 `/setup` |
| 账户体系 | `users`/`sessions`/`api_tokens` 表；PBKDF2-SHA256 口令；注册、登录、改密、会话列表/吊销、停用、删除；Kioubit 登录自动映射/创建账户 |
| 管理后台 | `/admin` 概览、用户、节点申请、节点、设置、审计；会话鉴权（管理员）与 Basic token 兼容 |
| 系统设置 | `settings` 表：站点名、公开域名、是否开放注册、会话时长、公告 |
| 审计 | `audit_log` 表 + 管理页 + API 查询；覆盖登录、注册、改密、会话吊销、用户增删改、设置、审批、对端变更 |
| API 契约 | `{"error":{"code","message"}}` 统一错误；`limit/offset/meta` 分页；`Idempotency-Key` 幂等；Bearer（静态 token / API token）与 Cookie 双通道；`docs/api.md` |
| 测试 | 新增账户、权限、分页、幂等、管理流程、完整 Web 流程用例 |
| 交付 | `scripts/quickstart.sh`、`deploy/compose/docker-compose.quick.yml`、README 重写为「从零到可用」 |

## 明确不在本次范围

- 邮件发送与邮箱验证（注册不校验邮箱，只保留字段）。
- 多因素认证、OAuth/OIDC 登录。
- 用户自助删除（管理员删除；避免误删导致 peer 归属丢失）。
- 多副本控制面（SQLite 单写者边界不变）。
- 浏览器端前端框架与构建链（页面仍为服务端渲染，内联 CSS，保持单二进制）。
