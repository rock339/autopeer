# API 参考

控制面把浏览器界面和机器接口分开：

- 浏览器页面：`/`、`/login`、`/register`、`/portal`、`/account`、`/admin`
- 机器接口：`/api/v1`（本文档）
- 路由器 agent：`/api/agent/v1`（协议 v1，见 `internal/protocol`）

所有 `/api/v1` 请求与响应均为 JSON（`Content-Type: application/json`），字符集 UTF-8。
每个响应都带 `X-Request-Id`；出错时该值同时出现在响应体里，便于对日志。

## 1. 鉴权

三种凭据等价：

| 凭据 | 用法 | 适用 |
| --- | --- | --- |
| 会话 Cookie | 浏览器登录后自动携带 `dn42_session` | 控制台页面 |
| 会话令牌 | `Authorization: Bearer <token>` | 脚本；令牌来自 `/api/v1/auth/login` |
| API 令牌 | `Authorization: Bearer dn42_xxx` | 长期脚本；在 `/account` 或 `/api/v1/me/tokens` 创建 |
| 静态令牌 | `Authorization: Bearer <启动参数 -api-token>` | 兼容旧脚本；等同管理员，但不绑定账户 |

- 会话令牌默认 12 小时有效，时长由系统设置的 `session_ttl_hours` 决定。
- API 令牌只在创建时返回一次明文，服务端仅保存 SHA-256 摘要。
- 停用账户会立即吊销其全部会话与令牌。

```sh
# 用账户登录，拿到会话令牌
curl -sS -X POST https://peer.example.net/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"correct horse battery staple"}'
```

```json
{
  "user": {"id": "…", "username": "alice", "role": "user", "status": "active", "asn": 4242420090},
  "session": {"token": "…", "id": "…", "expires_at": "2026-12-15T10:00:00Z"}
}
```

## 2. 统一错误

```json
{
  "error": {"code": "invalid_argument", "message": "portal: invalid input: limit must be between 1 and 200"},
  "request_id": "53df6de55ac6a1b5"
}
```

客户端应以 `error.code` 分支，`message` 只用于展示与排查。

| HTTP | code | 含义 |
| --- | --- | --- |
| 400 | `invalid_argument` | 参数、JSON 或业务校验失败 |
| 401 | `unauthorized` | 没有可用凭据 |
| 401 | `invalid_credentials` | 用户名或密码错误（停用账户同样返回它） |
| 403 | `forbidden` | 凭据有效但权限不足（非管理员、跨 ASN） |
| 404 | `not_found` | 对象不存在 |
| 409 | `conflict` | 唯一约束冲突、节点已停用、状态不允许 |
| 409 | `last_admin` | 会删除/停用最后一个可用管理员 |
| 409 | `idempotency_conflict` | 同一 `Idempotency-Key` 用于了不同请求 |
| 413 | `payload_too_large` | 请求体超过 1 MiB |
| 415 | `unsupported_media_type` | 请求体不是 `application/json` |
| 429 | `rate_limited` | 验证邮件发送过于频繁（60 秒冷却） |
| 503 | `unavailable` | registry 事实未就绪，暂不能变更对端 |
| 500 | `internal` | 服务端错误，请携带 `request_id` 反馈 |

## 3. 分页

所有列表端点接受：

| 参数 | 默认 | 约束 |
| --- | --- | --- |
| `limit` | 50 | 1–200 |
| `offset` | 0 | ≥ 0 |

响应在原有数组字段旁附带 `meta`：

```json
{
  "users": [ … ],
  "meta": {"limit": 50, "offset": 0, "total": 137, "has_more": true}
}
```

## 4. 幂等

对 `POST`/`PUT`/`PATCH`/`DELETE` 带 `Idempotency-Key` 的请求：

1. 首次请求正常执行，响应按凭据 + key 存储 24 小时。
2. 相同 key、相同方法/路径/请求体的重放，直接返回首次响应，并带
   `Idempotency-Replayed: true`。
3. 相同 key、不同请求体 → `409 idempotency_conflict`。
4. key 允许 1–128 个字符：`A-Z a-z 0-9 . _ : -`。
5. 5xx 响应不缓存，可安全重试。

```sh
curl -sS -X POST https://peer.example.net/api/v1/peers \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: peer-4242420091-sin1" \
  -H 'Content-Type: application/json' \
  -d @peer.json
```

## 5. 端点

### 5.1 实例与认证（无需凭据）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/v1/meta` | 站点名、公开域名、是否开放注册、会话时长、分页上限 |
| POST | `/api/v1/auth/register` | 注册账户；受 `registration_open` 控制；有邮箱时自动发送验证邮件 |
| POST | `/api/v1/auth/login` | 账户登录；若已启用 2FA 则返回挑战而不是会话 |
| POST | `/api/v1/auth/login/totp` | 提交 2FA 挑战 + 动态码/恢复码，换取会话 |
| POST | `/api/v1/auth/verify-email` | 用邮件里的 token 完成邮箱验证 |
| POST | `/api/v1/auth/resend-verification` | 按邮箱重发验证邮件，始终返回 202 |

`/api/auth/verify-email` 与 `/api/auth/resend-verification` 是省略版本段（`v1`）的别名，
行为完全一致。

注册请求：

```json
{"username": "alice", "email": "alice@example.net", "password": "至少 10 位", "asn": 4242420090}
```

当系统设置 `require_verified_email` 为真时，注册必须填写邮箱。响应中的
`email_verification_sent` 表示验证邮件是否已交给 Sender（默认 Sender 写日志）。

验证邮箱：

```sh
curl -sS -X POST https://peer.example.net/api/v1/auth/verify-email \
  -H 'Content-Type: application/json' \
  -d '{"token":"邮件里的 token"}'
```

### 5.1.1 两步验证登录

密码正确且账户已启用 2FA 时，`/auth/login` 返回：

```json
{"totp_required": true, "challenge": "…", "expires_in_seconds": 300}
```

随后用动态码或恢复码完成登录：

```sh
curl -sS -X POST https://peer.example.net/api/v1/auth/login/totp \
  -H 'Content-Type: application/json' \
  -d '{"challenge":"…","code":"123456"}'
```

成功后返回与普通登录相同的 `{"user":…,"session":…}`。挑战 5 分钟有效、一次性；
验证码错误即作废，需要重新提交密码。

`username` 会被规范化为小写，3–32 位，允许 `a-z 0-9 _ . -`，首字符为字母或数字。
`asn` 可省略；一个 ASN 只能绑定一个账户。

### 5.2 当前账户

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/v1/auth/logout` | 吊销当前 Cookie 会话 |
| GET | `/api/v1/me` | 当前账户资料（含 `email_verified_at`、`totp_enabled_at`） |
| POST | `/api/v1/me/password` | 修改密码，吊销其他会话 |
| GET | `/api/v1/me/sessions` | 活跃会话列表（含 `current` 标记） |
| DELETE | `/api/v1/me/sessions/{sessionID}` | 吊销一个会话（含当前） |
| GET | `/api/v1/me/tokens` | API 令牌列表（不含明文） |
| POST | `/api/v1/me/tokens` | 创建 API 令牌，明文只返回一次 |
| DELETE | `/api/v1/me/tokens/{tokenID}` | 删除 API 令牌 |
| POST | `/api/v1/me/email/verification` | 重发验证邮件；冷却期内返回 429 |
| POST | `/api/v1/me/totp/start` | 生成 TOTP 密钥，返回 otpauth URI、文本二维码与 PNG |
| POST | `/api/v1/me/totp/enable` | 提交动态码完成绑定，返回一次性恢复码 |
| POST | `/api/v1/me/totp/disable` | 关闭 2FA，需密码或动态码 |
| POST | `/api/v1/me/totp/recovery-codes` | 重新生成恢复码，需密码或动态码 |
| POST | `/api/v1/me/delete` | 自助删除账户，需密码（和已启用时的动态码） |

创建令牌：

```json
{"name": "ci-deploy", "expires_in_days": 90}
```

响应：

```json
{"token": {"id": "…", "name": "ci-deploy", "prefix": "dn42_ab12", …}, "plaintext": "dn42_…"}
```

`expires_in_days` 省略或为 0 表示不过期，上限 3650 天。静态 `-api-token` 不绑定账户，
不能创建或管理账户级令牌。

### 5.3 节点与对端

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/v1/nodes` | 任意登录 | 节点列表（分页） |
| POST | `/api/v1/nodes` | 管理员 | 创建节点，`token` 由调用方生成 |
| GET | `/api/v1/nodes/{nodeID}/peers` | 任意登录 | 对端列表；非管理员只见自己 ASN 的对端 |
| POST | `/api/v1/nodes/{nodeID}/reconcile` | 管理员 | 重新编译并下发该节点 |
| POST | `/api/v1/nodes/{nodeID}/rotate-token` | 管理员 | 轮换 agent token，旧 token 立即失效 |
| GET | `/api/v1/nodes/{nodeID}/dead` | 管理员 | 死信任务与最后一次上报 |
| POST | `/api/v1/peers` | 本人 ASN / 管理员 | 创建对端并立即下发 |
| DELETE | `/api/v1/peers/{peerID}` | 本人 ASN / 管理员 | 删除对端并立即下发 |

创建对端：

```json
{
  "node_id": "sin1",
  "asn": 4242420090,
  "public_key": "<44 字符 WireGuard 公钥>",
  "endpoint": "198.51.100.10:51820",
  "peer_address": "fe80::90",
  "mtu": 1420,
  "enable_ipv4": true,
  "enable_ipv6": true,
  "extended_next_hop": true,
  "as_set": "AS-EXAMPLE",
  "description": "first peer"
}
```

响应里的 `dispatch.problems` 列出被跳过的对端及原因。

### 5.4 节点申请（管理员）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/v1/node-requests?status=pending` | 申请列表（分页） |
| POST | `/api/v1/node-requests/{requestID}/approve` | 批准并返回一次性 agent token |
| POST | `/api/v1/node-requests/{requestID}/reject` | 拒绝 |

批准响应：

```json
{"node": { … }, "token": "一次性 token"}
```

重复批准返回 `409 conflict`。

### 5.5 管理（管理员）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/v1/admin/stats` | 用户、会话、节点、对端、待审批、死信、审计计数 |
| GET | `/api/v1/admin/users?q=&role=&status=` | 账户列表（分页） |
| POST | `/api/v1/admin/users` | 创建账户；可指定 `role` 与 `asn` |
| GET | `/api/v1/admin/users/{userID}` | 账户详情 |
| PATCH | `/api/v1/admin/users/{userID}` | 修改 `role`/`status`/`email`/`asn`（只传要改的字段） |
| DELETE | `/api/v1/admin/users/{userID}` | 删除账户，级联删除其会话与令牌 |
| GET | `/api/v1/admin/users/{userID}/sessions` | 该账户的活跃会话 |
| POST | `/api/v1/admin/users/{userID}/password` | 重置密码，吊销其全部会话 |
| POST | `/api/v1/admin/users/{userID}/2fa/reset` | 强制重置该账户的 2FA（并作废恢复码） |
| POST | `/api/v1/admin/users/{userID}/email/verify` | 管理员标记邮箱已验证（邮件不可达时的逃生口） |
| GET | `/api/v1/admin/settings` | 系统设置 |
| PUT | `/api/v1/admin/settings` | 覆盖系统设置 |
| GET | `/api/v1/admin/audit?action=&actor=` | 审计日志（分页） |

`PATCH` 示例：

```json
{"status": "disabled"}
```

系统设置对象：

```json
{
  "site_name": "dn42 Autopeer",
  "public_domain": "peer.example.net",
  "registration_open": true,
  "require_verified_email": false,
  "session_ttl_hours": 12,
  "announcement": ""
}
```

约束：站点名 1–64 字符；公开域名可空，非空时必须是带点的合法主机名；会话时长
1–720 小时；公告最多 2000 字符。`require_verified_email` 为真时，未验证邮箱的账户
不能提交节点申请，且注册必须填写邮箱。

### 5.6 账户安全请求示例

绑定 2FA：

```sh
# 1) 获取密钥（返回 secret / otpauth_uri / qr_text / qr_png）
curl -sS -X POST https://peer.example.net/api/v1/me/totp/start -H "Authorization: Bearer $TOKEN"

# 2) 用认证器当前验证码完成绑定，响应里 recovery_codes 只出现这一次
curl -sS -X POST https://peer.example.net/api/v1/me/totp/enable \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"code":"123456"}'
```

关闭 2FA / 重新生成恢复码（密码或动态码二选一）：

```sh
curl -sS -X POST https://peer.example.net/api/v1/me/totp/disable \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"password":"当前密码"}'
```

自助删除账户：

```sh
curl -sS -X POST https://peer.example.net/api/v1/me/delete \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"password":"当前密码","code":"123456"}'
```

- 账户有密码时必须提供密码；启用了 2FA 时还必须提供动态码或恢复码。
- 两者都没有的账户（例如刚用 Kioubit 登录且未设置密码）会被拒绝，需先在账户页
  设置密码或绑定 2FA。
- 删除会在同一事务里吊销全部会话、删除 API 令牌与恢复码；最后一个可用管理员
  不能删除（`409 last_admin`）。

## 6. 权限矩阵

| 能力 | 普通用户 | 管理员 |
| --- | --- | --- |
| 查看节点列表 | ✅ | ✅ |
| 查看对端 | 仅自己 ASN | 全部 |
| 创建/删除对端 | 仅自己 ASN | 全部 |
| 创建节点 / reconcile / 轮换 token | ❌ | ✅ |
| 审批节点申请 | ❌ | ✅ |
| 用户、设置、审计、统计 | ❌ | ✅ |
| 账户自助（改密、会话、令牌） | ✅ | ✅ |

普通用户必须已绑定 ASN 才能创建对端；未绑定会得到 `403 forbidden`。

## 7. 兼容性

- `/api/v1` 的路径与字段在 0.x 内保持增量变更；新增字段不会破坏旧客户端。
- 旧的 `-api-token` 静态令牌继续可用，行为等同管理员，但无法使用账户级端点。
- 分页 `meta` 是新增字段；旧客户端可忽略。
- 错误体从 `{"error": "字符串"}` 升级为对象。若你需要旧格式，请固定升级前的版本。
