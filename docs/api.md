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
| POST | `/api/v1/auth/register` | 注册账户；受 `registration_open` 控制 |
| POST | `/api/v1/auth/login` | 账户登录，返回用户与会话令牌 |

注册请求：

```json
{"username": "alice", "email": "alice@example.net", "password": "至少 10 位", "asn": 4242420090}
```

`username` 会被规范化为小写，3–32 位，允许 `a-z 0-9 _ . -`，首字符为字母或数字。
`asn` 可省略；一个 ASN 只能绑定一个账户。

### 5.2 当前账户

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/v1/auth/logout` | 吊销当前 Cookie 会话 |
| GET | `/api/v1/me` | 当前账户资料 |
| POST | `/api/v1/me/password` | 修改密码，吊销其他会话 |
| GET | `/api/v1/me/sessions` | 活跃会话列表（含 `current` 标记） |
| DELETE | `/api/v1/me/sessions/{sessionID}` | 吊销一个会话（含当前） |
| GET | `/api/v1/me/tokens` | API 令牌列表（不含明文） |
| POST | `/api/v1/me/tokens` | 创建 API 令牌，明文只返回一次 |
| DELETE | `/api/v1/me/tokens/{tokenID}` | 删除 API 令牌 |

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
  "session_ttl_hours": 12,
  "announcement": ""
}
```

约束：站点名 1–64 字符；公开域名可空，非空时必须是带点的合法主机名；会话时长
1–720 小时；公告最多 2000 字符。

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
