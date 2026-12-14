# dn42 Autopeer

声明式的 dn42 自动对等系统：控制面把 registry 事实（registry/ROA/as-set）与门户里的
对端记录编译成期望态，路由器上的 agent 把期望态落成 WireGuard + BIRD 配置，并持续
对账、失败回滚。

单个二进制、嵌入式 SQLite，开箱即可运行；账户、管理后台与 HTTP API 都内置。

- **控制面**：SQLite 持久化、每节点单调递增 revision、任务队列（latest-wins、退避、
  死信、租约回收）、git 快照 registry + whois 兜底、ROA 交叉校验、as-set 展开。
- **账户**：本地注册/登录/改密、会话列表与吊销、停用与删除；保留 Kioubit ASN 登录，
  且不依赖它也能独立使用。
- **管理后台**：用户管理、节点审批、节点与 token、系统设置、审计日志。
- **API**：统一错误码、分页、`Idempotency-Key` 幂等、会话/API 令牌/静态令牌三种鉴权。
  完整参考见 [docs/api.md](docs/api.md)。
- **agent**：长轮询取任务，六段式 apply（precheck/stage/commit/activate/verify/
  rollback），崩溃日志可恢复，只改写带托管标记的文件。

日常排障见 [runbook.md](docs/runbook.md)，升级/回滚/演练见
[operations-checklist.md](docs/operations-checklist.md)，本次完整性改造的现状对照见
[completeness-gap.md](docs/completeness-gap.md)。

## 1. 快速开始

### 1.1 源码运行（推荐先跑通）

```sh
git clone <this-repo> dn42-autopeer && cd dn42-autopeer
./scripts/quickstart.sh          # 或 make quickstart
```

脚本会构建 `bin/autopeer` 并在 `./data/control.db` 上启动控制面，然后打印
`http://127.0.0.1:8080/`。首次访问会被引导到 `/setup` 创建管理员。

非交互初始化（适合自动化）：

```sh
PORT=9000 ./scripts/quickstart.sh -bootstrap-admin admin:change-me-now
```

`-bootstrap-admin` 只在**还没有任何账户**时生效，之后启动会被忽略并记录一条警告。

### 1.2 Docker Compose

```sh
docker compose -f deploy/compose/docker-compose.quick.yml up --build
# 想跳过向导：BOOTSTRAP_ADMIN=admin:change-me-now docker compose -f ... up -d --build
```

数据在命名卷 `autopeer-data` 中，监听 `127.0.0.1:8080`（需要对外时改 compose 的 ports）。

### 1.3 首次启动

1. 打开 `http://127.0.0.1:8080/`，自动跳转 `/setup`。
2. 填写管理员用户名、密码（至少 10 位）。
3. 创建成功后进入 `/admin`，在「系统设置」里确认站点名、公开域名、是否开放注册、
   会话时长与公告。
4. 把 `http://.../register` 发给用户，或关闭注册后由管理员在「用户」里开账户。

> 没有创建任何账户时，除 `/setup`、`/healthz`、`/metrics`、`/api/v1`、`/api/agent/v1`
> 和演示登录外的请求都会重定向到 `/setup`。

## 2. 账户与权限

| 能力 | 普通用户 | 管理员 |
| --- | --- | --- |
| 注册（可被管理员关闭） | ✅ | — |
| 登录 / 改密 / 查看与吊销自己的会话 | ✅ | ✅ |
| 创建与删除自己 ASN 的对端 | ✅ | ✅（任意 ASN） |
| 提交节点申请 | ✅ | ✅ |
| 用户管理、节点审批、系统设置、审计 | ❌ | ✅ |

### 2.1 本地账户

- 注册：`/register`，用户名 3–32 位（`a-z 0-9 _ . -`，会被转小写），密码至少 10 位。
- ASN 可选，但**创建对端前必须绑定 ASN**；一个 ASN 只能绑定一个账户。
- 账户页 `/account` 可以改密、查看活跃会话（含来源 IP、客户端、最近活动）并吊销
  任意会话；改密会自动吊销其他会话。
- 管理员可以停用、启用、升降级、重置密码、删除账户。停用或删除会立即吊销该账户
  全部会话与 API 令牌。
- 最后一个可用管理员不能被停用、降级或删除（返回 `last_admin`）。

### 2.2 Kioubit 登录

配置 `-kioubit-key` 与 `-domain` 后，登录页保留 Kioubit 入口：粘贴 `params` 与
`signature`，验证通过后按 ASN 自动创建/复用账户。该账户可以在 `/account` 设置本地
密码，之后即可脱离 Kioubit 使用。

### 2.3 邮箱验证

- 注册时填写邮箱会自动签发验证链接（24 小时有效、一次性，库中只存摘要）。
- 邮件走可替换的 `mail.Sender`；默认实现写入服务日志，因此本地部署可以在日志里
  复制/verify-email?token=… 直接验证。接入 SMTP 只需实现同一接口并在启动时注入。
- 账户页可重发（60 秒冷却）；`POST /api/v1/auth/verify-email` 与
  `POST /api/v1/auth/resend-verification` 提供同样的能力。
- 系统设置中的「未验证邮箱的账户不能提交节点申请」默认关闭；开启后注册必须填写
  邮箱，管理员可用「标记邮箱已验证」作为邮件不可达时的逃生口。

### 2.4 两步验证（TOTP）

- 账户页「绑定认证器」返回密钥、`otpauth://` 链接、文本二维码与 PNG 二维码；
  输入当前 6 位验证码后启用，并一次性显示 10 个恢复码（库中只存摘要）。
- 登录分两步：密码通过后返回一次性挑战，再提交动态码或恢复码。挑战 5 分钟有效，
  失败即作废，需要重新输入密码。
- 动态码按 RFC 6238（SHA1 / 6 位 / 30 秒，允许 ±1 步偏差），同一时间步不能重放。
- 关闭 2FA、重新生成恢复码需要密码或动态码；管理员可在用户列表里「重置 2FA」。

### 2.5 删除账户

- 账户页底部提供自助删除：有密码时必须输入密码，启用 2FA 时还必须输入动态码或
  恢复码；两者都没有的账户会提示先设置其中一种。
- 删除在同一事务里吊销全部会话、删除 API 令牌与恢复码，并写入审计；最后一个可用
  管理员不允许删除。

### 2.6 API 令牌

在 `/account` 页面创建，明文只显示一次；也可用 `POST /api/v1/me/tokens`。用于脚本：

```sh
curl -sS https://peer.example.net/api/v1/nodes \
  -H "Authorization: Bearer dn42_xxx"
```

## 3. 管理后台

`/admin` 需要管理员账户（会话登录）。若配置了 `-api-token`，仍可用 HTTP Basic
（任意用户名 + 该 token）作为兼容入口。

- **概览**：用户、活跃会话、待审批、节点、对端、死信计数；待审批列表；最近操作。
- **用户**：搜索/筛选/分页；创建、停用、启用、升降级、重置密码、删除、修改邮箱与
  ASN；重置 2FA、标记邮箱已验证；列表直接显示邮箱验证与 2FA 状态。
- **节点申请**：批准（返回一次性 agent token）或拒绝；按状态筛选。
- **节点**：查看节点与公钥；轮换 agent token。
- **系统设置**：站点名、公开域名、开放注册、未验证邮箱限制、会话时长、登录页公告。
- **审计**：按动作/操作者筛选、分页；覆盖登录、注册、改密、会话吊销、用户增删改、
  设置变更、节点审批、token 轮换、对端增删。

页面样式遵循《前端 UI 与交互开发规范》：只使用 `--ds-*` 设计变量、8px 卡片圆角、
56px 顶栏、44px 命中区域、可见焦点环，无玻璃拟态/装饰渐变/3D。

## 4. 对端与节点

服务器通过 `POST /api/v1/nodes` 创建节点（agent token 由调用方生成）：

```sh
TOKEN=$(head -c 32 /dev/urandom | base64)
curl -fsS -X POST https://peer.example.net/api/v1/nodes \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "id": "sin1",
    "name": "sin1",
    "asn": 4242420000,
    "router_id": "172.20.0.1",
    "wireguard_public_key": "<wg pubkey>",
    "endpoint_host": "router.example.net",
    "local_address": "fe80::1",
    "wireguard_dir": "/etc/wireguard",
    "bird_config_dir": "/etc/bird/dn42",
    "bird_peers_dir": "/etc/bird/dn42/peers",
    "own_prefixes4": ["172.20.90.0/24"],
    "own_prefixes6": ["fd42:90::/48"],
    "token": "'"$TOKEN"'",
    "enabled": true
  }'
```

- `id`/`name` 匹配 `[A-Za-z0-9_-]{1,64}`；`router_id` 是 IPv4；`local_address` 是
  链路本地或 ULA IPv6。
- 返回体只包含节点元数据；`token` 以提交值为准，任何接口都不会再读回 token。
- 也可以走门户：用户在 `/portal` 提交节点申请，管理员在 `/admin` 批准后拿到 token。

对端创建（门户或 API）：

```sh
curl -fsS -X POST https://peer.example.net/api/v1/peers \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -H "Idempotency-Key: peer-4242420091-sin1" \
  -d '{
    "node_id": "sin1",
    "asn": 4242420091,
    "public_key": "<对端 wg 公钥>",
    "endpoint": "198.51.100.10:51820",
    "mtu": 1420,
    "peer_address": "fe80::91",
    "enable_ipv4": true,
    "enable_ipv6": true,
    "extended_next_hop": true,
    "description": "first peer"
  }'
```

响应里的 `dispatch.problems` 列出被跳过的对端及原因（例如 registry 里缺少
`aut-num`）。修好后调用 `POST /api/v1/nodes/sin1/reconcile`。

## 5. 构建、版本与发布

```sh
go build ./... && go test ./...

make build VERSION=0.2.0         # bin/autopeer、bin/control、bin/agent、bin/dn42ctl
./bin/autopeer version
./bin/autopeer serve -db ./control.db
./bin/autopeer agent -config /etc/dn42/agent.json
```

`cmd/control` 与 `cmd/agent` 是 `autopeer serve` / `autopeer agent` 的薄壳，已有
systemd 单元与脚本无需改动。单个 `autopeer` 二进制同时包含控制面与 agent。

发布产物（linux/amd64、linux/arm64，静态链接，gzip + 校验和）：

```sh
VERSION=0.2.0 ./scripts/release.sh        # 或 make release
(cd dist && sha256sum -c SHA256SUMS)
gzip -dc dist/dn42-autopeer_linux_amd64.gz > /usr/local/bin/dn42-autopeer
chmod 0755 /usr/local/bin/dn42-autopeer
```

## 6. 生产部署

### 6.1 控制面主机

| 项目 | 要求 |
| --- | --- |
| 系统 | Linux（amd64/arm64），建议 1 vCPU / 1 GiB / 20 GiB |
| 依赖 | SQLite 已内嵌；可选 `git`（拉 registry 镜像）、出站 HTTPS |
| 网络 | 可解析域名；对 agent 暴露 8443/tcp（或经反向代理） |
| 证书 | 该域名的 TLS 证书；启用 mTLS 时还需客户端 CA |

```sh
useradd --system --home /var/lib/dn42 --shell /usr/sbin/nologin dn42
install -d -o dn42 -g dn42 /var/lib/dn42 /etc/dn42 /etc/dn42/tls /var/backups/dn42
install -m 0755 bin/autopeer /usr/local/bin/dn42-autopeer
```

TLS 证书放 `/etc/dn42/tls/server.pem`、`server-key.pem`；本地演示可用
`deploy/tls/gen-certs.sh /etc/dn42/tls` 生成自签证书（生产不要照搬）。

`/etc/dn42/control.env`（参考 `deploy/systemd/control.env.example`）：

```sh
LISTEN=0.0.0.0:8443
DOMAIN=peer.example.net
DB=/var/lib/dn42/control.db
TLS_CERT=/etc/dn42/tls/server.pem
TLS_KEY=/etc/dn42/tls/server-key.pem
REGISTRY_REPO=/var/lib/dn42/registry.git
REGISTRY_REMOTE=https://git.dn42.dev/dn42/registry.git
ROA_FILE=/var/lib/dn42/roa.json
```

systemd（单元默认 `ExecStart=/usr/local/bin/dn42-control`；两者等价，任选其一）：

```sh
install -m 0644 deploy/systemd/dn42-control.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now dn42-control
```

验收：

```sh
curl -fsS https://peer.example.net:8443/healthz
curl -fsS https://peer.example.net:8443/api/v1/meta
journalctl -u dn42-control -n 30      # registry loaded / control listening
```

若前面有反向代理，终结 TLS 后只暴露 `/api/agent/v1/`、`/api/v1/`、`/portal`、
`/account`、`/admin`、`/login`。此时用 `-cookie-secure` 强制 Cookie 的 Secure 标志。

### 6.2 路由器（agent）

```sh
apt install wireguard-tools bird2 iproute2
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1
```

BIRD 主配置引入生成文件：

```
# /etc/bird/bird.conf
log syslog all;
include "/etc/bird/dn42/node.conf";
```

生成节点密钥（公钥在创建节点时登记，私钥只留本机）：

```sh
install -d -m 0750 /etc/dn42 /var/lib/dn42-agent
(umask 077; wg genkey > /etc/dn42/agent-wg.key)
wg pubkey < /etc/dn42/agent-wg.key
```

`/etc/dn42/agent.json`（root:root 0600）：

```json
{
  "agent_id": "sin1",
  "control_url": "https://peer.example.net:8443",
  "token": "<创建节点时使用的 token>",
  "data_dir": "/var/lib/dn42-agent",
  "poll_wait_seconds": 20,
  "command_timeout_seconds": 15,
  "apply": {
    "wireguard_dir": "/etc/wireguard",
    "bird_dir": "/etc/bird/dn42",
    "wireguard_private_key_file": "/etc/dn42/agent-wg.key"
  },
  "tls": {
    "ca_file": "/etc/dn42/tls/ca.pem",
    "cert_file": "/etc/dn42/tls/agent.pem",
    "key_file": "/etc/dn42/tls/agent-key.pem",
    "server_name": "peer.example.net"
  }
}
```

- `apply.bird_config_dir` 默认等于 `bird_dir`，`apply.bird_peers_dir` 默认
  `bird_dir/peers`；`state_path`/`backup_dir` 默认在 `data_dir` 下。
- 私钥缺失或格式不对时 agent 直接启动失败。
- 纯 HTTP 的 `control_url` 需要显式 `"allow_plaintext_control": true`，仅限本地演示。
- 使用 mTLS 时控制面加 `-tls-client-ca`，agent 填 `tls` 四件套。

```sh
install -m 0755 bin/autopeer /usr/local/bin/dn42-autopeer
# 单元可用 deploy/systemd/dn42-agent.service（ExecStart 指向 dn42-agent 别名）
systemctl daemon-reload && systemctl enable dn42-agent
systemctl start dn42-agent
journalctl -u dn42-agent -n 30
```

首次 apply 会在路由器上生成：

```
/etc/wireguard/dn42<peer>.conf
/etc/bird/dn42/node.conf
/etc/bird/dn42/policy.conf
/etc/bird/dn42/peers/dn42<peer>.conf
```

所有文件首行是 `# Managed by dn42-control;`，没有该头部的文件永远不会被改写或删除。

### 6.3 验收

```sh
curl -fsS https://peer.example.net:8443/metrics | grep -E \
  'dn42_apply_success_total|dn42_apply_failures_total|dn42_queue_depth|dn42_dead_letters'
wg show
birdc show protocols
```

预期：`dn42_apply_success_total{node="sin1"}` 为 1（或 `dn42_apply_unchanged_total`
增长），`dn42_queue_depth` 归零，隧道有握手，BIRD 对端协议为 `Established`。导入过滤
会拒绝 dn42 空间外、过长前缀和 ROA invalid 的路由。

## 7. 运维

### 备份与恢复

```sh
sudo -u dn42 ./scripts/backup.sh /var/lib/dn42/control.db /var/backups/dn42
systemctl stop dn42-control
sudo -u dn42 ./scripts/restore.sh /var/backups/dn42/control-<stamp>.db /var/lib/dn42/control.db
systemctl start dn42-control
```

`restore.sh` 会把原库与 `-wal`/`-shm` 移到 `*.pre-restore.<stamp>`，回滚只需 `mv` 回去。

### 演练

```sh
sudo BIRD=$(command -v bird) ./scripts/drill.sh
```

脚本拉起临时 registry + control + agent，创建节点与对端，备份、恢复、再对账，最后
校验 revision 前进、托管文件数量、token 保留、队列排空，并用真实 BIRD 解析配置。

### 升级与回滚

按 [operations-checklist.md](docs/operations-checklist.md)：备份 → 校验发布产物
（`sha256sum -c`）→ 先控制面后 agent → 逐项验收。数据库 schema 由内建迁移自动升级
（`schema_migrations` 表）；v0.1.0 升级会重建会话表，用户需要重新登录一次。

### 指标与告警

`/metrics` 暴露队列深度、apply 各阶段失败、漂移、租约回收、死信、registry 就绪等
指标，PromQL 示例见 [runbook.md](docs/runbook.md)。建议至少告警：
`dn42_registry_ready == 0` 持续 5 分钟、`dn42_queue_depth > 5` 持续 10 分钟、
任意 `phase="rollback"` 失败、`dn42_dead_letters > 0`。

## 8. 测试与静态检查

```sh
go test ./... -count=1
golangci-lint run ./...

# 真实 BIRD 解析（未安装时相关用例跳过）
BIRD=$(command -v bird) go test ./internal/render/bird ./internal/control/portal -count=1 -v
```

覆盖范围包括：账户生命周期与权限边界、Web 端完整流程（初始化 → 注册 → 节点申请 →
审批 → 建对端 → 改设置）、API 错误码/分页/幂等/越权、store 层与队列租约、agent
六段式 apply、BIRD/WireGuard 渲染。

### 本地演示

```sh
make demo                 # 等价 ./scripts/demo.sh
PORT=18090 make demo
KEEP=1 ./scripts/demo.sh  # 保留进程和临时目录
```

演示会创建临时 registry、ROA、stub `wg-quick`/`wg`/`birdc`，用 `-demo-asn` 登录、
创建对端并等待 `dn42_apply_success_total`。只写临时目录，退出即清理。生产环境禁止
`-demo-asn`、`-cookie-insecure` 与 `allow_plaintext_control`。

## 9. 坐标系

```
cmd/autopeer       单二进制入口（serve / agent / version）
cmd/control        兼容别名：autopeer serve
cmd/agent          兼容别名：autopeer agent
cmd/dn42ctl        运维 CLI（version、facts dump）
internal/cli       两个进程的参数解析与装配
internal/control   队列、store、dispatch、feed、maintenance、portal（账户/后台/API）
internal/agent     config、transport、worker、apply（六段式）
internal/desired   期望态模型与编译
internal/render    BIRD / WireGuard 渲染
internal/registry  RPSL、快照、ROA、as-set、whois
internal/auth      口令哈希（PBKDF2-SHA256）、Kioubit 验签
internal/protocol  control↔agent 协议 v1
internal/obs       零依赖 Prometheus 文本指标
deploy/            systemd、compose、Dockerfile、证书脚本
scripts/           quickstart、demo、release、backup、restore、drill、bird-check
docs/              api、runbook、operations-checklist、completeness-gap
```

## 10. 已知边界

- SQLite 单写者：多控制面副本需要换 PostgreSQL，迁移点写在
  `internal/control/store/store.go` 的包注释里。
- 单节点 1024 个文件 / 8 MiB 的上限约等于 512 个对端；WireGuard 端口池
  `20000–29999`。
- 数据面只有 WireGuard；对端由门户/API 产生，registry 只用于校验与 as-set 展开。
- 只管理带 `# Managed by dn42-control;` 头部的文件，其余配置不碰。
- 注册不发送验证邮件以外的事务通知；默认邮件发送器只写日志，SMTP 需自行实现
  `mail.Sender` 接口。
- 没有 OIDC / 外部通用登录（等通用登录系统就绪后统一接入）；没有短信验证。
