# dn42 Autopeer

声明式的 dn42 自动对等系统：`control` 把注册表事实（registry / ROA / as-set）和门户中
的对端记录编译成期望态，`agent` 在路由器上落成 WireGuard + BIRD 配置，并持续对账、
失败回滚。

当前版本 **v0.1.0**（见 [VERSION](VERSION) 与 [CHANGELOG.md](CHANGELOG.md)）。

## 1. 项目简介

- **控制面 `control`**：SQLite 持久化、每节点 revision 单调递增、任务队列
  （latest-wins、退避、死信、租约回收）、git 快照 registry + whois 兜底、
  ROA 交叉校验与 as-set 展开、Kioubit ASN 登录门户、Prometheus 文本指标、可选 mTLS。
- **路由器侧 `agent`**：长轮询取任务，六段式 apply
  （precheck / stage / commit / activate / verify / rollback），崩溃日志可恢复，
  托管文件带头部标记，只改写自己管理的文件。
- **契约**：control↔agent 协议版本固定为 1；work 带 revision + deadline + 幂等 work id；
  同一节点同一时刻只有一个 pending / 一个 running。
- **数据面**：目前只有 WireGuard；BGP 由生成并托管的 BIRD 配置承担。

日常排障见 [runbook.md](docs/runbook.md)，升级/回滚/故障演练见
[operations-checklist.md](docs/operations-checklist.md)，v0.1.0 范围与已知限制见
[release notes](docs/release-notes/v0.1.0.md)。

## 2. 与参考实现的关系与差异

本项目在需求分析阶段参考了 [jasonxu114514/dn42](https://github.com/jasonxu114514/dn42)
的公开实现，但为独立实现，未引入其代码作为依赖。该参考实现的实际形态是
「自助 peering 门户 + 路由器侧配置下发代理」：对端由用户填表产生，
registry / ROA / IRR 未对接，配置下发是同步 RPC、没有重试与回滚，
端口/接口名/链路本地地址规则硬编码，数据面只有 WireGuard。

| 维度 | 参考实现 | 本项目 |
| --- | --- | --- |
| 进程模型 | 门户 + 路由器代理，配置下发为同步 RPC | `control` / `agent` 分离，异步任务 + 长轮询 |
| 对端来源 | 用户填表，无事实校验 | 门户/管理 API 产生，registry 校验 + ROA + as-set 展开 |
| registry | 未对接 | git 快照为主、whois 兜底，定期刷新并暴露就绪/年龄指标 |
| 期望态 | 直接拼配置并下发 | 声明式 desired state + revision + 对账（reconcile） |
| 失败处理 | 无重试、无回滚 | 队列退避、死信、租约回收；apply 失败按阶段回滚 |
| 配置安全 | 直接覆盖目标文件 | 只改带 `# Managed by dn42-control;` 头部的托管文件 |
| 地址/端口 | 硬编码规则 | 节点/对端参数显式建模，端口从 `20000–29999` 池分配 |
| 可观测性 | 有限 | `/metrics` 暴露队列、apply 阶段、漂移、registry 健康等指标 |

差异的目标是让「期望态可判定、失败可回滚、超时可发现」，而不是扩大数据面能力。

## 3. 架构

```
            ┌──────────────┐   registry git / ROA / whois
            │   control    │◀──────────────────────────────
            │              │
 浏览器 ───▶│ portal/http  │  SQLite(store) ─ queue ─ dispatch ─ agentapi
            │              │        ▲                    │
            └──────────────┘        └── desired 编译 ◀────┘
                    ▲                                     │ HTTPS 长轮询
                    │                                     ▼
            ┌──────────────┐   apply(precheck→stage→commit→activate→verify→rollback)
            │    agent     │───────────────▶ /etc/wireguard, /etc/bird/dn42
            └──────────────┘                 wg-quick / birdc
```

### 3.1 进程与职责

| 组件 | 职责 |
| --- | --- |
| `cmd/control` | HTTP 服务：门户 `/portal`、登录 `/login`、管理 API `/api/v1`、agent API `/api/agent/v1`、`/healthz`、`/metrics` |
| `cmd/agent` | 读取 `agent.json`，长轮询领取 work，执行 apply 并回报结果/漂移 |
| `cmd/dn42ctl` | 运维 CLI：`version`、`facts dump` |

### 3.2 控制循环

1. `feed` 定期拉取 registry git 快照（缺失时用 whois 兜底），加载 ROA 并建立索引。
2. 门户或管理 API 产生节点/对端变更，`pipeline` 用 registry 事实校验对端
   （`aut-num` 是否存在、前缀是否匹配 ROA、as-set 是否可展开），编译成新的 desired state。
3. `store` 持久化 revision 与托管文件清单；`queue` 为节点排队（latest-wins）。
4. `dispatch` 通过 `agentapi` 把 work 交给 agent；租约到期未回报会被回收。
5. agent 回报后写入任务结果、漂移与指标；失败按阶段累计并触发回滚。

### 3.3 期望态与 apply 六段

- `desired` 由节点参数 + 对端列表 + registry 事实编译，输出 WireGuard/BIRD 渲染所需的
  结构化模型；同一输入必须得到同一输出。
- `render` 分别渲染 `wireguard` 与 `bird` 配置，所有文件首行为
  `# Managed by dn42-control;`。
- agent 的 apply 顺序：`precheck`（路径/密钥/命令可用）→ `stage`（写临时文件）→
  `commit`（原子替换）→ `activate`（`wg-quick`/`birdc configure`）→ `verify`
  （状态检查）→ 失败时 `rollback`（恢复备份）。崩溃遗留的 journal 会在下次启动时处理。

### 3.4 协议契约

- 协议版本：`1`。
- work：`revision`（单调递增）、`deadline`（过期即失败）、`work_id`（幂等）。
- 节点并发：同一节点最多一个 pending、一个 running；旧 revision 被新 revision 取代。
- 回报：成功/失败/漂移/崩溃 journal，均带 revision 以便识别 stale report。

## 4. 目录结构

```
cmd/control        控制面入口（HTTP、门户、管理 API、agent API）
cmd/agent          路由器侧入口（长轮询、apply、上报）
cmd/dn42ctl        运维 CLI（version、facts dump）
internal/control   队列、store、dispatch、feed、maintenance、portal、agentapi、
                   pipeline、reconcile、httpapi
internal/agent     config、transport、worker、apply（六段式）
internal/desired   期望态模型与编译
internal/render    BIRD / WireGuard 渲染
internal/registry  RPSL、快照、ROA、as-set、whois
internal/protocol  control↔agent 协议 v1
internal/obs       零依赖 Prometheus 文本指标
internal/tlsutil   TLS/mTLS 辅助
deploy/            systemd、compose、Dockerfile、证书脚本
scripts/           demo、release、backup、restore、drill、bird-check
docs/              runbook、operations-checklist、release notes、文档索引
testdata/          BIRD 最小配置样例
```

## 5. 构建

要求 Go 1.24+（`go.mod` 声明 `go 1.24.0`）。

```sh
git clone <this-repo> dn42-autopeer && cd dn42-autopeer
go build ./...
go test ./...
```

带版本信息的本地构建（`make` 可选）：

```sh
make build VERSION=0.1.0
# 等价于
VERSION=0.1.0
go build -trimpath -ldflags "-s -w \
  -X dn42-autopeer/internal/version.Version=$VERSION \
  -X dn42-autopeer/internal/version.Commit=$(git rev-parse --short HEAD) \
  -X dn42-autopeer/internal/version.Date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o bin/control ./cmd/control
```

```sh
./bin/control -version
# 0.1.0 (commit 1a2b3c4, built 2026-12-15T00:00:00Z)
```

未注入 ldflags 时输出 `dev (commit unknown, built unknown)`，便于区分本地构建。

发布产物（linux/amd64、linux/arm64，静态链接，gzip + 校验和）：

```sh
VERSION=0.1.0 ./scripts/release.sh        # 或 make release
(cd dist && sha256sum -c SHA256SUMS)
gzip -dc dist/dn42-control_linux_amd64.gz > /usr/local/bin/dn42-control
gzip -dc dist/dn42-agent_linux_amd64.gz   > /usr/local/bin/dn42-agent
chmod 0755 /usr/local/bin/dn42-control /usr/local/bin/dn42-agent
```

### 测试与静态检查

```sh
go test ./... -count=1
golangci-lint run ./...            # 配置见 .golangci.yml，CI 固定 v2.1.6
BIRD=$(command -v bird) go test ./internal/render/bird ./internal/control/portal -count=1 -v
BIRD=$(command -v bird) ./scripts/bird-check.sh
```

涉及生成配置的测试会调用真实 BIRD 解析（设置 `BIRD` 指向 `bird` 可执行文件）；未安装
BIRD 时相关用例跳过。CI（[.github/workflows/ci.yml](.github/workflows/ci.yml)）分别执行
build/test、golangci-lint 和 BIRD 解析检查。

## 6. 部署

### 6.1 前置条件

#### 控制面主机

| 项目 | 要求 |
| --- | --- |
| 系统 | Linux（amd64/arm64），建议 1 vCPU / 1 GiB / 20 GiB |
| 依赖 | `git`（拉 registry 镜像）、出站 HTTPS（registry / ROA 源）；SQLite 已内嵌，无需额外服务 |
| 网络 | 一个可解析的域名（A/AAAA），对 agent 暴露 8443/tcp（或经反向代理） |
| 证书 | 该域名的 TLS 证书；若启用 mTLS，还需要一张客户端 CA |
| 构建（可选） | Go 1.24+（仅从源码构建时需要，运行发布二进制不需要） |

#### 路由器（agent）主机

| 项目 | 要求 |
| --- | --- |
| 系统 | Linux，内核自带 WireGuard（5.6+）或已加载 `wireguard` 模块 |
| 依赖 | `wireguard-tools`（`wg`、`wg-quick`）、`bird2` ≥ 2.0.8（实测 2.0.12）、`iproute2`、root 权限 |
| 网络 | UDP 20000–29999 放行（每对端一个监听端口）；BGP 179 只在隧道内使用，不需要公网放行 |
| IPv6 | 需要链路本地地址（`fe80::/64`）用于 BGP 邻居与 `source address` |

#### dn42 侧对象

- 已分配的 ASN、`maintainer`、`aut-num`、`inet6num`/`inetnum`（以及对应的
  `route6`/`route` 对象，ROA 交叉校验依赖它们）。
- 可选 `as-set`（门户允许填 as-set 作为对端来源）。
- **对端 ASN 必须在 registry 里有 `aut-num` 对象**，否则该对端会被判定
  `not usable from the registry` 并被跳过（只影响该对端，不影响其他对端下发）。
- ROA 数据：一个 JSON 数组，元素形如
  `{"prefix": "172.20.90.0/24", "maxLength": 24, "asn": 4242420000}`
  （也接受 `max_len`），放在本地文件用 `-roa-file`，或给 `-roa-url`。
- Kioubit 账号与该 ASN 的绑定关系，以及其 ECDSA 公钥（PEM），用于 `/login` 验签。

### 6.2 部署控制面

```sh
useradd --system --home /var/lib/dn42 --shell /usr/sbin/nologin dn42
install -d -o dn42 -g dn42 /var/lib/dn42 /etc/dn42 /etc/dn42/tls /var/backups/dn42
```

**TLS**：把真实证书放到 `/etc/dn42/tls/server.pem`、`server-key.pem`。仅本地演示可以
用 `deploy/tls/gen-certs.sh /etc/dn42/tls` 生成自签 CA/证书（生产不要照搬）。

**Kioubit 公钥**：`install -m 0640 kioubit.pem /etc/dn42/kioubit.pem`。

**registry 与 ROA**：控制面启动时会自动把 `-registry-remote` 克隆到
`-registry-repo`（不存在时 clone，之后 fetch）。ROA 文件放到
`/var/lib/dn42/roa.json`；没有 ROA 时 registry feed 会以 degraded 启动，对端变更
返回 503。

**环境文件**：

```sh
cp deploy/systemd/control.env.example /etc/dn42/control.env
# ADMIN_TOKEN: head -c 32 /dev/urandom | base64
# DOMAIN:      peer.example.net
# REGISTRY_REMOTE: https://git.dn42.dev/dn42/registry.git
chown root:dn42 /etc/dn42/control.env && chmod 0640 /etc/dn42/control.env
```

**systemd**：

```sh
install -m 0755 bin/control /usr/local/bin/dn42-control
install -m 0644 deploy/systemd/dn42-control.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now dn42-control
```

单元默认 `-listen 127.0.0.1:8080`。要让 agent 直连，把监听改成公网地址（如
`-listen 0.0.0.0:8443`）并确认防火墙放行；若前面有反向代理，让代理把 TLS 透传
（或由代理终结 TLS 并只暴露 `/api/agent/v1/`、`/api/v1/`、`/portal`、`/login`）。

**验收**：

```sh
curl -fsS https://peer.example.net:8443/healthz
curl -fsS https://peer.example.net:8443/metrics | grep -E 'dn42_registry_ready|dn42_queue_depth'
journalctl -u dn42-control -n 30      # 应看到 registry loaded（commit/asns/routes/roa）
```

浏览器打开 `https://peer.example.net:8443/login`（Kioubit 登录）与 `/admin`
（Basic auth，任意用户名 + `ADMIN_TOKEN`）。

### 6.3 准备路由器与 agent

```sh
# 以 Debian/Ubuntu 为例
apt install wireguard-tools bird2 iproute2
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1        # 写入 /etc/sysctl.d/ 持久化
```

BIRD 主配置需要引入生成的文件（`node.conf` 自带 `router id` 与 `protocol device`，
不要在 `/etc/bird/bird.conf` 里重复声明）：

```
# /etc/bird/bird.conf
log syslog all;
include "/etc/bird/dn42/node.conf";
```

生成节点 WG 密钥（公钥在创建节点时登记，私钥只留在本机）：

```sh
install -d -m 0750 /etc/dn42 /var/lib/dn42-agent
(umask 077; wg genkey > /etc/dn42/agent-wg.key)
wg pubkey < /etc/dn42/agent-wg.key
```

agent 配置 `/etc/dn42/agent.json`（root:root 0600；token 在创建节点后填入）：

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
- 私钥文件缺失或格式不对时 agent 直接启动失败（不会带着占位符上线）。
- 纯 HTTP 的 `control_url` 需要显式 `"allow_plaintext_control": true`，只用于本地演示。
- 使用 mTLS 时 control 侧要加 `-tls-client-ca`，agent 侧填 `tls` 四件套。

安装单元：

```sh
install -m 0755 bin/agent /usr/local/bin/dn42-agent
install -m 0644 deploy/systemd/dn42-agent.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable dn42-agent   # 先别启动，等节点创建好
```

### 6.4 创建节点

用管理 API（`token` 自己生成，例如 `head -c 32 /dev/urandom | base64`）：

```sh
TOKEN=$(head -c 32 /dev/urandom | base64)
curl -fsS -X POST https://peer.example.net:8443/api/v1/nodes \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "id": "sin1",
    "name": "sin1",
    "asn": 4242420000,
    "router_id": "172.20.0.1",
    "wireguard_public_key": "<上一步 wg pubkey 的输出>",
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

- `id`/`name` 需要匹配 `[A-Za-z0-9_-]{1,64}`；`router_id` 是 IPv4；`local_address`
  是链路本地或 ULA IPv6。
- `own_prefixes4/6` 是**本节点**要宣告的 dn42 前缀，用于导出过滤。
- 返回体只包含节点元数据；token 以你提交的为准（`/api/v1/nodes` 永不返回 token）。
- 也可以走门户：`/portal` 提交建节点申请，管理员在 `/admin` 批准后拿到 token。

把 token 填进 `agent.json`，启动并验收：

```sh
systemctl start dn42-agent
journalctl -u dn42-agent -n 30        # agent started, 无 401/TLS 报错
curl -fsS https://peer.example.net:8443/metrics | grep 'dn42_apply_success_total'
```

首次 apply 会在路由器上生成：

```
/etc/wireguard/dn42<peer>.conf
/etc/bird/dn42/node.conf
/etc/bird/dn42/policy.conf
/etc/bird/dn42/peers/dn42<peer>.conf
```

还没有对端时，先触发一次基础配置下发：

```sh
curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://peer.example.net:8443/api/v1/nodes/sin1/reconcile
```

这次只会生成 `node.conf` + `policy.conf`。所有文件首行是
`# Managed by dn42-control;`，没有该头部的文件永远不会被改写或删除。

### 6.5 门户与首个对端

**方式 A：用户门户（推荐）**

1. 对端打开 `https://peer.example.net:8443/login`，用 Kioubit 证明 ASN 所有权。
2. 在 `/portal` 选择你的节点，填写自己的 ASN、公钥、隧道地址、MTU、可选 endpoint /
   as-set，先「预览」再「确认」。
3. 控制面立即编译该节点的新 revision 并派发给 agent。

**方式 B：管理 API**

```sh
curl -fsS -X POST https://peer.example.net:8443/api/v1/peers \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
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

响应里的 `dispatch.problems` 列出被跳过的对端及原因（例如
`AS4242420091 is not usable from the registry: object not found`）。修好 registry
对象后调用 `POST /api/v1/nodes/sin1/reconcile` 重新下发。

**验收**：

```sh
# 控制面
curl -fsS https://peer.example.net:8443/metrics | grep -E \
  'dn42_apply_success_total|dn42_apply_failures_total|dn42_queue_depth|dn42_dead_letters'

# 路由器
wg show
birdc show protocols
birdc show route protocol dn42<peer>
```

预期：`dn42_apply_success_total{node="sin1"}` 为 1（或 `dn42_apply_unchanged_total`
增长），`dn42_queue_depth` 归零；`wg show` 里隧道有握手；BIRD 中该对端协议为
`Established`（对端也要配置好他那一侧）。导入过滤会拒绝 dn42 空间外、过长前缀和
ROA 判定为 invalid 的路由，`birdc show protocols all <name>` 能看到 reject 原因。

### 6.6 Docker Compose（可选，未在 v0.1.0 验证）

```sh
cd deploy/compose
cp agent.json.example agent.json                 # 填 agent_id / token
install -d certs && ../../deploy/tls/gen-certs.sh certs
ADMIN_TOKEN=$(head -c 32 /dev/urandom | base64) docker compose up --build
```

compose 会构建 control/agent 镜像、挂载证书与 WireGuard 数据卷，control 只绑定
`127.0.0.1:8443`。**v0.1.0 未实际构建/运行过该 compose 栈**（见 release notes 的
已知限制），生产请优先使用 systemd 部署。

### 6.7 本地演示

```sh
make demo                 # 等价 ./scripts/demo.sh
PORT=18090 make demo      # 换端口
KEEP=1 ./scripts/demo.sh  # 保留进程和临时目录
```

演示会创建临时 registry、ROA、stub `wg-quick`/`wg`/`birdc`，用 `-demo-asn` 登录、
创建对端并等待 `dn42_apply_success_total`。只写临时目录，退出即清理。生产环境禁止
`-demo-asn`、`-cookie-insecure` 与 `allow_plaintext_control`。

## 7. 指标与告警

`control` 在 `/metrics` 暴露 Prometheus 文本格式指标，零外部依赖。分组如下
（完整表格、类型、标签与 PromQL 见 [docs/runbook.md#2-metrics](docs/runbook.md#2-metrics)）：

| 分组 | 指标 |
| --- | --- |
| 队列/租约 | `dn42_queue_depth`、`dn42_work_enqueued_total`、`dn42_work_leased_total`、`dn42_lease_reclaimed_total` |
| apply | `dn42_apply_success_total`、`dn42_apply_unchanged_total`、`dn42_apply_failures_total{phase}`、`dn42_apply_reverted_total` |
| 漂移/回报 | `dn42_drift_reports_total`、`dn42_drift_files_total`、`dn42_pending_journal_total`、`dn42_report_stale_total` |
| 死信 | `dn42_dead_letters` |
| 清理 | `dn42_sessions_purged_total`、`dn42_challenges_purged_total`、`dn42_housekeeping_failures_total` |
| registry | `dn42_registry_ready`、`dn42_registry_snapshot_age_seconds`、`dn42_registry_refresh_total{result,stage}` |

建议至少告警：`dn42_registry_ready == 0` 持续 5 分钟、`dn42_queue_depth > 5` 持续
10 分钟、任意 `phase="rollback"` 失败、`dn42_dead_letters > 0`。

## 8. 运维与 Runbook

### 备份与恢复

```sh
# 在线快照（VACUUM INTO + integrity_check + sha256），控制面无需停机
sudo -u dn42 ./scripts/backup.sh /var/lib/dn42/control.db /var/backups/dn42

# 恢复（先停控制面；脚本会检测数据库是否仍被进程持有）
systemctl stop dn42-control
sudo -u dn42 ./scripts/restore.sh /var/backups/dn42/control-<stamp>.db /var/lib/dn42/control.db
systemctl start dn42-control
```

`restore.sh` 会把原库与 `-wal`/`-shm` 移到 `*.pre-restore.<stamp>`，回滚只需 `mv` 回去。

### 备份/恢复演练

```sh
sudo BIRD=$(command -v bird) ./scripts/drill.sh
```

脚本会拉起临时 registry + control + agent，创建节点和对端，备份、恢复、再对账，最后
校验 revision 前进、托管文件数量、token 保留、队列排空，并用真实 BIRD 解析重新生成的
配置。PASS 后打印快照大小/校验和/版本变化。

### 升级与回滚

按 [operations-checklist.md](docs/operations-checklist.md) 执行：备份 → 校验发布产物
（`sha256sum -c`）→ 先控制面后 agent → 逐项验收；失败时恢复旧二进制，只有在确认数据
损坏时才恢复数据库。

### token 轮换与死信

```sh
# 轮换节点 token（旧 token 立即失效，需同步更新 agent.json 并重启 agent）
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://peer.example.net:8443/api/v1/nodes/sin1/rotate-token

# 查看死信（不会自动重试，修好原因后 reconcile）
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://peer.example.net:8443/api/v1/nodes/sin1/dead
```

### 文档索引

| 文档 | 内容 |
| --- | --- |
| [docs/runbook.md](docs/runbook.md) | 进程与最小部署、mTLS/systemd/compose、全部指标与 PromQL、故障处理手册 |
| [docs/operations-checklist.md](docs/operations-checklist.md) | 升级、回滚、故障演练 checklist 与实测记录 |
| [docs/release-notes/v0.1.0.md](docs/release-notes/v0.1.0.md) | v0.1.0 范围、验证情况、已知限制 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更记录 |
| [docs/README.md](docs/README.md) | 文档总索引 |

## 9. 版本

- 当前版本：[VERSION](VERSION)（`0.1.0`）。
- 变更记录：[CHANGELOG.md](CHANGELOG.md)。
- 发布说明：[docs/release-notes/v0.1.0.md](docs/release-notes/v0.1.0.md)。
- 二进制通过 `-ldflags` 注入 `internal/version`，`control -version` /
  `agent -version` / `dn42ctl version` 输出 `版本 (commit ..., built ...)`。
- 发布产物由 `scripts/release.sh` 交叉编译并生成 `dist/SHA256SUMS`；`dist/` 与
  `bin/` 不入库。

## 10. 许可证

本项目使用 **GNU General Public License v3.0**，完整文本见 [LICENSE](LICENSE)。

## 11. AI 协作开发

本项目的 v0.1.0 代码主要由 AI Agent（TraeCode / Claude 系列模型）在人工设定目标、
审阅关键设计与验收的前提下编写，人类负责需求拆解、接口取舍、部署假设与最终审核。
这里如实记录验证范围，便于后续维护者判断风险。

**已完成并可在本地复现的验证（2026-12-15，Linux amd64，Go 1.25.1）**

| 项目 | 命令 | 结果 |
| --- | --- | --- |
| 构建 | `go build ./...` | 通过 |
| 单元/集成测试 | `go test ./... -count=1` | 全部包通过（含 store、queue、apply、portal、registry、render） |
| 静态检查 | `golangci-lint run ./...`（v2.1.6，仓库 `.golangci.yml`） | 通过，0 issues；CI 对每个 PR 强制执行 |
| BIRD 解析 | `scripts/bird-check.sh`、`BIRD=... go test ./internal/render/bird` | 本机未装 bird2，未执行；CI 的 bird job 执行 |
| 发布脚本 | `VERSION=0.1.0 ./scripts/release.sh` + `sha256sum -c` | 6 个产物与校验和通过（记录于 ops checklist） |
| 备份/恢复演练 | `BIRD=bird ./scripts/drill.sh` | PASS（记录于 ops checklist） |

**需要人工复核的点**

- 安全边界：管理 API/Basic auth、Kioubit 验签、门户会话与 CSRF、mTLS 校验、
  agent 路径限制与 token 处理，建议做一次独立渗透式审查。
- registry/ROA/as-set 解析：RPSL 语法边缘情况、whois 兜底行为、ROA 判定是否符合
  dn42 社区当前实践。
- 生成配置语义：BIRD policy 与 WireGuard 参数是否符合你的网络策略；务必在实验节点
  先并行验证，再上生产。
- 并发与持久化：SQLite 单写者假设、队列租约回收、revision 竞争下的 latest-wins。
- 部署单元：systemd 单元与 compose 文件只做语法层面检查，未在真实主机端到端验证。
- 真实 BGP/WireGuard 数据面：未在 v0.1.0 验证（详见 release notes）。

## 12. 已知限制

- SQLite 单写者：多控制面副本需要换 PostgreSQL，迁移点写在
  `internal/control/store/store.go` 的包注释里。
- 单节点 1024 个文件 / 8 MiB 的上限约等于 512 个对端；WireGuard 端口池
  `20000–29999`。
- 数据面只有 WireGuard；对端由门户/管理 API 产生，registry 只用于校验与 as-set 展开。
- 只管理带 `# Managed by dn42-control;` 头部的文件，其余配置不碰。
- v0.1.0 未验证 systemd 实际启停、Docker 镜像构建/运行、真实 WireGuard 隧道与 BGP
  会话建立；详见 [release notes](docs/release-notes/v0.1.0.md)。
