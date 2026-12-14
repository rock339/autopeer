# autopeer 优化前勘察清单

- 勘察对象：`main` = `fc2e17f`（`feat: 补齐账户、管理后台与 API 契约，交付单二进制产品`）
- 工作区状态：干净（`git status --porcelain` 无输出），全程未改动 `main` 上任何文件，未提交，未触碰 `feat/complete` 会话在改的文件
- 所有测量在 `main` 快照 + 一次性副本 `/tmp/apbench` 上完成；副本只用于加 benchmark，原仓库零改动
- 环境：Go 1.25.1 / linux amd64 / 5 vCPU；无 gcc（`-race` 不可用）、无 `bird`、无 `wg-quick`
- 工具：`go build`、`go vet`、`golangci-lint v2.1.6`（与 CI 同版本）、`go test`、`go test -bench`、`pprof`、`x/tools/cmd/deadcode`、真实二进制 + 压测客户端、`sqlite3`

静态检查结论（事实，非判断）：

| 检查 | 结果 |
| --- | --- |
| `go build ./...` | 通过 |
| `go vet ./...` | 0 issue |
| `golangci-lint run`（v2.1.6，配置见 `.golangci.yml`） | **0 issues** |
| `go test ./... -count=1` | 全通过（33 个包） |
| `go test -race` | **未测**：环境无 gcc，`-race requires cgo` |
| 前端 lint / typecheck | **无对象**：仓库内 0 个 `.js/.ts/.css/package.json`，Web 全部为 13 个 Go `html/template` + 内联 CSS |
| `./scripts/drill.sh` | PASS（备份→恢复→重构→对账；BIRD 解析检查因无 `bird` 跳过） |

---

## 1. 代码构成

### 1.1 总量

| 类别 | 文件 | 行数 |
| --- | --- | --- |
| Go 生产代码 | 115 | **13,424** |
| Go 测试代码 | 含在上行 | **9,540** |
| Go 合计 | 115 | 22,964 |
| HTML 模板 | 13 | 1,063 |
| 文档（README/CHANGELOG/docs） | 8 | 1,473 |
| Shell 脚本 | 11 | ~900 |

### 1.2 按包统计（生产 LOC，不含 `_test.go`）

| 包 | 文件 | LOC | 测试 LOC | 说明 |
| --- | --- | --- | --- | --- |
| `internal/control/portal` | 18 | 5,469 | 1,979 | 最大；Web 页面 + JSON API + 账户 + 管理台 |
| `internal/control/store` | 16 | 3,792 | 872 | SQLite 全部访问面 |
| `internal/agent`（apply/config/transport/worker） | 22 | 3,046 | 1,395 | 路由器侧六段 apply + 轮询 |
| `internal/registry`（含 6 个子包） | 19+16 | 2,616 | 1,184 | registry 快照 / ROA / RPSL / whois / as-set |
| `internal/auth`（kioubit/password） | 3 | 557 | 246 | 验签与口令 |
| `internal/desired` | 5 | 932 | 400 | 期望态编译 |
| `internal/render`（bird/wireguard/header） | 7 | 951 | 424 | 配置渲染 |
| `internal/cli` + `cmd/*` | 6 | 902 | 166 | 入口与装配 |
| `internal/obs` / `internal/perf` / `internal/protocol` / `internal/tlsutil` / `internal/version` | 9 | 1,359 | 780 | 观测/预算测试/协议/TLS/版本 |
| `internal/control/{agentapi,feed,pipeline,queue,dispatch,reconcile,maintenance,httpapi}` | 16 | 3,306 | 1,899 | 控制面组件 |

单文件 Top10：`agent/apply/apply.go` 748、`portal/api.go` 570、`portal/admin.go` 560、`store/users.go` 494、`portal/auth.go` 497、`store/jobs.go` 456、`portal/user.go` 477、`agentapi/server.go` 415、`portal/service.go` 376、`cli/control.go` 355。

### 1.3 重复实现（同一逻辑写多遍）

> 本仓库**没有** Android / iOS / 前端构建链（0 个 `.js/.ts/.css`）。因此"跨端重复"不存在；真实重复是**同一份字段/规则在「Web 表单 / JSON API / 渲染入参」三条路径各写一遍**。

| # | 重复内容 | 位置 | 规模 |
| --- | --- | --- | --- |
| D1 | 对端 14 个字段的映射写 3 遍 | `portal/api.go:262-275`（`peerRequest`）、`portal/user.go:411-423`（`peerFromForm`）、`portal/service.go:289-304`（`peerInput`） | 3×14 字段 |
| D2 | 节点字段映射写 4 遍 | `portal/api.go:245-260`（`nodeRequest`）、`portal/api.go:494-537`（`parseNode`）、`portal/service.go:275-287`（`nodeInput`）、`store.NodeRequest`（`store/portal.go:66-80`） | 4×11~15 字段 |
| D3 | 对端校验规则写 2 遍，文案不同 | `portal/service.go:306-331`（`validatePeer`）vs `desired/model.go:96-141`（`PeerState.Validate`） | 2×~26 行 |
| D4 | 路径包含判断写 3 遍，语义**不一致** | `agent/apply/apply.go:689-695`（`isUnder`，排除 `.`）、`agent/apply/plan.go:89-94`（`underDir`，先判空根）、`agent/config/config.go:214-220`（`under`，**允许** `path == root`） | 3×7 行 |
| D5 | 重试退避公式写 2 遍，完全相同 | `control/queue/queue.go:88-94`（`defaultBackoff`）、`control/store/store.go:134-140`（`DefaultBackoff`） | 2×7 行 |
| D6 | 审计写入包装写 3 遍 | `portal/api.go:478-492`、`portal/auth.go:434-448`、`portal/admin.go:530-544`（仅 label 默认值不同） | 3×15 行 |
| D7 | `cleanList` 写 2 遍 | `registry/snapshot/index.go:194-203`、`registry/facts/facts.go:157-166` | 2×10 行 |
| D8 | 错误→HTTP 映射写 2 套 | `portal/api_errors.go:113-131`（`fail`）vs `portal/auth.go:486-497`（`humanUserError`） | 2 套 |
| D9 | 描述字符串拼装写 2 遍 | `render/bird/bird.go:253-261`（`escapeDescription`）、`render/wireguard/wireguard.go:101-107`（`describe`） | 2×9 行 |
| D10 | 随机 ID 生成写 3 遍 | `store/store.go:191-197`（`newID` hex16）、`store/sessions.go:210-216`（`newSessionToken` base64-32）、`portal/api_errors.go:79-85`（`randomRequestID` hex8） | 3×7 行 |
| D11 | ASN 解析写 2 遍，区间不同 | `registry/*`（`ParseASN`，宽松）vs `portal/auth.go:465-476`（`parseASNInput`，限 4242420000–4242429999） | 2 套 |
| D12 | 节点校验写 2 遍 | `portal/service.go:334-376`（`ValidateNode`）vs `portal/user.go:448-477`（`validateNodeRequest`） | 2×~30 行 |

### 1.4 死代码与"只为抽象而抽象"

`deadcode ./...`（不含 test 可达性）产出、逐条核对后的生产不可达清单：

| # | 条目 | 位置 | 生产 LOC | 备注 |
| --- | --- | --- | --- | --- |
| X1 | `reconcile` 包整体（`Decide` + `Desired/Observed/Decision`） | `control/reconcile/reconcile.go` 全文件 | 69 | 仅 `reconcile_test.go` 调用；`apply.go:618`、`pipeline.go:147` 的注释还引用"reconciler"，实际无该组件 |
| X2 | `pipeline.Pipeline` 全套：`New`/`Run`/`Status`/`render`/`layout`/`Result` | `control/pipeline/pipeline.go:34-63,65-144,146-154,194-199` | 122 | 生产只用 `pipeline.Render`（`dispatch.go:27`）与 `Options` |
| X3 | `store.Memory` 全部方法 | `control/store/memory.go` | 153 | 仅 5 个测试文件使用（`agentapi/*_test.go`、`worker/e2e_test.go`、`perf/budget_test.go`） |
| X4 | `queue.Queue` 内存实现（`New/Enqueue/Lease/Complete/Expire/Pending/Running/Dead/retireLocked/dropRunningLocked` + `defaultBackoff` + `runningTask`） | `control/queue/queue.go:17-29,42-262` | ~230 | 生产只需要 `Task` 结构；因 X3 才可达 |
| X5 | `wireguard.RenderPeerExample` + `composeEndpoint` + `validateEndpointHost` | `render/wireguard/wireguard.go:59-140` | 58 | 连测试都没调用；"给对端的示例配置"功能不存在于任何页面 |
| X6 | `httpapi` 包（23 行包 + 一个 handler） | `control/httpapi/server.go` | 23 | 只返回 `{"status":"ok"}`；`cli/control.go:256` 一行替身即可；包注释也已过时 |
| X7 | `password.NeedsRehash` | `auth/password/password.go:97-109` | 13 | 全仓无调用（`deadcode -test` 也判不可达） |
| X8 | `roa.Table.Entries` | `registry/roa/roa.go:60-68` | 9 | 生产无调用 |
| X9 | `transport.New`（保留 `NewWithTLS`） | `agent/transport/client.go:36-39` | 4 | 生产只用 `NewWithTLS` |
| X10 | `transport.Client.WaitSeconds` | `agent/transport/client.go:154-157` | 4 | 注释称"调用方用于日志"，实际无调用方 |
| X11 | 深色主题 CSS（4 条 `[data-theme="dark"]` 规则 + 30 行变量） | `portal/templates/layout.html:77-100,157,188` | 35 | 全站**从不设置** `data-theme`，也没有 `prefers-color-scheme`，深色模式用户不可达 |
| X12 | `docs/completeness-gap.md` | 91 行 | 91 | 描述的"单二进制无 / 注册无 / 审计无"在 `fc2e17f` 已全部实现，整篇过时 |

**能删而不掉功能：合计约 685 行生产代码 + 约 765 行测试代码**（X1 69+88、X2 122+380、X3 153、X4 230+204、X5 58+40、X6 23+53、X7 13、X8 9、X9 4、X10 4）。X3/X4 的删除需同步把 5 个测试文件改用 `store.Open(t.TempDir())`，这一步是纯机械替换（`store_test.go:423` 已有同样的写法可抄）。

**只为抽象而抽象的分层**（保留但应知悉）：

- `agentapi.Backend`、`portal.Dispatcher`、`worker.Transport` 三个接口在生产各只有 1 个实现，存在意义是给测试打桩（`Backend` 的第二个实现就是 X3）。这是标准 Go 测试缝，不建议删；但 X3 删除后 `Backend` 会退化为单实现，可改为具体类型 + `httptest`。
- `internal/render` 包只有 43 行（`Header` + `ValidLabel`），被 `bird`/`wireguard` 共用，合理。

---

## 2. 性能基线

### 2.1 现有 benchmark（`-count=3 -benchmem`，已实测）

| Benchmark | ns/op | B/op | allocs/op |
| --- | --- | --- | --- |
| `roa.ParseJSON`（50,000 条 ROA，2.9 MB） | **171.6–184.0 ms** | **87.07 MB** | **3,225,684** |
| `roa.Check`（50k 表） | 673–725 | 0 | 0 |
| `snapshot.Build`（10,000 对象） | 20.0–21.4 ms | 11.52 MB | 155,207 |
| `rpsl.Parse`（单对象） | 18.9–20.1 µs | 16.8 KB | 168 |
| `desired.Build`（500 对端） | 3.64–3.79 ms | 301 KB | 2,020 |
| `dispatch.BuildWork`（1 对端） | 23.1–24.1 µs | 21.1 KB | 156 |
| `bird.RenderPeer` | 12.7–13.6 µs | 14.9 KB | 88 |
| `wireguard.RenderPeer` | 4.31–4.62 µs | 2.3 KB | 26 |
| `asset.Expand`（1,000 成员） | 175.7–177.4 µs | 42 KB | 22 |
| `queue` 内存 enqueue+lease+complete | 785–861 | 328 B | 7 |
| `store` SQLite enqueue+lease+complete | **1.23–1.53 ms** | 7.9 KB | 208 |
| `store.AuthenticateSession` | **38.4 µs** | 2.7 KB | 84 |
| `portal.CreatePeer`（httptest 全链路） | 0.97–1.20 ms | 42.7 KB | 659 |
| `agentapi.Next+Report`（httptest） | 20.5–21.3 µs | 16.6 KB | 93 |
| `obs.Inc` | 685–724 | 192 B | 8 |
| `kioubit.Verify` | 86.3–87.3 µs | 2.8 KB | 48 |

### 2.2 apply 六段（本次补测，`/tmp/apbench`，外部命令打桩）

| 场景 | 总耗时 | B/op | allocs/op |
| --- | --- | --- | --- |
| 冷 apply，10 对端（22 文件） | **41.7 ms** | 134 KB | 1,079 |
| 冷 apply，100 对端（202 文件） | **323 ms** | 1.37 MB | 9,354 |
| 冷 apply，500 对端（1,002 文件） | **1.60 s** | 7.08 MB | 45,986 |
| 无变更快路径（同 revision），100 对端 | 23.1 ms | 6.86 MB | 3,272 |
| 无变更快路径（同 revision），500 对端 | 120 ms | 34.1 MB | 16,085 |
| `Applier.Observe()`，100 对端 | 20.9 ms | 6.81 MB | 2,853 |
| `Applier.Observe()`，500 对端 | 100 ms | 33.8 MB | 14,062 |

六段耗时归属（按代码路径 + 实测推断，打桩后仅剩文件 I/O）：

1. `precheck`：每条文件一次 `sha256`；`Checker` 为 nil（见 B3），无 `bird -p`。
2. `stage`：每文件 `OpenFile`+`Write`+**`Sync()`**（`apply.go:709`）→ 100 对端 = 202 次 fsync。
3. `commit`：每路径先 `backup()`（`os.ReadFile`+`os.WriteFile`，`apply.go:661-672`）再 `os.Rename`；`saveState` 再 fsync 一次。
4. `activate`：每接口 `wg-quick down` + `up`（真实约 50–100 ms/次）。
5. `verify`：每接口 `wg show`；`Reload` 时**每接口再跑一次 `birdc show protocols <iface>`**（`apply.go:450-456`）。
6. `finish`：`saveState` 再 fsync。

**关键**：`Observe()` 每次对全部文件做 `io.Copy` 哈希，而 `io.Copy` 每文件新建 32 KB 缓冲（`state.go:104`）→ 500 对端单次 Observe 分配 34 MB；每个 work item 调 `Observe()` 2–3 次（`worker.go:167`、`worker.go:192`，外加 `apply.go:275` 的 `isUnchanged` 全量哈希）。

### 2.3 控制面 HTTP（真实二进制 `autopeer serve` + 压测客户端，热态）

| 端点 | 并发 | p50 | p95 | p99 | 吞吐 |
| --- | --- | --- | --- | --- | --- |
| `GET /healthz`（不进 DB） | 1 | 37.8 µs | 54.5 µs | 64.9 µs | 22,262 rps |
| `GET /login`（匿名，3 次 DB 查询） | 1 | 80.3 µs | 125.5 µs | 241.0 µs | 9,784 rps |
| `GET /login` | 8 | 448 µs | 1.04 ms | 1.52 ms | 14,798 rps |
| `GET /metrics` | 1 | 65.0 µs | 72.6 µs | 98.2 µs | 14,986 rps |
| `GET /api/v1/meta` | 1 | 63.2 µs | 91.3 µs | 218.6 µs | 13,803 rps |
| `GET /portal`（已登录） | 1 | 219 µs | 356 µs | 537 µs | 3,578 rps |
| `GET /account`（已登录） | 1 | 265 µs | 437 µs | 639 µs | 2,863 rps |
| `GET /portal` | 8 | 1.48 ms | 2.69 ms | 3.21 ms | 4,903 rps |

结论（数字层面）：并发 ×8 只换来吞吐 ×1.37，p50 涨 6.8 倍 —— 每个请求要拿 **同一个** SQLite 连接 3–5 次（`SetupGate` 的 `CountUsers` + `Settings` + 会话校验 + 业务查询），`store.Open` 里 `SetMaxOpenConns(1)`（`store.go:112`）。`/healthz` 与 `/portal` 相差 14 倍，差值就是 DB 往返。

### 2.4 队列调度开销（每节点串行）

| 场景 | 每次 enqueue+lease+complete | 说明 |
| --- | --- | --- |
| 单节点串行 | **1.264 ms** | 3 个 WAL 事务（`Enqueue`/`Lease`/`Complete`），204 allocs |
| 8 个不同节点并行（4 CPU） | **1.351 ms/op** | 单次延迟几乎不变 → 跨节点可并行，聚合 ~2,960 op/s（串行 791 op/s） |
| 同一节点并发 | 大量 `ErrStaleRevision` | 并发 reconcile 同一节点时，落败方 409（见 B9） |

单次 apply 的调度成本 = 1.26 ms（SQLite）vs 0.6–0.9 µs（内存实现，生产不可达）。三次事务可合并为一次（`Enqueue` 的 upsert + `Lease` 的 UPDATE 可以在同一事务里完成），预计降到 ~0.45 ms。

### 2.5 热点函数 Top（pprof 实测）

**`roa.ParseJSON`（50k 条）—— 分配 87 MB/次**

| 累计占比 | 函数 | 说明 |
| --- | --- | --- |
| 97.8% | `roa.ParseJSON` | 全部 |
| 29.7% | `net/netip.Prefix.String`（+ `Addr.string4` 15.4%） | `sort.Slice` 比较器里每比较一次生成 2 个字符串（`roa.go:146-151`） |
| 25.1% | `encoding/json.(*decodeState).objectInterface` | `Decode(&raw any)` 全量转 `map[string]any`（`roa.go:124`） |
| 9.8% | `json.(*Decoder).refill` | 逐 token 解码 |
| 4.5% | `json.(*decodeState).literalInterface` | |
| 3.5% | `fmt.Sprint` | `stringValue()` 对每个字段做一次 `fmt.Sprint`（`roa.go:261`） |

**`snapshot.Build`（10k 对象）—— 分配 11.8 MB/次**

| 占比 | 函数 |
| --- | --- |
| 49.3% | `rpsl.Parse`（`strings.ReplaceAll(string(data))` + `strings.Split`，见 `rpsl.go:71`） |
| 26.7% | `snapshot.(*Index).addRoute`（`prefix.String()+"|"+fmt.Sprint(origin)` 做去重键，`index.go:127`） |
| 7.0% | `snapshot.(*Index).addASN` |
| 5.0% | `strings.genSplit` |
| — | CPU：`memclr` 9.2%、`memmove` 9.2%、`strings.ToLower` 6.2%、`sort.Slice` 比较器 7.7% cum、`strings.TrimRight` 4.6% |

**其余**：`metrics.Inc` 每次 8 allocs / 700 ns（`seriesKey` 每次重建标签字符串）；`pbkdf2 600k` 单次 **114.27 ms**（独立程序实测，非仓库 benchmark）。

### 2.6 实测发现的放大点（数字已验证）

- **revision 写进每个文件头 → 任何一次对账都全量重写**：同一份期望态，`Meta.Revision` 从 1 改到 2，**202/202 个文件哈希全变**（`render/header.go:25` + `pipeline.go:165-191`）。因此 `RequestFor` 的"最小差异"被完全抵消，`activate` 对全部接口 `down/up`。
- **511 对端硬上限**：`MaxFiles=1024`（`protocol.go:24`），每对端 2 个文件 + 2 个节点文件。实测 510→1022 文件、511→1024 文件通过，512→`work contains more than 1024 files`。
- **metrics 抓取 N+1**：`dn42_queue_depth`/`dn42_dead_letters` 每次抓取都对每个节点查一次（`agentapi/server.go:109-144`），节点数 N → 2N+1 次 DB 往返，且与业务抢同一个连接。
- **管理台概览 8 次 COUNT**：`store/stats.go:34-53`，可合并为 1 次多列查询。
- **`PeersByASN` 全表扫描**：`store/portal.go:43` 用 `WHERE asn = ?`，`peers` 表只有 `UNIQUE(node_id, asn)`，无 `asn` 索引（`schema.go:28-46`）。
- **启动阻塞在 registry 首次加载之后**：`cli/control.go:166-179` 在 `ListenAndServe`（`:264`）之前同步 `Refresh`（clone + tar + Build，超时 2 分钟）。
- **`meta.ROAID` 只在启动时取一次**：`cli/control.go:213-216` 之后每次 refresh 更新了 `feed.ROAID()` 但不再回写 → 生成文件头里的 `roa=` 永久停留在首次值。

### 2.7 需要 DN42 真实环境才能测的项目（**未测**，附可执行命令）

```bash
# 1) 真实 registry 体量下的快照构建（本环境无法访问 git.dn42.dev）
git clone --bare https://git.dn42.dev/dn42/registry.git /var/lib/dn42/registry.git
/usr/bin/time -v ./bin/dn42ctl facts dump -repo /var/lib/dn42/registry.git -asn AS4242420000
# 记录：Maximum resident set size、Elapsed；对照 2.1 的 11.8 MB/万对象 线性外推（存疑）

# 2) 真实 ROA dump（dn42 ROA 约数万条，本环境 50k 合成数据为 172 ms / 87 MB）
curl -sSfL "$ROA_URL" -o /tmp/roa.json
/usr/bin/time -v ./bin/autopeer serve -roa-file /tmp/roa.json -registry-repo /var/lib/dn42/registry.git

# 3) 生成的 BIRD 配置能否被真实 BIRD 解析（CI 已有该 job，本机无 bird）
BIRD=/usr/sbin/bird make test-bird

# 4) 真实 wg-quick 单接口耗时（决定 2.2 的 activate 段是否必然超 45s deadline）
for i in $(ls /etc/wireguard/dn42*.conf); do /usr/bin/time -f "%e $i" wg-quick up "$i"; wg-quick down "$i"; done

# 5) 端点主机名解析/超时路径（本环境无外网 DNS）
dig +short router.example.net

# 6) Kioubit 真实签名 token 端到端（需要真实 usertoken）
curl -sS -X POST https://<deploy>/auth/kioubit/callback -d "params=...&signature=...&state=..."
```

---

## 3. Bug 清单

严重级别：**P0** 生产直接不可用／数据面全挂；**P1** 越权或必然失败路径；**P2** 局部错误、竞态、可观测性；**P3** 轻微。

### 3.1 正确性 / 数据面

| # | 级别 | 位置 | 问题 | 触发条件与依据 |
| --- | --- | --- | --- | --- |
| B1 | **P0** | `render/header.go:25`、`control/pipeline/pipeline.go:165-191`、`agent/apply/plan.go:25-29` | revision 写进每个受管文件头，导致**每次对账全量重写 + 全部隧道 down/up** | 实测：期望态不变、仅 `Meta.Revision` 1→2，202/202 文件哈希全变。500 对端 apply 实测 1.60 s（命令打桩）；叠加真实 `wg-quick`（约 50–100 ms/接口）×500 + `birdc show protocols`×500，必然超过 45 s deadline（`cli/control.go:204`）→ 回滚 → 重试 5 次 → 死信 |
| B2 | **P0** | `protocol/protocol.go:24`、`control/portal/service.go:146-155`、`dispatch/dispatch.go:38-52` | 单节点对端上限 511；第 512 个 peer **先入库再失败**，节点从此无法下发 | 实测 511 → 1024 文件 OK，512 → `work contains more than 1024 files`。`CreatePeer` 在 `store.CreatePeer`（:146）之后才 `ReconcileNode`（:151），失败时 peer 已持久化 → 之后每次 reconcile 都失败，需人工删对端 |
| B3 | **P1** | `agent/apply/apply.go:97,337`、`cli/agent.go:52-65` | precheck 的 `Checker` **从未赋值** → `bird -p` 从不执行，坏配置先落生产盘再靠 activate 失败回滚 | 全仓 grep `Checker` 只有定义与 nil 判断；注释（`apply.go:77-79`）声称会跑 `bird -p`。测试里 `apply_test.go` 注入了 Checker，所以 CI 全绿 |
| B4 | **P1** | `portal/api_account.go:39-67`、`portal/auth.go:127-164`、`portal/api.go:342-366` | ASN 完全自报：注册不验 Kioubit；随后可对**任意节点**加对端，`peer.ASN == p.User.ASN` 只校验自己填的值 | 实测：`POST /api/v1/auth/register {"asn":4242429999}` → `POST /api/v1/peers` 成功，`dispatch.files=4`。未配置 `-kioubit-key`（默认）时无任何签名校验 |
| B5 | **P1** | `portal/service.go:306-331`、`desired/build.go:185-220` | 不校验 `peer.ASN != node.ASN` → 生成 `local as X; neighbor y as X`，BIRD 拒载 | 实测已生成 `neighbor fe80::aaaa%dn42fee7430254 as 4242420000`，而同节点 `local as 4242420000`。结合 B3/B4：任意用户可让整节点 apply 永久失败（blast radius = 整个 POP） |
| B6 | **P1** | `store/schema.go:45`、`store/nodes.go:139-165` | 同一节点允许两个对端用**同一隧道地址**，无唯一约束 | 实测：两个不同 ASN 用 `fe80::9999` 均成功，生成两条 wg 接口都 `PostUp ip addr add` 同一地址、`AllowedIPs` 完全相同（cryptokey 重叠） |
| B7 | **P1** | `portal/auth.go:166-184`、`store/users.go:378-383` | 登录/注册无限速；PBKDF2 600k 单次 **114 ms**；未知用户名还多跑一次 `Hash` | 独立实测 114.27 ms/op → 单核约 8.7 次/秒；并发登录即可打满 CPU（认证前无任何限流/锁定） |
| B8 | **P1** | `portal/api_idempotency.go:61-96`、`store/idempotency.go:47-62` | 幂等键 TOCTOU：先查→执行→再写；写用 `ON CONFLICT DO NOTHING`，只保记录不保副作用 | 两个并发请求同 key 都 miss、都执行；第二个的写入被静默丢弃。重复建对端/重复审批即触发 |
| B9 | P2 | `portal/service.go:196-228`、`store/jobs.go:52-60` | `NextRevision` 与 `Enqueue` 非同一事务 → 同节点并发对账，落败方 409 但其 peer 已入库 | 实测并发同节点 enqueue 稳定复现 `store: revision is older than the stored desired state: got 1, stored 5`。API 返回 409 `conflict`，用户看到失败但数据已变 |
| B10 | P2 | `render/bird/bird.go:96-98` | `roa4/roa6 table` 声明后**从不填充**（无 `protocol rpki`/`static`），`roa_check` 恒 `ROA_UNKNOWN` → "roa invalid" 过滤永不生效 | 生成的 `policy.conf` 只有两行声明；全仓 grep `rpki\|protocol static` 无生产代码。控制面算了 ROA 却不下发 |
| B11 | P2 | `portal/auth.go:83-116` | `/setup` 引导 TOCTOU：两个并发 POST 都能看到 `CountUsers()==0` | 改密/建号都走 `CreateUser`，第二个会撞唯一约束返回错误，但第一个已建管理员 |
| B12 | P2 | `pages.go:124-133` | 模板执行错误被丢弃 → 半截页面以 200 返回 | `_ = page.ExecuteTemplate(...)`；`.Sessions`/`.Peers` 中任一模板 panic 都会静默 |
| B13 | P2 | `store/sessions.go:223-228`、`store/audit.go:69` | `truncate` 按字节截断，可切断 UTF-8 多字节 | `User-Agent`（200 字节）、`detail`（1000 字节）最易命中；落库后 JSON 序列化会出现 U+FFFD |
| B14 | P2 | `pages.go:104-121` | `formatWhen` 用**服务器本地时区**且不标注 | 容器默认 UTC 时全部时间显示为 UTC 却无标记；`Asia/Shanghai` 主机则显示本地时间，跨部署不可比 |
| B15 | P3 | `protocol/protocol.go:57-59`、`worker/worker.go:149-152` | `Work.Deadline()` 在 `DeadlineUnixMilli==0` 时返回 1970 而非 `IsZero()` | 目前被 `Validate()`（要求 `>0`）挡住，属防御性缺陷；任何绕过 Validate 的调用方会拿到过期 deadline |
| B16 | P3 | `store/users.go:213-215` | `LIKE '%'||q||'%'` 未转义 `%`/`_` | 非 SQL 注入（参数化），但用户搜 `%` 会全表命中；`admin/users` 过滤器语义错误 |

### 3.2 鉴权与越权

| # | 级别 | 位置 | 问题 | 依据 |
| --- | --- | --- | --- | --- |
| B17 | **P1** | 见 B4 | 见 B4（ASN 绑定自报 + 任意节点写权限） | 已实测 |
| B18 | P2 | `portal/auth.go:44-58` | `withSameOrigin` 对**既无 Origin 也无 Referer** 的 POST 放行 → CSRF 只靠 `SameSite=Lax` | 注释自称"browsers always send Origin"，但 `<a target>` 导航、`no-referrer` 策略、部分客户端会省略；会话 Cookie 是 Lax 而非 Strict |
| B19 | P2 | `auth/kioubit/kioubit.go:127-129`、`portal/user.go:130-142` | 签名 token 在 60 s 窗口内可重放；只消费了 `state` challenge，未消费 `params` | `maxAge` 仅做时间窗校验，无 nonce 表；同一 `params+signature` 在 60 s 内可重复换会话 |
| B20 | P2 | `portal/auth.go:457-463` | `clientIP` 只取 `RemoteAddr`，忽略 `X-Forwarded-For` | 反代部署下审计日志里所有 IP 都是 127.0.0.1，无法追责；且会话列表的"来源 IP"失去意义 |
| B21 | P3 | `portal/admin.go:89-105` | 管理台 Basic auth 只比对**密码**，忽略用户名；`ConstantTimeCompare` 泄露长度 | 与静态 token 等价的旁路，功能上可接受，但用户名任意、长度可测 |
| B22 | P3 | `portal/api.go:119-157` | 静态 token 与用户会话并存，`Legacy` 主体无 `User.ID`，多处靠 `p.User.ID == ""` 兜底 | 兜底分散在 `api_account.go:133,204`、`api_admin.go:106,110,130`，新增端点极易漏判 |

### 3.3 并发与资源

| # | 级别 | 位置 | 问题 | 依据 |
| --- | --- | --- | --- | --- |
| B23 | P2 | `store/store.go:144-180` | 进程级 `writeMu` + `MaxOpenConns(1)`：所有写串行，且**读也共用同一连接** | 实测 `/healthz` 22k rps vs `/portal` 3.6k rps；并发 ×8 吞吐仅 ×1.37 |
| B24 | P2 | `store/sessions.go:107-112`、`store/tokens.go:137-139` | 读路径每 60 s 触发一次 `UPDATE`（last_seen / last_used） | 读请求拿写锁；API 令牌脚本高频调用会与业务写互相阻塞 |
| B25 | P2 | `apply/state.go:96-108` | `hashFile` 用 `io.Copy`，每文件新建 32 KB 缓冲；`Observe()` 被调 2–3 次/work | 实测 500 对端单次 Observe 33.8 MB 分配 |
| B26 | P3 | `agentapi/server.go:382-392` | `notify` map 只增不删（每节点一个 chan） | 节点删除后 chan 永驻；数量受节点数约束，非泄漏级 |
| B27 | P3 | `store/schema.go:54-65` | `jobs` 表无 `node_id` 外键（而 `node_runtime` 有） | 删节点后 `jobs`/`dead` 行成为孤儿，`pruneDeadLocked` 只按节点裁剪 |
| B28 | P3 | `store/housekeeping.go:11-48` | 只清理 sessions/challenges/idempotency，**不清 `audit_log`**；失败登录每次写一行 | 登录洪水 → 审计表无限增长，且 `stats.go` 每次都 `COUNT(*)` 全表 |

### 3.4 注入面

| # | 级别 | 位置 | 结论 | 依据 |
| --- | --- | --- | --- | --- |
| B29 | — | `render/bird/bird.go:150-175`、`render/wireguard/wireguard.go:39-55` | **BIRD/WireGuard 配置注入：未发现可利用路径**（已逐条核对） | 过滤器名/协议名来自 `peer.Iface`（sha256 派生）；`neighbor`/`source address` 来自 `netip` 格式化；`description` 经 `escapeDescription` 去引号去反斜杠且 `hasControlCharacters` 禁控制符；`bird.Options.validate()` 拒 `"`/`\r`/`\n` 的 `ConfigDir`；每文件有 `# Managed by` 头校验 |
| B30 | P3 | `render/header.go:25-38` | `Header` 用 `; ` 拼接且不转义，安全性完全依赖调用方先校验 label | `node.Name` 过 `ValidLabel`、`peer.ID` 过 `idPattern`，当前安全；但 `attrs` 是对外参数，新增字段时易漏 → 建议在 `Header` 内部强制 `ValidLabel` |
| B31 | P3 | `snapshot/store.go:94-97` | `git` 参数注入有防护（拒 `-` 前缀/空白/超 128 字节） | `Resolve` 已校验；`LoadAt` 用 `exec.CommandContext` 且不经 shell，安全 |
| B32 | P3 | `registry/roa/roa.go:175-201` | ROA 拉取无 `MaxBytesReader` 前置（靠 `ParseJSON` 内 `LimitReader 64 MB`）+ `client.Timeout` 默认 30 s | 内存上限受控；但 64 MB JSON 解到 `any` 会放大到 ~2 GB（见 2.5 的 87 MB/2.9 MB 比例），**存疑**为可打爆内存的路径 |
| B33 | P3 | `whois/whois.go:46-50` | whois 查询字符白名单（拒 `<= ' '` 与非 ASCII），无注入 | 已核对 |

### 3.5 分页 / 幂等

| # | 级别 | 位置 | 问题 |
| --- | --- | --- | --- |
| B34 | P2 | `portal/api.go:277-293`、`portal/api.go:315-340` | `listNodes`/`listPeers` **先全量取回再内存切片**；`listPeers` 还要全量过滤 ASN → 分页只是"响应分页"，DB 侧无 LIMIT |
| B35 | P3 | `portal/admin.go:216` | `NextOffset` 无条件计算，`HasMore=false` 时页面上仍有"下一页"入口（`admin_audit` 同理 `:497`） |
| B36 | P3 | `portal/api.go:190-208` | `offset` 无上限，`slicePage` 先判 `offset>=len` 才计算 `end`，当前无溢出；但 `offset` 极大时仍走全表扫描 |
| B37 | P2 | 见 B8 | 幂等并发缺陷 |

### 3.6 租约与重试

| # | 级别 | 位置 | 问题 | 依据 |
| --- | --- | --- | --- | --- |
| B38 | P2 | `agentapi/server.go:252-274`、`store/jobs.go:99-173` | 报告丢失即整节点停摆至租约到期（75 s） | `Lease` 在 running 未过期时直接返回 false，即使已有更新的 pending；实测：`next` 取走任务后不报告，后续 `reconcile` 在 75 s 内拿不到新工作 |
| B39 | P2 | `store/jobs.go:424-449` | 最坏恢复时间 = 5 次尝试 × 75 s 租约 + 退避(1+2+4+8 s) ≈ **390 s** 才进死信 | `maxAttempts=5`、`LeaseTTL=75s`、`defaultBackoff` 上限 30 s（`store.go:134`/`queue.go:88`） |
| B40 | P3 | `agentapi/server.go:226-275` | 长轮询唤醒用共享 buffered chan，可能读到"别人的"信号后空转一轮 | 每次空转会重新 `Lease`（1.3 ms DB 往返），有界但可放大 |

### 3.7 时间与时区

| # | 级别 | 位置 | 问题 |
| --- | --- | --- | --- |
| B41 | P2 | 见 B14 | 展示层用服务器本地时区且不标注 |
| B42 | P3 | `store/*` 全线 `UnixMilli`；`job` 用 `not_before_ms`/`lease_expires_ms` | 存储全 UTC 毫秒（正确），但 `agentapi` 下发的 `DeadlineUnixMilli` 用**服务端时钟**计算，agent 用**本机时钟**比较（`worker.go:149-153`）→ 时钟漂移直接表现为"deadline 立即过期"或"永不过期"，无时钟偏移告警 |
| B43 | P3 | `auth/kioubit/kioubit.go:126-129` | `time.Unix(int64(issuedSeconds), 0)`：`issuedSeconds` 为极大浮点时 int64 转换溢出（**存疑**，Go 规范下行为未定义） |

### 3.8 边界输入

| # | 级别 | 位置 | 问题 |
| --- | --- | --- | --- |
| B44 | P3 | `desired/build.go:285-294` | `nextFreePort` 每次从 `base` 重扫，N 个对端 O(N²)；端口池耗尽时该 peer 被**静默剔除**并在 `problems` 里出现，但 API 只在 `dispatch.problems` 暴露 |
| B45 | P3 | `portal/user.go:460-475` | 节点申请只校验"绝对路径"，不校验 `bird_config_dir` 不含引号/换行 → 直到渲染期（`bird.Options.validate`）才报错，错误发生在 dispatch 而不是表单提交 |
| B46 | P3 | `portal/api.go:539-558` | `parsePeer` 不校验 `node_id` 非空，空值一路走到 `Store.Node("")` 才返回 404 |

---

## 4. 打磨清单

### 4.1 UI 一致性（对照 `frontend-ui-spec.md` 的 MUST 规则）

| # | 严重度 | 位置 | 问题 | 落点 |
| --- | --- | --- | --- | --- |
| U1 | 高 | `layout.html:253` + 配色 | `.btn-primary` = 白字 `#ffffff` on `#1688f8`，对比度 **3.55:1**，低于 4.5:1 | 主色压深到 ≥4.5:1（如 `#0b6fd4`），或主按钮改深底浅字 |
| U2 | 高 | `layout.html:19` `--ds-color-text-muted: #8a919d` | 白底 **3.17:1**、`#f6f7f9` 上 **2.96:1**；而 `.muted`（`layout.html:284`）用于空态正文、`.badge` 之外的次要文案 | 提到 ≥4.5:1（如 `#6b7280` → 4.83:1） |
| U3 | 高 | `layout.html:110` | 正文链接只有颜色（`--ds-color-accent` 3.55:1）无下划线 → WCAG 1.4.1 "仅用颜色传达" | `a:not(.btn):not(.nav a)` 加 `text-decoration: underline; text-underline-offset: 2px` |
| U4 | 高 | `layout.html:258` `.btn-inline { min-height: var(--ds-size-32) }` | 32px，违反"可点击元素最小命中区 44×44px"（规范 3.5/§540） | 视觉保持 32px，但用透明伪元素补足命中区（规范明确允许），或直接改 44px |
| U5 | 中 | `layout.html:157,188` | `[data-theme="dark"] .card/.stat` 在组件内写主题分支，违反"主题差异只通过覆盖变量实现，禁止 `.dark .component` 色值分支"（规范 §35-39）；且 `--ds-shadow-card: none` 已覆盖，这两条是冗余 | 删除这两条规则 |
| U6 | 中 | `layout.html:12,14,80,82` | `--ds-color-surface` 与 `--ds-color-surface-1`、`--ds-color-surface-subtle` 与 `--ds-color-surface-2` 同义并存，违反"同一语义只保留一个变量名" | 保留 `-surface`/`-surface-subtle`，把 `-1/-2` 改成别名后逐步淘汰引用 |
| U7 | 中 | `layout.html:77-100` | 深色主题 30 行变量 + 4 条规则**无人可达**（见 X11） | 要么加 `data-theme` 切换 + `prefers-color-scheme`，要么整段删除 |
| U8 | 低 | 13 个模板内 24 处 `<th>`，0 处 `scope="col"` | 表头与单元格无语义关联 | 批量补 `scope="col"`（`portal.html:14`、`account.html:55` 等） |
| U9 | 低 | `layout.html:233` | `textarea { min-height: var(--ds-space-12) }`、`layout.html:287` `border-left: var(--ds-space-1)` | 用间距变量表达尺寸/边框宽度，属变量语义误用；新增 `--ds-size-*` / `--ds-border-width-*` |
| U10 | 低 | `layout.html:197,275` | `tabular-nums` 已覆盖 `.stat-value`/`.num`/`code`，但 `portal.html:22` 的状态列、`admin_dashboard` 的计数未加 `.num` | 逐列核对：凡数字列统一加 `.num` |

### 4.2 错误信息可操作性

| # | 位置 | 问题 | 落点 |
| --- | --- | --- | --- |
| E1 | `portal/auth.go:486-497` | `humanUserError` 未覆盖 `password.ErrWeak` 之外的口令错误 → 直接把英文 `password must be between 10 and 200 characters` 透给中文界面 | 在 `humanUserError` 里加 `password.ErrWeak` 分支，返回中文"密码需 10–200 个字符" |
| E2 | `portal/api_errors.go:113-131` | `ErrInvalid` 原样返回，带 `portal:`/`desired:` 前缀（如 `portal: peer public key must be ...`） | 统一剥前缀，并把字段名映射为中文/`details.field` |
| E3 | `store/jobs.go:56` | 409 文案 `store: revision is older than the stored desired state: got 1, stored 5` 直接出给用户（B9 场景） | 映射为"配置正在被另一次修改，请重试"，并在服务端自动重试一次 |
| E4 | `control/pipeline/pipeline.go:137` | `apply failed in phase %s: %s` 把整段命令输出塞进 `message` | 只回 `code`，完整输出放 `details.output` |
| E5 | `portal/api.go:91` | `recoverAPI` 返回 `internal error` 且不记日志（B13 的可观测性面） | 记录 `request_id` + stack 到 slog，响应里回 `request_id` |
| E6 | `apply/apply.go:304-311` | `apply: %s is empty` / `missing header` 等运维语义错误直接出现在 `report.output` | 在 agent 日志侧加"下一步该做什么"（如"确认控制面版本与 agent 一致"） |

### 4.3 空态与加载态

| # | 位置 | 问题 | 落点 |
| --- | --- | --- | --- |
| S1 | `portal.html:43-45` | 无启用节点时 `<select>` 为空但表单仍可提交 → 浏览器原生提示，非可操作文案 | 无启用节点时渲染"暂无可用节点，请先提交节点申请"并禁用提交 |
| S2 | `portal.html:25`、`account.html:66,97` | 删除/退出类按钮无二次确认，且无提交中禁用 → 重复点击触发 B8/B9 | 加 `onsubmit` 确认 + `disabled` 状态（或服务端 PRG + 幂等键） |
| S3 | 全站 | 无加载态（服务端渲染可接受），但 `POST /admin/node-requests/{id}/approve` 直接 200 渲染（`admin.go:340-357`）→ 刷新会重复审批 | 改为 303 + `notice` 查询参数（`redirectAdmin` 已有能力） |
| S4 | 全站 | 错误提示在页面顶部，字段本身不高亮、无 `aria-describedby`/`aria-invalid` | 表单错误时给对应 `input` 加 `aria-invalid="true"` 与 `aria-describedby="err-id"` |

### 4.4 键盘与无障碍

| # | 位置 | 问题 | 落点 |
| --- | --- | --- | --- |
| A1 | `layout.html:326-339` | 无 skip link | `<a class="skip" href="#main">跳到主内容</a>` + `main id="main"` |
| A2 | `portal.html:3-4`、`account.html:2-3` | `notice`/`notice-error` 无 `aria-live` → 屏幕阅读器不播报操作结果 | 加 `role="status"`（成功）/`role="alert"`（失败） |
| A3 | `layout.html:111` | 只有 `:focus-visible` | 已有，但 `.nav a`/`.tabs a` 无 `:focus-visible` 背景强化，深色下焦点环与 `accent` 同色易混 | 焦点环用独立 `--ds-color-focus` 值（当前等于 accent） |
| A4 | 24 处 `<th>` | 见 U8 | 同 U8 |
| A5 | `portal.html:73-75` | `.check input { min-height: 24px }`（`layout.html:235`），checkbox 命中区 24×24 | 通过 label 补足命中区，或 `.check { min-height: 44px }` |
| A6 | 全站 | 无 `lang` 之外的 i18n 标记；错误文案中英混排（E1） | 统一中文，术语表固定 |

### 4.5 文档与自检脚本缺口

| # | 位置 | 问题 | 落点 |
| --- | --- | --- | --- |
| D1 | `docs/completeness-gap.md`（91 行） | 整篇描述 `fc2e17f` 之前的状态（"单二进制无/注册无/审计无"），与代码矛盾 | 删除或改写为"已关闭/仍开放"两栏 |
| D2 | `control/httpapi/server.go:1-6` | 包注释"At this stage it only exposes liveness; portal, API and node transport handlers are added by later phases"已过时 | 随 X6 一起处理 |
| D3 | `Makefile:12` | `.PHONY` 漏 `test-bird`、`test-bench` | 补全；新增 `bench:` 目标跑 `go test -bench . -benchmem` |
| D4 | `Makefile:21` | `all: lint test build` 不含 `vet` | 加 `vet`（`go vet` 当前 0 issue，加上不会破） |
| D5 | `.github/workflows/ci.yml:10-24` | 无 `-race`（ubuntu runner 有 gcc，可跑）；无 benchmark/性能预算 job；无前端 lint（本仓库无前端产物，应显式声明"无前端构建链"以免误判遗漏） | 加 `go test -race ./...` 与 `go test -bench . -run '^$'`（仅记录不设阈值） |
| D6 | `internal/perf/budget_test.go:136` | 计时敏感测试混在默认 `go test ./...` 里（预算 20–30× 余量，风险低但 CI 抖动存在） | 加 `testing.Short()` 跳过（已有）并在 CI 显式 `-short`，或独立 job |
| D7 | `scripts/drill.sh` | 只覆盖"建节点→建对端→apply→备份→恢复"，不覆盖账户注册/登录/幂等/511 上限/BIRD 解析（无 bird 时静默跳过） | 增补：注册→登录→同 key 重放→断言只建 1 个对端；511/512 边界断言；无 bird 时输出显式 SKIP 行 |
| D8 | `scripts/quickstart.sh:12` | 默认 `DATA_DIR=$ROOT/data`，把运行数据写进仓库目录 | 改默认 `$HOME/.local/share/dn42-autopeer`，并在 `.gitignore` 确认 `data/` 已忽略 |
| D9 | `portal/templates/layout.html` | 无 320/375/768/1024/1440 五档换行的检查手段（规范 §824 MUST） | 加 `scripts/ui-check.sh`（静态断言 `--ds-*` 用量、44px、无硬编码色值）+ 手工五档截图清单 |
| D10 | `docs/api.md` | 未记录 409 `stale_revision`/`idempotency_conflict`、511 对端上限、`X-Request-Id` 之外的重试语义 | 补"限制与错误码"一节 |

---

## 附：按"投入/收益"排序的最小改动集（每条都可独立提交）

1. 去掉文件头里的 `revision=`（改放到 agent 本地 state），恢复最小差异 → 直接消掉 B1 的整节点重启（P0，最小改动）。
2. `RequestFor` 前先过滤 `MaxFiles`，并把 `CreatePeer` 的入库与 reconcile 放进同一失败域（超限时回滚入库）→ 消掉 B2（P0）。
3. 给 `apply.Options.Checker` 接线 `bird -p`（`cli/agent.go` 一处 + `apply` 的 staged tree）→ 消掉 B3（P1，约 20 行）。
4. `validatePeer` 增加"peer.ASN != node.ASN"和"peer_address 在本节点唯一"→ 消掉 B5/B6（P1，约 15 行 + 一个唯一索引）。
5. 注册/建对端前强制 Kioubit 或管理员审批 → 消掉 B4（P1，产品决策 + 约 40 行）。
6. `roa.ParseJSON` 改 typed struct + 用 `netip.Prefix.Compare` 排序 → 87 MB→个位数 MB、172 ms→~20 ms（2.5 的 30% 分配来自排序键）。
7. `hashFile` 改复用 buffer + `Observe` 合并为一次 → 500 对端 Observe 34 MB→0.2 MB。
8. 删除 X1/X2/X5/X6/X7/X8/X9/X10（~300 行，零风险）+ 评估 X3/X4（~380 行，需改 5 个测试文件）。
