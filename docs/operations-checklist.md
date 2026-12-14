# dn42 Autopeer 升级、回滚与故障演练 Checklist

适用于 `control`（控制面）与 `agent`（路由器侧）两个进程。命令里的路径与
systemd 单元取自 `deploy/systemd/`。每一项都写成「执行 → 观察」，观察不到预期
结果就不要继续下一步。

约定：

- `CONTROL` = 控制面 HTTPS 地址（如 `https://peer.example.net`）
- `ADMIN_TOKEN` = `-api-token` 的值
- `DB` = `/var/lib/dn42/control.db`
- 发布产物来自 `make release` / `scripts/release.sh`（`dist/`，含 `SHA256SUMS`）

## 0. 每次变更前都要做

- [ ] `systemctl status dn42-control dn42-agent` 均为 active，且 `journalctl -u dn42-control -n 50` 无 error。
- [ ] 记录当前版本：`dn42-control -version`、`dn42-agent -version`（输出形如
      `0.1.0 (commit abc1234, built 2026-12-15T00:00:00Z)`）。
- [ ] 记录关键指标基线：`curl -s $CONTROL/metrics | grep -E 'dn42_(queue_depth|dead_letters|registry_ready|apply_failures_total)'`。
- [ ] 备份数据库：`sudo -u dn42 ./scripts/backup.sh $DB /var/backups/dn42`
      （在线快照，`VACUUM INTO` + `integrity_check` + `.sha256`）。
- [ ] 备份 agent 状态：`data_dir/state.json` 与 `data_dir/backup/`。
- [ ] 确认磁盘余量：`df -h /var/lib/dn42 /var/lib/dn42-agent /etc/bird/dn42`。

## 1. 升级 checklist（控制面先行，agent 随后）

产物校验：

- [ ] 解压到新目录（不要覆盖正在运行的二进制）：
      `tar -xzf dn42-release.tar.gz -C /opt/dn42/releases/0.1.0`。
- [ ] `cd /opt/dn42/releases/0.1.0 && sha256sum -c SHA256SUMS` 全部 OK。
- [ ] `./dn42-control -version` 与 `./dn42-agent -version` 的 commit/build 与发布记录一致。

控制面：

- [ ] 完成第 0 节备份。
- [ ] `systemctl stop dn42-control`。
- [ ] `install -m 0755 dn42-control /usr/local/bin/dn42-control`（旧文件已由发布目录保留）。
- [ ] `systemctl start dn42-control`。
- [ ] `dn42-control -version` 为新版本。
- [ ] `curl -fsS $CONTROL/healthz` 返回 ok；`/metrics` 中 `dn42_registry_ready 1`。
- [ ] `journalctl -u dn42-control -n 30` 无 `registry initial load failed`、无迁移报错。
- [ ] 用管理 API 触发一次对账：`curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" $CONTROL/api/v1/nodes/<id>/reconcile`，HTTP 200。
- [ ] `dn42_queue_depth{node="<id>"}` 在 agent 拉取后回到 0。

agent（可逐台滚动）：

- [ ] `systemctl stop dn42-agent`；确认 `wg show` 中隧道随配置保持或按预期下线（agent 不主动删接口）。
- [ ] `install -m 0755 dn42-agent /usr/local/bin/dn42-agent`。
- [ ] `systemctl start dn42-agent`；`dn42-agent -version` 为新版本。
- [ ] `journalctl -u dn42-agent -n 30` 出现 `agent started`，无 401/TLS 错误。
- [ ] 等待一次 apply：`dn42_apply_success_total{node="<id>"}` 增长或 `dn42_apply_unchanged_total` 增长。
- [ ] `wg show` 隧道存在、`birdc show protocols` 中 `dn42_*` 为 up（或 Established）。
- [ ] `dn42_drift_reports_total` 不增长。

收尾：

- [ ] 观察 30 分钟：`dn42_apply_failures_total`、`dn42_dead_letters`、`dn42_lease_reclaimed_total` 无异常增长。
- [ ] 保留上一版本发布目录，直到下一次升级窗口。

## 2. 回滚 checklist

触发条件：升级后 `/healthz` 不通过、`dn42_registry_ready` 持续 0、apply 失败率上升、
控制面无法加载数据库，且 15 分钟内无法定位。

- [ ] 记录现场：`journalctl -u dn42-control --since '-30min' > /var/tmp/control-before-rollback.log`；
      `cp $DB /var/tmp/control-before-rollback.db`（不要用恢复覆盖现场）。
- [ ] `systemctl stop dn42-control`。
- [ ] `install -m 0755 /opt/dn42/releases/<old>/dn42-control /usr/local/bin/dn42-control`。
- [ ] 数据库回退仅在确认迁移/数据损坏时执行：
      `sudo -u dn42 ./scripts/restore.sh /var/backups/dn42/control-<stamp>.db $DB`
      （脚本会把现有库移到 `control.db.pre-restore.<stamp>`，可再次 `mv` 回去）。
- [ ] `systemctl start dn42-control`；`-version` 回到旧版本；`/healthz` 200。
- [ ] agent 无需回滚：协议版本固定为 1，旧控制面与新 agent 的请求/响应兼容；
      若仍异常，按第 1 节滚动回退 agent 二进制。
- [ ] 对每个节点 `reconcile` 一次，确认 revision 单调递增且队列排空。
- [ ] 复盘：把失败版本、失败阶段（precheck/stage/commit/activate/verify/rollback）、
      指标与日志片段补进本文件。

## 3. 故障演练 checklist

每季度至少演练一次；演练在维护窗口内进行，逐项勾选并记录时间。

### 3.1 控制面整机不可用

- [ ] 停 `dn42-control`（`systemctl stop`），保持 agent 运行。
- [ ] 观察 `journalctl -u dn42-agent`：长轮询失败后按退避重试，进程不退出。
- [ ] 在门户/管理 API 侧确认写请求失败（连接拒绝），无半提交数据。
- [ ] 恢复控制面；agent 在下一轮轮询内自动恢复，`dn42_queue_depth` 回落。
- [ ] 若停机超过租约 TTL（75s），确认 `dn42_lease_reclaimed_total` 增长且任务被重新入队。

### 3.2 agent 离线

- [ ] 停 `dn42-agent`，在门户新增一个对端。
- [ ] `dn42_queue_depth{node}` = 1，`dn42_work_leased_total` 不增长。
- [ ] 重启控制面，确认 pending 任务仍在（SQLite 持久化）。
- [ ] 启动 agent，任务在 75s 内被租用并完成，队列归零。

### 3.3 token 失效/轮换

- [ ] 后台 `/admin` 或 `POST /api/v1/nodes/<id>/rotate-token` 轮换 token。
- [ ] 旧 token 的 agent 收到 401，`journalctl` 有 unauthorized，不入队新任务。
- [ ] 更新 `agent.json` 并重启 agent，轮询恢复，`dn42_work_leased_total` 重新增长。

### 3.4 托管文件被手工改坏（漂移）

- [ ] 在 agent 上改一行 `/etc/bird/dn42/peers/<iface>.conf`。
- [ ] 下一次对账/apply 后 `dn42_drift_reports_total` 增长。
- [ ] 文件被重写为期望内容，`dn42_apply_success_total`（或 `dn42_apply_unchanged_total`）增长。
- [ ] 反面用例：删除文件上的 `# Managed by dn42-control;` 头后，agent 不再接管该文件（保护运维自有配置）。

### 3.5 registry / ROA 源不可用

- [ ] 断开 registry 远端或改错 `-roa-file` 路径后重启控制面。
- [ ] `dn42_registry_ready 0`，启动日志为 degraded；对端变更返回 503，as-set 对端被拒绝。
- [ ] 恢复源后无需重启，下一次 refresh 成功后 `dn42_registry_ready` 回到 1。
- [ ] 已有节点仍按上一代 Facts 正常对账（失败不换代）。

### 3.6 agent 上磁盘满 / 权限错

- [ ] 把 `/etc/bird/dn42` 改为只读（`chattr +i` 或改属主）。
- [ ] 新增对端：apply 失败，`dn42_apply_failures_total{phase="stage"}` 或 `commit` 增长；
      `node_runtime` 保持旧 revision，生产文件不出现半成品。
- [ ] 报告里 `reverted=true`（或明确记录 rollback 失败）；恢复权限后 `reconcile` 收敛。
- [ ] `state.json` 与 `backup/<revision>/` 保留现场，供复盘。

### 3.7 BIRD 配置被拒（生成器回归）

- [ ] 用 `scripts/bird-check.sh` 或 `BIRD=bird go test ./internal/render/bird` 复现。
- [ ] 在预发节点先用 `bird -p -c <node.conf>` 解析，再发布；解析失败不得上线。
- [ ] 若已上线且 `activate` 阶段失败：确认 `wg-quick`/BIRD 已回滚到上一版本文件，
      `birdc show protocols` 中旧会话仍在。

### 3.8 数据库损坏 / 误删

- [ ] 停止控制面；`sqlite3 $DB 'PRAGMA integrity_check;'` 不为 `ok` 时禁止启动。
- [ ] `./scripts/restore.sh /var/backups/dn42/control-<stamp>.db $DB`。
- [ ] 启动后核对 `nodes`/`peers` 数量、各节点 revision、`dn42_registry_ready 1`。
- [ ] 对每个节点 `reconcile`，确认 revision 递增且 apply 成功。
- [ ] 完整演练可直接跑：`sudo ./scripts/drill.sh`（见下）。

## 4. 本轮实测记录（2026-12-15）

环境：Linux amd64 沙箱，Go 1.25.1，SQLite 3.46.1，BIRD 2.0.12（Debian 包解包后
`bird -p` 解析）。真实主机上的 systemd / WireGuard 数据面未在本轮执行，见第 5 节。

| 项目 | 命令 | 结果 |
| --- | --- | --- |
| 发布产物 | `VERSION=0.1.0 ./scripts/release.sh` | 6 个 `.gz`（control/agent/dn42ctl × linux amd64/arm64）+ `SHA256SUMS`；`sha256sum -c` 全 OK |
| 版本注入 | `go build -ldflags "...Version=test ...Commit=deadbeef ...Date=2026-12-15T00:00:00Z"` | `-version` 输出 `test (commit deadbeef, built 2026-12-15T00:00:00Z)` |
| 未注入 | `go build`（无 ldflags） | `dev (commit unknown, built unknown)` |
| 在线备份 | `ARCHIVE=1 scripts/backup.sh <db> <out>`（控制面运行中） | 快照 98304 字节，`integrity_check ok`，tar.gz 1892 字节 |
| 恢复保护 | 控制面运行时 `scripts/restore.sh` | 拒绝执行，exit 1，提示 `is open by a running process` |
| 恢复 | 停止控制面后 `scripts/restore.sh` | 成功；旧库与 `-wal`/`-shm` 移到 `*.pre-restore.<stamp>`，`integrity_check ok` |
| 恢复演练 | `BIRD=bird ./scripts/drill.sh` | PASS：revision 1 → 恢复 1 → 对账 2；4 个托管文件；token 保留；队列排空；BIRD 2.0.12 解析通过 |

## 5. 未在本轮验证的项

- systemd 单元的实际启停（沙箱无 systemd）：`systemd-analyze verify` 只能检查语法层面的引用。
- WireGuard 真实隧道与 BGP 会话建立：沙箱无内核 WireGuard/BIRD 守护进程，agent 用 stub 命令执行。
- arm64 产物仅交叉编译并检查 `GOARCH=arm64`，未在 arm64 主机上运行。
- Docker/compose 镜像构建与运行：本轮未执行。
- 升级/回滚 checklist 本身是流程文档，未在真实主机上端到端走一遍。
