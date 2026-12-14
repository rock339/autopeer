# 文档索引

本目录存放 dn42 Autopeer 的运维与发布文档；入门与部署步骤在
[仓库根 README](../README.md)。

## 按目标查找

| 我想… | 文档 |
| --- | --- |
| 了解项目能力与边界 | [README · 项目简介](../README.md) |
| 从零启动（单二进制 + SQLite） | [README · 快速开始](../README.md#1-快速开始) |
| 调用 HTTP API | [api.md](api.md) |
| 从零部署 control / agent | [README · 生产部署](../README.md#6-生产部署) |
| 看全部指标与 PromQL | [runbook.md · Metrics](runbook.md#2-metrics) |
| 排障（agent 离线、apply 失败、漂移、死信等） | [runbook.md · Failure playbooks](runbook.md#3-failure-playbooks) |
| 备份、恢复、重启顺序 | [runbook.md · Restart, backup, restore](runbook.md#4-restart-backup-restore) |
| 升级、回滚、故障演练 | [operations-checklist.md](operations-checklist.md) |
| 查看完整性改造的现状对照 | [completeness-gap.md](completeness-gap.md) |
| 了解 v0.1.0 范围与已知限制 | [release-notes/v0.1.0.md](release-notes/v0.1.0.md) |
| 查看版本变更 | [CHANGELOG.md](../CHANGELOG.md) |

## 文档列表

| 文件 | 内容 | 维护者 |
| --- | --- | --- |
| [api.md](api.md) | `/api/v1` 鉴权、错误码、分页、幂等、端点与权限矩阵 | 研发 |
| [runbook.md](runbook.md) | 进程与最小部署、TLS/mTLS、systemd、compose、指标、故障处理、容量与安全说明 | 运维 |
| [operations-checklist.md](operations-checklist.md) | 变更前检查、升级/回滚 checklist、故障演练、实测记录与未验证项 | 运维 |
| [completeness-gap.md](completeness-gap.md) | 产品化底线与 v0.1.0 现状的逐项对照、实现映射与范围外事项 | 研发 |
| [release-notes/v0.1.0.md](release-notes/v0.1.0.md) | v0.1.0 范围、验证情况、已知限制、升级说明 | 发布 |
| [../CHANGELOG.md](../CHANGELOG.md) | 版本变更记录（Keep a Changelog 结构） | 发布 |
| [../VERSION](../VERSION) | 当前版本号 | 发布 |

## 约定

- 版本号在 [VERSION](../VERSION) 中维护，发布时同步更新 `CHANGELOG.md` 与
  `docs/release-notes/`。
- 发布说明只写实际验证过的内容；未验证项必须列入「已知限制」。
- 新增运维流程时优先补充 `runbook.md` 或 `operations-checklist.md`，并在本索引登记。
