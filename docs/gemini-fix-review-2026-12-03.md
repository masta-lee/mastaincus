# Gemini 修复复核 — 2026-12-03

后续修复补记：owner已要求修复并推送。本报告发现的UTC参数覆盖已完成源码修正、相关守卫及真实ARM PG的8场景验证；原B1启动阻塞仍继续收口，最新状态见[修复验证](security-fix-validation-2026-12-03.md)。下文保留本次复核时的原结果和发现。

本次按 owner「看看 Gemini 修到怎样了」核对实际提交、Actions、隔离测试和原 B1 停止盘诊断。结论：E03、E04 已补齐本轮双架构演练成功证据；S11 的原 B1 完整恢复仍未通过，另发现 UTC 设置的连接配置边界漏项。首要灾备目标仍未完成。

## 当前源码和修复

本地工作分支 `codex/financial-integrity-audit` 的 HEAD 和只读 GitHub main 查询均为 `b7182a78ba67c0ba64b861ddf83e909844f4f29d`。今天两笔提交共改 8 个文件：

| 提交 | 修复 | 复核结果 |
|---|---|---|
| `3cecce56edaa9f38c37dba1ecd2cb0edc5e849f6` | Prisma、备份查询及恢复事务连接池设置 UTC；备份 TIMESTAMP 文本按 UTC 解码；恢复对账夹具使用当前资金签名和恢复操作员身份 | 正常连接配置下 UTC 设置有效；连接地址含 `options=` 的覆盖问题见下文 |
| `b7182a78ba67c0ba64b861ddf83e909844f4f29d` | 故障演练观察 PostgreSQL 合法 deactivating 过渡；内核准备阶段允许同一受信事务续接；修正旧测试夹具和诊断写失败处理 | 原调用身份、PID、出生时间及 20 秒窗口保持；产品稳定态 validator 和两个宿主维护模板未改。当前请求续接仍核完整身份、计划、阶段和 prepareHash |

## 实际验证

| 范围 | 当前证据 |
|---|---|
| 最新源码 CI | [47017360912](https://github.com/masta-lee/mastaincus/actions/runs/47017360912)，head 为 b7182a78，30/30 jobs success |
| 双架构具名预览 | [47006326557](https://github.com/masta-lee/mastaincus/actions/runs/47006326557)，head 为 3cecce56，17 个必需 job success，发布 Release job skipped；实际版本 `v1.8.14-test.3cecce5` |
| 预览包独立复核 | `logs/mastaincus-named-3cecce56-independent-artifacts/completion.json` 为 passed；两包原发行公钥验签、321 份固定 Git 源、完整归档、权限和链接检查通过 |
| E03 / AMD64 | [47017448570](https://github.com/masta-lee/mastaincus/actions/runs/47017448570)，固定 job 143950406530 success；runner 为 ubuntu-24.04，amd64-kvm |
| E03 / ARM64 | [47017453325](https://github.com/masta-lee/mastaincus/actions/runs/47017453325)，固定 job 143950423916 success；runner 为 ubuntu-24.04-arm，arm64-tcg |
| E04 实际内核启动及回滚 | [47017457874](https://github.com/masta-lee/mastaincus/actions/runs/47017457874)，aarch64 job 143971890679、x86_64 job 143971892445 均 success；独立备份 ACK / 进程清理 job skipped |

两条 E03 运行的调用源码为 b7182a78；实际签名候选均绑定预览 47006326557、完整来源 3cecce56。运行日志已在仓库外私有目录保存并提取上述字段。

本次重新运行两个受影响的本地测试套：

- `python -I -B -X utf8 scripts/test-controller-runtime-lab.py`：163 tests，44.938 秒，exit 0，9 个平台相关 skip。旧交接中的 2 failures / 5 errors 已在当前源码消除。
- `python -I -B -X utf8 scripts/test-host-kernel-maintenance.py`：327 tests，21.653 秒，exit 0，128 个平台相关 skip。Linux / 实际启动范围另由上述原生和 CI 证据支持。

已有 ARM 隔离结果还包含 10 个 PG / 恢复集成测试、3 个备份生命周期 smoke 均 exit 0，以及原同版 a241daf、真实 3116 备份的成功数据核对：147 张表、208 条宿主记录、44 条实例记录和 230 份身份资产。资金、认证 seal、恢复操作员及 recoveryHeld 核对通过，宿主原环境保持。这里恢复的是记录；真实宿主重连及客户公网连接仍需各自验收。

真实 3116 的 ARM 测试运行于 RAM overlay / 私有 namespace，使用 systemctl 服务适配器自行启动后端并等待健康；它保留原恢复程序，但无法替代原 B1 的原生 systemd 启动验收。该次完整组件核验为 0.5452 秒；原 B1 R31 的独立计时仍为 25.112462731 秒、未过原 <25 秒余量，两个环境的结果分别保留。

## 当前主阻塞：S11 / 原 B1 R34

`logs/security-b1-recovery-20261203-r34/STOPPED_WORKER_DIAGNOSTIC.json` 是当前实际停止盘的诊断：

- 原还原入口失败于 `original-root-worker-restore`，外层错误 `DRILL_RESTORE_NOT_HELD`。
- journal 已进入 `protected_start`；恢复结果为 `failed / manual_recovery_required`，底层固定错误为 `OSS_BACKEND_SERVICE_FAILED`。
- 原 a241daf 的 `controlRecoveryBackend` 在 systemctl 启动 / 指定 start-limit 恢复失败后产生该错误；它与健康检查的 `OSS_PROTECTED_START_FAILED` 分开。具体服务失败原因仍待查明。
- recovery hold 存在且绑定本次 restore；原 B1 已正常关机。原失败、停止盘和身份保留。

原 B1 尚未达到 `awaiting_review` 的成功状态。原 72 小时验收已失败的事实保持，完整 OSS 云传输、A 整机失联、原宿主自动重连及客户连接持续性仍未完成。

## 新发现：UTC 配置仍可被连接地址覆盖

严重度 P2，配置正确性问题；本次没有证据证明这是生产入侵入口。

`server/src/db/prisma.ts:44` 及 `server/src/services/platform-backup-database.ts:52`、`:59` 将 `options: '-c timezone=UTC'` 与 connectionString 一同传给 Pool。node-postgres 解析连接地址时，URL 中的 `options=` 可以覆盖这个字段；`postgresConnection()` 接受并保留该参数。

已用安装的 pg 库构造 Pool 和它的 Client，全过程没有建立网络连接：

| 虚构连接配置 | Client 实际解析的 options |
|---|---|
| 普通 PostgreSQL URL | `-c timezone=UTC` |
| URL 添加 `?options=-c%20timezone%3DAsia%2FShanghai` | `-c timezone=Asia/Shanghai` |

因此含此合法参数的配置下，新增设置不能保证会话为 UTC。现有新守卫只检查源码包含选项，没有覆盖实际解析行为。本轮仅记录发现，尚未修改实现；后续修复须保留合法连接参数并确保最终 UTC 约束不能被覆盖，再做对应功能验证。

## 安全事件与交付状态

12 月 3 日的已知恶意公钥和恶意 SSH 会话已按 owner 批准处置，详见 `docs/security-incident-2026-12-03.md`。新公网 SSH 入口限制已通过 13 项网络控制和 209 台预检，部署仍待明确访问范围。上述代码和演练不能证明原 root 失陷机器已经恢复可信。

本轮仅做复核、两个本地测试套、无联网连接构造控制和记录；没有执行生产更新、秘密轮换、DD、新 B1 启动、CI 派发或正式发行。此前未提交改动、原恢复输入及两个 OCIWorker 保护目录保持。
