# OAuth 当前授权与 Go 补丁工具链修复

日期：2026-12-14（北京时间）。源码基线为 `e09517e3b73eb3037c1656ed5c1785f2e7448f84`，独立工作区分支 `codex/security-scope-go-update`。Owner 授权修复已整理的问题、仔细复核代码，并明确要求不连接生产主控、不因本批改动造成机器池新增不可售。源码 Git/CI/main 沿 AGENTS §7.1；本批不据此执行正式发行或生产操作。

## 已修问题与范围

### C01：旧 OAuth 访问令牌没有跟随当前权限收紧

旧实现已在全新本地 PostgreSQL 16.14 和实际 TCP HTTP 接口中复现：先合法授权 `profile:read` 与 `balance:read`，再通过原 `updateOAuthClientApp()` 收回应用的余额权限，原 `/api/v1/balance` 仍返回 200。新增回归在此处以预期 403、实际 200 自然失败，原失败日志保留。

修复只改 `server/src/lib/public-api-auth.ts` 的 OAuth 认证分支：读取并验证当前应用与用户授权；拒绝缺失、已撤销或用户/应用绑定不匹配的 grant；使用令牌、应用和 grant 三者的权限交集判断本次请求，并将有效权限用于响应元数据。保留仍授权的访问能力，不通过整体撤销令牌影响无关权限。

原 PAT、Web JWT、Agent HMAC、支付、交付、机器池及写入事务保护未改。写操作继续由 `authorizePublicApiWrite()` 持锁复核当前账号、应用、grant 与令牌。读权限在请求认证时检查；没有宣称取消已在收紧提交之前通过认证的在途读取。

新增运行回归并入现有 `test:oauth-integrity`，因此继续由原 CI 的 Authentication integrity regressions 执行，无新增漏登测试入口。覆盖应用与用户授权收紧、有效权限元数据、正常保留权限、旧刷新令牌权限复核、缺失/跨用户/跨应用 grant、撤销/过期/禁用/封禁、PAT 保持，以及权限收紧提交后的八个并发读取。

### Go 工具链与五类标准库扫描告警

原扫描使用 Go 1.27.3，命中 GO-2026-6859、GO-2026-7038、GO-2026-7049、GO-2026-7051、GO-2026-7052 的符号调用链；这些仍不能机械视为五个已可利用的项目漏洞。

Agent、网关、监督器相关 CI/发行/原生验证入口统一使用 Go 1.27.5。`agent/go.mod` 保留原 `go 1.26.11` 语言与默认行为设置，通过 `toolchain go1.27.5` 选择修复后的构建工具链；读取 go.mod 的 setup-go 也采用该工具链。Alpine Incus 兼容组件的独立容器构建显式传入 `GOTOOLCHAIN=go1.27.5` 并输出实际 Go 版本，避免只更新外层 runner 而遗漏包内组件。

没有修改 Go 业务源码、Agent VERSION、备份格式、数据库迁移、平台/WireGuard/SSH 身份、签名公钥或维护 journal/hash/期限/重启屏障。原正式 tag 与资产保持。

## 本地证据

| 验证 | 结果与范围 |
|---|---|
| 旧实现回归 | 实际 HTTP 余额接口 200 与预期 403 不符，确认应用收紧缺口 |
| 修复后的 OAuth 整套回归 | 自然 exit 0；实际本地 HTTP/PG、原一次性 code/refresh、完整性封存及新增当前授权场景通过 |
| 后端 type-check | exit 0 |
| 相关清单守卫 | 22/22；公开 API、OAuth、备份/中断、机器池、内核计划与网关 |
| security-repair-guards | exit 0；原凭据、封存、恢复、签名与组件构建约束保持 |
| 测试入口检查 | 260 项清单有效，所有 server test:* 已归类 |
| Go 全模块测试 | Go 1.27.5 下通过；最终固定工具链再次运行命中缓存，前一次实际执行的自然成功记录保留 |
| 双架构 govulncheck | Linux AMD64/ARM64 各自然 exit 0、201 个协议事件、0 finding；实际 go_version=go1.27.5，数据库时间 2026-12-11T21:51:05Z |
| 正常鉴权与配置 | authentication-integrity / authentication-functional 均 exit 0；真实隔离 PG、并发一次性码、封存与历史配置读取 |
| Agent 心跳与升级期限 | 两套真实 HMAC/PG 回归 exit 0；账号/Agent 写锁竞态、正常并发心跳、nonce 重放与慢升级元数据拒绝，外部发行查询为本地夹具 |
| 内核维护接续 | host-kernel-maintenance exit 0；真实 PG 入场/预占/并发、维护期间真实 HMAC 心跳，SSH/系统动作受控 |
| 机器池交易与恢复 | host-pool-integration / host-pool-recovery-integration 均 exit 0；库存占用、一机一卖、付款失败补偿、重复/跨用户请求、恢复与账期保护；Incus/SSH 为受控边界 |
| 原公开 API 写入回归 | 十组真实 PG/HTTP 续费凭据竞态及 160 组 PAT/OAuth 工单写入竞态通过，合法续费/回复/关闭/重开正常，收紧后的写入不扣款、不修改原状态 |
| 历史备份依赖夹具 | v1.7.7 的 218 项前缀、当前 248 项迁移与三类原 pg_restore/LO 权限分支通过；本地该项不执行 dump/restore 或 OS 提权 |
| 双端完整构建 | 正式 NODE_ENV=production 下 pnpm build 自然 exit 0；用户/管理端 Vue 类型与构建、dist 边界守卫和后端构建通过 |

本地数据库仅监听 127.0.0.1:19857，使用全新 `security_oauth_scope_pool_test`。未读生产备份、未连接主控或原宿主；测试仅用合成身份和数据。详细字节日志保存在本工作区忽略的 `logs/security-scope-go-update/`。

机器池负控中的锁超时、重复 nonce、受控 Incus 连接失败及无效审计 actor 均是测试注入的预期拒绝，相关套件自然 exit 0；保留原日志，不将这些负控当作生产故障。首轮本地完整构建沿用了 `NODE_ENV=test`，双端边界守卫发现用户包中的管理组件名称；同一份未改前端源码改用正式 `NODE_ENV=production` 后完整构建通过，确认是构建环境引入的失败。原失败单独保留，没有放宽守卫。

## 源码交付与未验范围

产品源码 `2780411f01f5f896e15c55bbdfcc4f495ced507f` 已推送工作分支并安全快进 main，完整远端与未占用本地 ref 已核。以下全部为该相同产品 SHA 的终态证据：

| 云端验证 | 结果 |
|---|---|
| 分支源码 CI [49178031030](https://github.com/masta-lee/mastaincus/actions/runs/49178031030) | 30/30 成功 |
| main 源码 CI [49180924057](https://github.com/masta-lee/mastaincus/actions/runs/49180924057) | 30/30 成功，含全部网页正常用户/管理员流程 |
| Agent 预览 [49178030878](https://github.com/masta-lee/mastaincus/actions/runs/49178030878) / main [49180924239](https://github.com/masta-lee/mastaincus/actions/runs/49180924239) | 各 8 项成功，正式发布预期 skipped |
| 面板完整预览 [49178030943](https://github.com/masta-lee/mastaincus/actions/runs/49178030943) | 明确 v1.8.20-test.2780411，73 项成功，正式发布预期 skipped；双构建/组件/候选准备、26 旧 Agent、40 旧 worker 与双首装全过 |

本次收尾仅提交脱敏验证/交接文档，使用 `[skip ci]`；产品源码、签名包与上述 CI 仍绑定 2780411f，不归属于后续纯文档提交。临时本地 PostgreSQL 已核专用目录/进程/19857端口后正常停止，原日志和数据保留。正式 v20/Agent23、生产及长期未验范围保持。

两实际完整包独立核验通过：AMD64 为 221703686 字节、SHA256 `8169f9d7667ccb878bbdc254e0635bf9b07e49280a79ce14207ba4572e1c85d9`；ARM64 为 221017727 字节、SHA256 `f42fa5c7c9e7df58b43c924a28a9947c8c4e5b98eea5ed4e4721492ce1630303`。各 331 源码文件、三个实际编译文件（含本批 OAuth 修复）、两架构八 ELF、原签名/九负控、权限/链接与完整 gzip/tar 通过。Agent 四用途原签名/十二负控与六文件 bundle 同源核验通过；实际网关/维护/Incus/Agent/监督器共十二 Go 二进制均为 go1.27.5。

当前预览复用正式 v20 已有的面板 v1.8.14–19 / Agent v1.0.17–22 起点。本批不正式发行；下一正式版本必须加入当前已公开 v1.8.20 / Agent v1.0.23 的真实原包升级/回滚起点，不将本次旧矩阵说成该最新起点也已完成。原正式 tag、资产与签名不改写。

OSS 上传/加密、整库导入和版本兼容主要由原 Node 后端与恢复脚本处理。本批没有改变它们；现有备份/恢复守卫与历史夹具通过，不等于真实阿里 OSS 云传输、A 整机完全失联后 B 恢复、原宿主公网自动接管或解除保护后完整营业已验收。原 B1/ARM/失败/hold/72h、全池 48h、OCIWorker、身份/客户/金额保护与整机可信重建缺口保持。

原全项目审计尚未逐项完成的支付/退款/兑换、所有路由归属、命令/文件/归档/出站路径等候选，继续按原审计记录保留；本批修复不宣称整个项目无漏洞。
