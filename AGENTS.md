# PayIncus / Incudal — 项目统一规矩（AGENTS.md）

> 本文件是本仓库**所有 AI agent（Claude Code、codex 等）的统一工作规范**。
> `CLAUDE.md` 通过 `@AGENTS.md` 引用本文件 —— Claude Code 与 codex 读到的是**同一套规矩**，改这一个文件即可。
> 权威运维/发版事实以仓库根的 `OPERATIONS_HANDOFF.md`（操作手册）与 `HANDOFF.md`（版本证据台账）为准。

## 首先读取 owner 要求（所有对话强制）

- **任何新对话、接手、恢复或上下文压缩后的项目工作，第一优先读取仓库根 [OWNER_REQUIREMENTS.md](OWNER_REQUIREMENTS.md)，再读取本文件与操作/版本台账。**
- `OWNER_REQUIREMENTS.md` 是 owner 目标、优先级、简单配置/UI 和验收红线的统一来源；不得仅凭旧规格或旧聊天摘要缩减目标，也不得让 owner 在每个对话重复要求。
- 首要目标是 **A 单机同时担任主控和网关、A 完全失联后，B 全新安装并从 OSS 恢复，原宿主自动重连 B，客户实例保持正常**；管理网关 UI 必须完整、简洁、一目了然。本机主控兼网关直接检查和确认，不填本机SSH；外部独立网关后续才填外部SSH地址和密码，其他参数由系统处理。
- Owner 有新要求时同步更新该文件。实现状态仍以 `HANDOFF.md` / `GATEWAY_PROGRESS.md` 的实际证据为准，要求文件不代表验收已完成。

---

## 0. 沟通语言
- 与 owner 默认用**中文**沟通。

## 1. 这是什么项目
**PayIncus**（内部代号 `incudal`）——商用 Incus（LXC/KVM）NAT VPS 售卖与交付平台，**线上运营中**。当前源码版本 **v1.8.20**，正式发行与生产部署证据以 `HANDOFF.md` 为准。pnpm monorepo：

| 目录 | 技术栈 / 作用 |
|------|----------------|
| `client/` | Vue 3 + Vite SPA。双端构建（`VITE_APP_ENTRY`）→ `dist/user`（pay.payincus.com）+ `dist/admin`（admin.payincus.com）。两端独立源、**不共享 cookie 域**。 |
| `server/` | Fastify 5 + Prisma 7 + PostgreSQL，~300 TS 文件、~70 路由、~15 调度/worker。无 Redis（用 PG advisory lock）。三套鉴权面：Web 的 JWT+refresh cookie、Public API 的 `pat_`/`poa_` token、host agent 的 HMAC。 |
| `agent/` | Go 宿主 agent，只读监控（心跳/资源/实例态/流量），HMAC 签名，自升级。 |
| 其它 | `docs-site/`（VitePress）、`deploy/`（systemd+Nginx）、`scripts/`（安装/校验/OTA）、`plugin-templates/`、`theme-templates/`。 |

部署：三层拆分（user / admin / 私有后端 `127.0.0.1:3001`），装机根 `/opt/incudal`，原子 OTA（`releases/<ver-ts>` + `current` 软链）+ 自动回滚。

### 私有后端必须单实例运行

- 私有后端 `127.0.0.1:3001` 必须且只能运行 **1 个 Node.js 进程实例**；禁止 cluster、多 systemd 副本、进程管理器多 worker、多容器副本或横向扩展。
- 该约束是架构正确性不变量：`server/src/lib/security.ts` 的登录失败锁、OAuth state nonce、一次性登录码防重放与导出任务状态，`server/src/workers/exchangeDeliveryWorker.ts` 的交割 finalize 重入去重，以及 `server/src/lib/config-cache.ts` 的配置缓存/更新失效均为进程内状态。
- PG advisory lock 只协调已落库任务，不会共享上述内存态。未来若要多进程或水平扩展，必须先将相关锁、nonce/防重放、去重和缓存失效下沉到 PostgreSQL 或其它共享存储；在此之前第二个后端副本属于不受支持的部署。

---

## 2. 🔴 硬规矩（不可协商，违反即事故）

1. **不碰生产**：未经 owner 明确要求，**绝不** OTA、发布、push、打 tag、改生产环境。
2. **不做破坏性 git**：未经 owner 明确要求，**绝不** `git reset`、`git checkout --`、强制删除、清理未跟踪文件、`git commit`/`git push`。
3. **高危路径先读后写**：改动以下任一领域，**必须先读相关代码 + 对应守卫测试**再动手：
   > 鉴权 · 支付 · 权限 · 风控 · 资源交付 · 兑换流程 · 实例创建 · OTA
4. **改动最小化**：修 bug / 发版期间**不做大范围重构**，只改必要的。
5. **绝不泄密**：任何 commit、handoff、总结、截图中都**不得**出现凭证 / token / cookie / 密钥。
6. **本地过 ≠ 生产验证**：本地通过、GitHub Actions、Release 资产、OTA、线上实证是**分开的证据**，不可混为一谈。
7. **每次改动必须过对应守卫**（见 §4），否则视为**未完成**。
8. `RUN_DB_CHECKS=0 bash scripts/apply-online-update.sh <ver>` 会**跳过 DB/支付就绪校验**，仅在 owner 明确批准时使用。

---

## 3. 本地怎么跑

- **环境**：Node.js 24 LTS、pnpm 9.14.2、本地 PostgreSQL 16；现有后端保留 Node.js 22.12+ 兼容，OTA 不自动升级系统 Node。
- **装依赖**：`pnpm install`
- **一把起全部（server + user + admin）**：`pnpm dev`
- **分开起**：
  - 后端：`NODE_ENV=development JWT_SECRET=dev-secret-12345678 HOST=127.0.0.1 PORT=3001 pnpm --filter server exec tsx watch src/app.ts`
  - 用户前端：`pnpm dev:user`
  - 管理前端：`pnpm dev:admin`
- **端口**：后端 API **3001** · 用户前端 **3000** · 管理前端 **3002**（前端 dev 经 proxy 打到 3001）。

---

## 4. 🛡️ 守卫测试纪律（本仓库的命门）

`server/package.json` 里有 **200+ 个独立 `test-*-guards.ts`**。它们把关键业务/前端结构“钉死”，`pnpm test` 会跑全套（client+server type-check + 全部守卫）。**任何改动必须让相关守卫通过。**
- **总入口**：`pnpm test` → `node scripts/run-tests.mjs`，把根 `package.json` 里的 `testGuards` 数组**逐条 spawn** 执行（171 条 = client/server type-check 各 1 条 + 169 条 server 守卫，顺序即数组顺序）。
  - 为什么不再用「`&&` 串成一条超长脚本」：Windows 上脚本串会被 shell **静默截断**（本机实测 Git Bash `bash -c` 传 9250 字符只跑了 268/302 条、stderr 为空、退出码 0；cmd.exe 超过 8191 字符则直接抛 `The command line is too long.`），而 **pnpm 对不存在的脚本返回 0**（只打印 `None of the selected packages has a "test:ins" script`）——两者叠加，v1.6.4 曾出现「漏跑 20 条却整体全绿」。
  - `pnpm test:check` 只校验清单（每条命令都能解析到真实脚本 + server 侧 `test:*` 全覆盖），`pnpm test:list` 打印清单与总数。
  - 单跑 / 分片：`pnpm test -- --only <关键字>`、`pnpm test -- --shard 1/4`；失败会打印**守卫名 + 尾部日志 + 日志路径**（`logs/test-run-*/`，已在 .gitignore），并整体**非零退出**。
  - **新增守卫必须同时加进 `testGuards`**；若它需要活体环境或已构建的 dist（集成/流程类），登记到 `scripts/run-tests.mjs` 的 `EXCLUDED_FROM_SUITE` 并写原因。未归类的 `test:*` 会让 `pnpm test` / `pnpm test:check` 直接报错。

- **全量**（慢，发版前跑）：`pnpm test`
- **单个**：`pnpm --filter server test:<guard-name>`
- **前端最常用三个**：
  - `test:frontend-route-guards` —— 路由 / **表格布局** / `@click` 路径断言
  - `test:frontend-dist-boundary-guards` —— 双端 dist 边界
  - `test:frontend-i18n-keys` —— i18n key 完整性
- **Go agent**：`pnpm test:agent`

### ⚠️ 表格布局守卫（最容易踩雷）
一批表被守卫**锁定**为“**移动卡 + PC 定宽表（`table-fixed` / `overflow-hidden`），绝不横向滚动**”，并**反向禁止** `overflow-x-auto` / `min-w-[...]` / 去掉 `table-fixed`。
- 想修“宽表挤压”时：**先判断该表是否在守卫清单里**。锁定表**只能在 `table-fixed` 内平衡列宽**（列宽百分比合计 = 100%）+ 允许单元格换行 + 靠移动卡应对窄屏；**不能**改成横向滚动。
- 受锁定的表（用户端）：`MyPackagesView`、`MyHostsView`、`TransfersView`、`OrdersView`、`InvitesView`、`FlashSalesView`、`HostingWalletView`、`InstancesView`、`LogsView`、`EntertainmentView`；（管理端）`admin/BillingView`、`admin/ImagesView`、`admin/HelpManageView`、`admin/MailView`、`admin/PluginCenterView`；（组件）`HostPublicIpv4Tab`、`InstanceLogsTab`、`ConfigEditModal`。
- 改任一前端文件后**必跑** `test:frontend-route-guards`。

---

## 5. 构建 / 校验命令

### 发版必读：v1.8.7 升级事故

修改安装、OTA、签名组件或准备发行前，先读[事故复盘与防复发门槛](docs/postmortem-v1.8.7-upgrade-2026-11-12.md)。首装／构建通过不足以证明旧版可升级：必须保留双架构真实旧包原worker的正常升级、已迁移回滚状态、后半程故障回滚再升级，以及实际tar完整性检查；组件清单演进同时核升级与回退兼容，原身份／签名／权限不放宽。升级起点随支持版本更新，不能永远只验固定历史样例。生产部署与数据库迁移状态分别记录。

| 目的 | 命令 |
|------|------|
| 构建（含 dist 边界守卫）| `pnpm build` |
| 只构建前端 / 后端 | `pnpm build:client` / `pnpm build:server` |
| Lint（检查 / 自动修）| `pnpm lint` / `pnpm lint:fix` |
| 类型检查 | `pnpm --filter client type-check` · `pnpm --filter server type-check` |
| 全套守卫 | `pnpm test`（= `node scripts/run-tests.mjs`，逐条 spawn，失败即非零）|
| 文档站开发 / 构建 | `pnpm docs:dev` / `pnpm docs:build` |

---

## 6. UI 改动约束（单色重做进行中）

- **全项目设计规则（owner明确要求，2026-12-14）**：避免不必要的辅助标签与说明，让布局本身发挥解释作用，多花心思在UI和交互上。适用于整个项目所有页面与组件；用位置、对齐、分组、选中/禁用和直接反馈说明操作，保留操作需要的对象、选项、金额及真实状态/错误。计算方法、实现细节和流程介绍写入内部文档，不作为页面常驻说明；必要的不可恢复提示简短明确。

- **方向**：苹果式**纯黑白单色**（浅色=白底黑字，深色=黑底白字），去二次元/吉祥物/立绘。状态色**只保留绿/琥珀/红**三种（运行/待处理/失败）。
- **红线**：只改**样式 / 布局 / 文案层级**，**不碰**后端接口、权限、支付/订单/实例创建/OTA 等业务逻辑与路由行为——**功能 100% 不变**。
- **配色走 token 层**（`client/tailwind.config.js`）：一堆彩色 ramp 已映射到中性灰；`rose → 真红`（危险/亏损语义）**保留不可灰化**；游戏化模块（成就/签到/抽奖/稀有度）彩色**刻意保留**。
- `kawaii-cloud.css` **渐进改造、不重写**；单页去色用页面 `<style scoped>`。
- 动效可用 **GSAP**（已装 gsap-skills，见 `.claude/skills/`）；尊重 `prefers-reduced-motion`。

---

## 7. 协作模型（Claude Code ⇄ codex）

- **Claude Code = 技术负责人 / 集成方**：定根因、切任务、写规格、守不变量、审 diff、跑守卫、真机验证、管 git（**仅在 owner 同意时** commit / push）。
- **codex = 实现工人**：按 Claude 给的规格实现改动，尤其**低/中危、自包含、可并行**的块。
- **风险分档**：高危路径由 Claude 定根因 + 收紧规格；低/中危 codex 可端到端修。**任何一方改完都要跑相关守卫，Claude 统一审查后才进入下一步。**
- **避免冲突**：同一批文件一次只让一个 agent 改。

### 7.1 Owner 固定源码交付授权（2026-12-09）

- Owner已明确要求：**提交、推送、盯CI，有问题修正，CI通过后合并main；以后不要每一步都要求owner重复说。** 对owner已授权的本项目实现/修复，在相关类型/守卫/构建与可执行本地流程验证完成后，默认继续完成这一整条源码交付链，不逐步重复审批。
- 提交只包含当前已验证的源码、守卫和必要脱敏文档。推送工作分支后核远端完整SHA，跟踪同SHA的必要CI终态；CI失败先保全日志、确定根因、最小修复并复验，继续提交推送并核新SHA的CI，不用跳过/放宽守卫或隐藏旧失败凑绿。
- 必要CI成功后，再合并或安全快进main并推送，核main远端SHA和对应CI。不能覆盖别人提交、force push、移动已存在tag或破坏未提交内容；有真实不可自行解决的冲突/范围选择才询问owner。
- **该固定授权仅覆盖源码Git/CI/main交付，不覆盖正式tag、发行/Release、OTA、SSH/DNS、生产数据库/恢复、宿主或客户操作。** 这些仍遵守各项专项授权与验收门槛，源码/CI/main通过不等于正式发行或生产生效。
- 本机清理段、配置/凭据、原始日志/备份、测试缓存和无关未跟踪文件仍不得混入提交。高危路径先读代码与守卫、单后端、原身份/金额/恢复保护及B1/ARM/失败/hold/72h/OCIWorker边界保持。
- Owner后续新的「暂停」「只检查」「先给方案」「不提交/不推送」等明确要求覆盖本固定授权；只读问题和未授权的新任务不能据此自动改代码或交付。

---

## 8. 一个改动的「完成」定义

1. 相关 **type-check** 通过；
2. 相关 **守卫测试** 通过；
3. 若动前端 → **双端 build** 通过；
4. **真机跑过**受影响流程（不是只看测试）；
5. **报告**：改了哪些文件 / 为什么 / 风险 / 怎么验证的。

以上任一未满足 = **未完成**。
