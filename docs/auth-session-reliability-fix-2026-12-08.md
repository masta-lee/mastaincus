# 双端会话、管理员身份等待与 OAuth 票据用途修复

保存补充（2026-12-09）：owner要求将本批与TG优化一并本地提交；推送、CI、正式发行/Release及生产仍暂停。下文为提交前各验证时点的事实，不把本地提交等同生产生效。

日期：2026-12-08。Owner要求接续原「hi」对话中断的修复，先读对应守卫，保留真实撤销、过期、封禁与伪造请求的拒绝。本批仅本地源码、守卫、构建及隔离验证；没有提交、推送、tag、发行、OTA、SSH、DNS、生产数据库或客户操作。

## 当前状态

**本批本地修复与对应验证已完成。** 72项真实 Fastify/JWT/Cookie、6项真实 Axios、129项 OAuth 控制、三项独立 PostgreSQL 集成、双端类型/构建/dist边界和实际双端页面流程通过。最终等待页已核黑白桌面/375px手机深色、44px按钮、无横向溢出、零未授权管理请求及原目标恢复；生产未应用，未提交推送或发行。

## 1. 修复范围

### 合法会话校验失败，不等于会话已撤销

- `server/src/app.ts` 将三个 Web 认证入口的 JWT 验签拒绝与后续会话/当前用户校验失败分开。
- 错签名、过期 JWT、无效/撤销会话、封禁仍拒绝；数据库连接/池等校验异常返回 `503 / AUTH_SERVICE_UNAVAILABLE` 和 `Retry-After: 5`，不执行业务 handler。
- 真实 `FinancialIntegrityError` 与 `AuthenticationIntegrityError` 明确拒绝为 `401 / AUTHENTICATION_INTEGRITY_FAILED`，不能误降级为临时服务不可用。客户端对此仍立即清理当前会话。
- `server/src/lib/security.ts` 的 refresh 查询故障继续抛出，只有真实缺失、过期或完整性无效返回 null。已确认过期时，清理失败也不能使过期凭据变为可重试/有效。
- `server/src/routes/auth.ts` 只重试一次 refresh 校验，重试仍失败则返回可重试503，不清 Cookie；真实无效、封禁和完整性失败仍拒绝/清理。主动 logout 继续尝试撤销及原会话/终端清理，撤销写入失败不能回报成功。

### 管理员身份未知，不等于已确认非管理员

- `client/src/router/admin.ts` 在凭据仍保留但 `/auth/me` 未能确认身份时转至独立 `/admin/session-check`，保存原完整目标。
- `client/src/admin/AdminApp.vue` 只有已验证 `isAdmin` 才显示管理布局；等待页没有管理数据或业务操作。
- 新 `AdminSessionCheckView.vue` 每5秒自动重试，最多3次；提供手动重试/退出，离页取消定时器，使用当前认证上下文及安全回跳校验。
- 正常恢复后重新验证身份再回原目标；已确认非管理员仍拒绝，恢复操作者仍只进入原恢复页。
- 页面沿用黑白及可见键盘焦点，不改全局 `kawaii-cloud.css` 或其他页面。

### OAuth 票据用途与 Web 会话失败分别处理

- state 与一次性登录码继续使用 HMAC-SHA256，但各自采用固定独立签名域和 purpose；不能由输入选择签名域，也不回退接受旧的无用途 MAC。
- 解析为 unknown 后检查对象/字段白名单、模式、身份、角色、绑定、规范 base64url、nonce、正安全整数时间及未来时间。
- state仍10分钟、登录码仍60秒；精确到期拒绝，单次 nonce 和按条清理保留。
- 登录码保留 callback 开始的 `authenticatedAt`，不重置为签发时间，避免漏掉回调期间撤销；真正当前绑定、账户、权限及数据库角色复核保持。
- `client/src/api/auth-session.ts` 将公开 `/oauth/exchange-code` 与普通 Web JWT 鉴权请求分开。错误/过期/错用途 OAuth 票据仍返回失败，但不能因此刷新或清除已有 Web 会话；真正受保护 Web 请求401及无效 refresh仍清会话。

## 2. 已验证证据

- `test:auth-session-reliability-guards`：72项真实 Fastify/JWT/Cookie/当前源码控制，包括正确本项目字段的 alg-none/MD5/错密钥、id/role/sid篡改、过期、撤销、封禁、两种完整性错误、有限重试、不清Cookie及主动logout拒绝假成功；另6项真实 Axios/共用客户端控制验证 OAuth 票据401不误清 Web 会话。
- `test:oauth-ticket-purpose-guards`：129项真实生成/验签/消费、正确同域MAC的结构/时间负控、双向错用途、并发唯一消费、精确TTL及实际 Fastify exchange/事务函数控制；DB/Provider边界明确为适配器，不冒充生产。
- `test:auth-identity-state`：原16项旧身份结果隔离、真实管理员守卫502/503等待/原目标保留/重试、真正401、普通用户拒绝和恢复限制通过。
- 原会话状态、refresh存储、Cookie、security-config、OAuth绑定/provider、项目安全58项/用户OAuth取消及 nonce 清理/精确到期守卫均通过。
- 新守卫已登记根 `testGuards` 与 `server/package.json`；清单校验252项通过。未执行全部252项或新的远端CI。
- 两端 type-check、服务端最终 build、包含最后客户端票据分界及黑白important覆盖的最新双端构建、前端路由/i18n与dist边界均通过；没有把此前旧构建移记为最终构建。

### 独立真实 PostgreSQL 16.14

本批仅在全新、loopback-only测试实例/数据库执行，没有复用或操作已有PG。真实迁移及以下三项均exit0：

1. `test:review-auth-current-state`：42项当前认证入口/真实JWT/PG，角色、状态、名字、会话、其他账户隔离、数据库读失败与恢复登录拒绝。
2. `test:authentication-integrity`：原raw refresh合法、外部存储摘要拒绝、直接数据库伪造会话拒绝、恢复码篡改拒绝、恢复码并发单次使用及完整性/级联清理。
3. `test:oauth-integrity`：授权码/refresh并发单次使用、封禁/禁用应用/撤销grant拒绝、数据库篡改与原签章/投影/级联保持。

最终回执：`logs/auth-session-fix-20261208/native-pg/final-receipt.json`，started/stopped均true。首轮驱动捕获启动输出超时，PG实际ready；第二轮缺少createdb.exe并正常停止。两失败回执保留，随后只续接自己的已停止测试目录，使用PG驱动创建空库完成验证，未重新初始化或覆盖失败证据。

### 真实双端构建的隔离浏览器

当前已确认：用户过期JWT遇refresh503保留凭据，me/业务请求0；恢复后取得真实Vue/Pinia已验证user身份。管理员未知身份保留原目标与凭据，初始读取+3重试后停止，管理数据0；手动恢复回原路径及查询；已确认普通用户进入管理端仍拒绝。管理员过期JWT+refresh503也保留凭据且me/业务0。受控封禁/撤销401清除本地凭据。

最终新构建已验证：双端错误OAuth票据均返回401，但原凭据/已验证角色保持，票据参数移除，codeExchanges=1且refresh=0；管理员未知初始读取+3次重试后停止，管理布局和管理请求0，手动恢复后返回原路径及查询。桌面按钮黑底白字/无阴影、375×812手机深色白底黑字/无阴影均实测通过，按钮实际44px，页面无横溢出，已恢复桌面/浅色模拟。

截图和无凭据回执位于 `logs/auth-session-fix-20261208/browser/`（`admin-wait-light.jpg`、`admin-wait-mobile-dark.jpg`、`receipt.json`）；源码绑定在 `source-hashes.json`。旧全局重要颜色/阴影造成的紫色失败截图保留；仅新页面scoped覆盖其优先级，不重写全局样式。

API/DB响应是明确的隔离适配器，页面为实际双端dist；没有联系真实OAuth提供商或生产。未建模的其他API503、旧service worker/验证路径及工具缓冲错误不计为产品缺陷或其他功能通过。没有做真实键盘Tab/Enter事件仿真，原生按钮与焦点样式已实现；不冒充完整生产端到端验收。

## 3. 风险与未验范围

- 新用途签名使部署前的短期在途OAuth state/登录码需重新发起OAuth，不清既有Web/refresh会话。不承诺跨后端重启持久防重放，原单后端不变量保留。
- 管理员access仍15分钟、用户仍1小时，refresh仍30天；没有延长JWT、扩大Cookie域、信任客户端角色或放行无法确认权限的请求。
- 尚未读取这次生产401/Set-Cookie/PG/反代/升级日志；本地缺陷修复不等于已确定现场每次退出的唯一根因或已在生产生效。
- 原正式v1.8.16/Agent18、清理段、本地未提交文件、B1/ARM/失败/hold/72h与OCIWorker保护保留；完整OSS/公网灾备、原安全剩余项不以本批计完成。
