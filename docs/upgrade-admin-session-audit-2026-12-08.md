# 升级期间管理员退回登录页与 502 检查

日期：2026-12-08。Owner报告升级时管理员账号退出，登录提示502，以前未遇到，要求检查。当前基线为正式v1.8.16／发行源码fbe4d68a，HEAD为仅更新发行文档的3d48dedc。本轮不改业务源码、不提交推送、发版或连接生产，不代执行升级、停启、改数据库或客户操作。

## 当前结论

**短暂后端停启不等于会话应该被注销。** 已确认两个会话可靠性缺口：管理员身份暂时读取不到时误转登录页，以及刷新凭据查询的数据库异常被当成凭据无效并清cookie。502通常来自反代无法取得有效上游响应；代码存在维护窗口产生此响应的条件，但没有读取这次生产升级日志，不能认定现场唯一根因、实际中断时长或升级／回滚结果。

## 1. 后端停启窗口与 502

- [run-system-update-task.ts](../server/src/scripts/run-system-update-task.ts:514) 原子布局和旧布局都会停止唯一后台；随后切换程序／恢复运行资产，在 [verifyUpdatedRuntime](../server/src/scripts/run-system-update-task.ts:560) 重启服务并等待健康。
- [Nginx生成配置](../scripts/install-panel.sh:2381) 将API直接代理到127.0.0.1的唯一后端，没有接管这一时期的维护响应／限定升级状态的502转换。上游监听停止、尚未启动或连接被重置时，代理可能返回502，登录API也会受到影响。
- [app.ts](../server/src/app.ts:535) 的PLATFORM_STOPPING／PLATFORM_STARTING 503只在Node能接受HTTP请求时有效，监听已经停止或启动校验仍在listen之前时不能由该hook回复。重启／服务管理器已接纳不代表应用健康。
- 这些条件在旧版也存在；本次对照没有发现http-shutdown.ts在v15→v16的变化，不能无证据称“新版把HTTP停止顺序改坏”。本次502为何比以前明显、是否持续到升级结束以后，必须看实际升级／后端／反代日志。
- 应只在明确的正常升级状态提供维护反馈／Retry-After，不能把真实崩溃、验签失败或回滚失败的所有502静默隐藏成成功，也不能双开业务后端违背单进程不变量。

## 2. 身份未知时误转登录页（代码确认）

位置：[管理员路由](../client/src/router/admin.ts:404)。有token但user尚未取得时，先请求/auth/me；502／503失败被catch后仍继续到`requiresAdmin && !isAdmin`分支。因为user为空时isAdmin为false，导航会退到登录页。

这是把“身份暂时未知”与“已确认没有管理员权限”混用，**此路径本身不会删除token**，但会呈现为已退出，用户尝试再次登录又遇502。它在v1.8.15也存在，不是v1.8.16新增的安全策略。

本轮直接执行当前beforeEach真实回调、对auth-store结果使用明确数据适配器，四个控制全部退出0：身份未知且me502→login但session保持；已确认管理员→原管理页；已确认非管理员→login；无会话→login。这不是完整管理员UI挂载或生产cookie实测，不以该控制证明生产会话已经清除。

已复核 [AdminLoginView](../client/src/views/admin/AdminLoginView.vue:48)：mounted只加载公开配置和OAuth反馈，不自动logout；[handleLogin](../client/src/views/admin/AdminLoginView.vue:108) 仅在登录成功且明确不是管理员后logout，这是正确边界。本次排除“登录页mounted会因身份未知自动清token”的早期怀疑，不将其记成已确认缺陷。

修复应保留当前会话和原目标，显示身份暂不可确认／维护等待并受控重试，确认真实管理员身份后再开放页面；不能直接相信JWT中自报role或跳过服务端权限。

## 3. 数据库错误被当成无效Refresh Token（已隔离复现）

位置：[verifyRefreshToken](../server/src/lib/security.ts:774)／[refresh路由](../server/src/routes/auth.ts:823)。底层函数catch所有异常后返回null；上层虽然写了重试，但拿不到异常，立即进入`!tokenData`分支，清refreshToken cookie并返回401／REFRESH_TOKEN_INVALID。浏览器再按真正凭据失效清本地会话，临时数据库不可用就变成了永久重新登录。

本轮执行真实函数与真实Fastify注册的refresh路由，数据库使用明确受控适配器，没有真实PG／生产连接；Cookie插件及响应状态处理真实执行。四个输入：

| 输入 | 当前实际响应 | 数据库查询数 | 清cookie |
|---|---:|---:|---|
| 正常有效会话 | 200 | 1 | 否 |
| 第一次查询抛ECONNREFUSED | 401／REFRESH_TOKEN_INVALID | 1 | 是 |
| 第一次查询抛池／事务超时 | 401／REFRESH_TOKEN_INVALID | 1 | 是 |
| 真实查询结果找不到会话 | 401／REFRESH_TOKEN_INVALID | 2 | 是 |

这证明底层异常被吞、上层重试未发生。v1.8.15也有此catch→null行为；不能把它误报为新增token时限或安全基线。应区分有效、确实无效与验证服务暂不可用，后者返回有界可重试错误且不清cookie；真实过期／撤销／封禁、完整性篡改和恢复保护继续失败闭合，不能为保会话绕过这些门槛。

## 4. v1.8.15 与 v1.8.16 差异

- 管理员access token两版实际都为15分钟，普通用户1小时；注释中的“7天”不是当前执行时限。管理员较容易在维护窗口触发刷新，但本版没有缩短TTL。
- v15前端在refresh 502／503后仍可能发送过期JWT，再遇401时生成UNAUTHORIZED并由Store清token。v16 [auth-session.ts](../client/src/api/auth-session.ts:98) 已修这一条：暂不可用标记保留会话并拒绝发送已过期JWT；不代表第2／3节缺口也已修。
- 首次authentication-integrity基线启用确实会退休旧未认证的bearer会话，但此机制在v15已存在；普通已有基线的升级走完整校验分支，不是每次升级全部注销。现场是否属于首次启用未读证据，不作为本次确定解释。
- 已排除“只要HTTP502就会直接删除会话”的说法。必须区分路由退回、客户端派生UNAUTHORIZED以及服务端真正401／清cookie。

## 5. v1.8.16正常使用期间反复退出：双端补核

Owner补充已在使用v1.8.16，正常操作时仍反复退回登录界面。**不能再仅用升级停启、旧v15页面或首次安全基线解释现象。** 新增检查发现三个Web认证装饰器共用的错误分类缺口。

### JWT有效，数据库授权查询失败仍被返回401

[app.ts](../server/src/app.ts:469) 的authenticate、authenticateAdmin、authenticateUser都在同一try/catch中执行jwtVerify及后续ensureActiveAccessToken；后者会查原会话、撤销记录和当前用户状态。数据库暂不可用／事务池超时／完整性校验异常等都落入外层catch，被返回无明确错误码的401 Unauthorized。

本轮使用真实Fastify／JWT插件、实际当前认证回调与会话校验源码，数据库为控制适配器。三个入口各6场景，18个控制通过：正常有效签名JWT→200；原会话查询连接失败／当前用户查询池超时→401但业务handler未运行；确实撤销→401/SESSION_INVALIDATED；封禁→401/ACCOUNT_BANNED；坏JWT→401且零DB查询。这证明**不需要升级或token过期，也存在合法签名会话被服务错误误报为无效**的路径。当前是错误分类／可靠性缺陷，不是授权查询失败后放行的漏洞。

### 管理员与用户都受同一链路影响

两端使用同一[auth-session.ts](../client/src/api/auth-session.ts:123)。普通401触发一次refresh；refresh真正401会清会话，刷新成功后原请求再次收到401也会清会话。若服务端数据库错误产生上述错误401，就会串到重新登录。

本地真实Vue／Pinia／Axios／双API封装与Store、控制API响应下，每端5场景，合计10/10通过：有效期尚余1小时的token正常请求、refresh后正常重试与单次502均保留登录；普通401＋refresh401会清token；refresh200后重试再次普通401也清token。**管理员和普通用户两端均已复现条件性退出，不只是用户端可能存在。** 浏览器输入是隔离声明／响应，不是生产有效JWT；真实签名验证的服务端18控制单独说明，不冒充生产端到端实测。

### 后台清理与定时器口径

- 实际refresh会话30天，按expiresAt早于现在才删除；access管理员15分钟／用户1小时，到期本应借cookie刷新，不是自动登出的业务要求。清理函数实际where谓词控制通过，没有找到“每15分钟删除所有refresh会话”的逻辑。
- 两端外壳定时refresh仍每6天、可见性检查每1小时／切回超过2分钟；与现在15分钟／1小时access TTL不同步。正常活跃请求有主动刷新，可补偿该旧定时器；因此不能单凭6天timer认定必然退出，但恢复到前台及静默页面更依赖失败分类正确。
- Cookie为各端独立域、HttpOnly／Secure及带credentials；代码没有显示双端必须共享cookie的前提。不建议扩大cookie域或拉长JWT掩盖错误。实际代理、Cookie丢失、时钟、生产token撤销/账号变化仍需现场证据。

### 优先修复顺序（尚未实施）

1. 三Web认证入口分开JWT拒绝和验证服务失败：无法确认权限仍禁止handler，但暂时依赖故障不得标成已撤销会话；完整性篡改需独立明确安全错误，不降级放行。
2. refresh校验区分真缺失／过期与查询失败，后者不清Cookie、不绕过验签；保留有界失败返回／重试。
3. 管理员冷启动身份未知时保留原目标和凭据，在明确等待态内重新核身份；不信客户端role直接进入管理员业务。
4. 检查两端统一刷新调度及反代维护反馈；真实撤销、封禁、错误签名、过期和用户越权仍明确拒绝。

本轮JWT伪造专项与旁路票据结果见[jwt登录检查](jwt-login-forgery-audit-2026-12-08.md)。已确认源码路径及本地控制，不代表生产数据库已故障或本次每次退出均由此导致；现场401具体code、Set-Cookie和前后服务日志尚未读取。

## 验证范围与尚待

已完成：发布代码／旧版Git对照、实际refresh函数＋Fastify路由的四种受控数据库输入、真实管理员beforeEach回调四控制，以及直接会话链路的两版浏览器对照，均退出0。浏览器实际结果：

| 管理员会话输入 | v1.8.15客户端 | v1.8.16客户端 |
|---|---|---|
| 过期JWT、refresh502，旧JWT随后收到401 | 发送一次me请求后清本地token，会话检查返回false | 不发送过期JWT的me请求、保持本地token，会话检查暂保留 |

这是本地真实Vue／Pinia／Axios／Store执行，fetch及业务响应为隔离API；不代表服务器接受已过期JWT，也不是生产cookie或真实升级实测。冷路由单独执行实际beforeEach源码、使用受控Store结果，未挂载完整管理员UI。

工具失败全部保留：Windows ESM文件URL问题、Vite后续依赖优化reload重置夹具、完整管理路由依赖／初始化未就绪均曾中断。最终把直接会话对照与真实守卫回调分开，避免无关页面加载干扰；不把完整UI加载失败记成产品缺陷，不修改产品来使测试通过。

尚未核：这次生产升级的任务状态与时间线、backend停止／启动／回滚日志、Nginx／Cloudflare实际502来源、实际cookie清除响应。当前不能凭代码把这次现场归为已完成、正常或某个确定数据库故障。需要后续明确只读现场核验；不得打印真实token、cookie、密码或原始请求凭据。

本次产品文件前后保持，已发布v1.8.16／Agent18的tag、包和生产没有修改。检查不等于修复；后续源码修复与提交／发行需Owner明确授权。原清理本地记录、B1／ARM恢复、失败／hold／72h及OCIWorker保护保持。
