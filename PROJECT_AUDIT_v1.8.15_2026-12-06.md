# v1.8.15 / Agent v1.0.17 全项目五维检查

日期：2026-12-06。范围：易利用漏洞、正式运营故障点、用户端功能、用户端与管理端 UI、攻击面及防注入／防篡改。

## 结论

**不能给出“整个项目全部正常、可以无条件扩大正式运营”的结论。** 已存在需要优先修复的安全和可靠性缺口；部分用户功能与 UI 也有确定性问题。发行、类型检查和守卫通过，不等于这些遗漏场景已经通过。

最优先处理：**过户后的存量终端权限、Public API 大请求体的鉴权顺序、托管首次验证 SSRF 旁路、自定义正则计算隔离、终端背压、集中到期并发、流量任务重入／失锁，以及过期会话遇临时刷新故障的错误登出。**

本轮是五维源码审查与定向本地验证，不是逐行覆盖所有文件、所有接口的动态渗透测试，也不是生产或千台容量验收。下面区分证据层级，不把风险推导写成已经发生的事故。

## 1. 基线、边界与证据等级

- 发布源码：`7816e8390352f2a0cdb93625409f4e2fd307881b`，对应 `v1.8.15`。
- 检查时 HEAD：`d92d85cb3a3ce4dd39041cf24656d1f50d4ce084`。相对发布提交，client、server、agent、deploy、scripts、根依赖清单与锁文件没有提交层面的差异。
- 当前 Agent 代码相对台账中 Agent v1.0.17 的 `f2e0f183` 来源也没有差异；正式资产事实沿用现有发行台账，本轮未重新下载全部发行包。
- 本轮未修改业务代码、支付、权限、实例生命周期、OTA 或 Agent；只新增检查工具／报告与本地预览配置，并同步检查要求／台账。未提交、推送、发版、OTA、连接生产或操作客户。
- 没有启动恢复 VM、消费旧 ENTRY、改旧失败／hold／72h 记录，未触碰两个受保护 OCIWorker 目录。
- 浏览器预览使用真实双端构建，但配置、身份及数据 API 为明确隔离夹具；未建模接口返回 503／405，不把这种响应当成产品故障。

证据标签：

- **浏览器复现**：真实当前前端／Store／封装在浏览器执行，传输或数据为隔离夹具。
- **代码确认**：真实调用链和缺失的防护成立，未在生产利用。
- **条件风险**：需要指定部署、规模、权限或故障条件，不代表当前线上已触发。
- **布局候选**：源码有明确挤压风险，但尚未在完整应用布局逐项测量；不按已复现故障统计。

## 2. 易利用漏洞与攻击面

### S01 高：一机一卖带电过户后，原主人的既有终端会话未撤销【代码确认】

位置：[过户最终提交](server/src/db/transfers.ts:701)、[收尾入口](server/src/services/transfer-cleanup.ts:347)、[终端持续转发](server/src/lib/terminal-proxy.ts:757)、[心跳](server/src/lib/terminal-proxy.ts:779)。

- 原主人先打开面板终端，随后完成独占实例带电过户。过户仅更新归属、名称、自动续费等数据库字段，没有关闭原实例的活跃／正在打开的终端会话。
- 存量会话转发和 ping/pong 不重查归属，持续连接可继续控制已属于新用户的客机。新用户改 SSH 密码不能撤销这个已经建立的 Incus exec 通道。
- **重要排除**：旧票据重新建立连接会经过[新鲜实例与授权核验](server/src/db/terminal-opening-authorization.ts:20)，不能据此声称旧票据也能绕过归属。缺口针对既有会话。
- 最小修复：在已授权过户的正确提交边界关闭该实例的活跃及 opening 会话，并验证并发打开、提交失败、响应丢失和重复收尾。不能通过停止／重建客机修复。

### S02 高：Public API 工单在鉴权之前允许接收并解析超大 JSON【代码确认】

位置：[创建工单](server/src/routes/public-api.ts:2007)、[回复](server/src/routes/public-api.ts:2265)、[304 MiB 上限](server/src/lib/ticket-attachments.ts:5)、[现有上传预算](server/src/lib/request-budget.ts:6)。

- 两个入口的 Bearer／scope 校验在 handler，Fastify 已先处理请求体；route bodyLimit 提高到 304 MiB。
- 匿名请求也能先消耗缓存与 JSON 解析资源，再得到鉴权拒绝。默认 Nginx 100 MiB 单请求限制只降低单次大小，不是总并发／内存预算。
- Public API 未复用 Web 工单上传预算；该预算也仅保护 multipart，不保护大 JSON。
- 最小修复：鉴权前移到 `onRequest`，JSON 独立小上限，已认证 multipart 才开放大文件，并统一全局／账户上传预算。未运行大请求或 OOM 压测。

### S03 高：托管宿主首次验证绕过公共目标检查与 Incus TLS pin【代码确认】

位置：[创建 URL 验证](server/src/routes/hosts.ts:1033)、[首次验证裸连接](server/src/routes/hosts.ts:1655)。

- 满足托管准入的普通用户可提供宿主 URL；当前只做协议／地址语法与占用检查，不排除内网、loopback、link-local，也没有连接期公共地址复核。
- `/:id/verify` 携带全局面板客户端证书，用独立 undici Agent，`rejectUnauthorized:false`，请求目标 `/1.0/resources`、`/1.0` 等固定 Incus 路径。
- 这是现有出站安全封装与正常 Incus pin 的旁路，可探测主控能到达的内部服务，并接受不可信首次 TLS 对端。响应文本前缀还可能进入用户错误。
- **边界**：未证明任意路径读取、客户端私钥泄露或 RCE；路径集合是受限的。没有连接真实内网目标。
- 最小修复：普通用户目标公共地址校验、连接期 DNS 复核、完整网络／响应大小预算；首次身份使用受信引导回执，不让任意普通用户目标使用全局管理身份。管理员合法私有管理路径另行明确授权。

### S04 高：宿主所有者可保存灾难性回溯正则，计算运行在唯一后端【代码确认】

位置：[规则创建](server/src/routes/hosts.ts:7468)、[扫描调用](server/src/routes/hosts.ts:7870)、[同步匹配](server/src/lib/instance-audit.ts:297)。

- 500 字符长度与 `new RegExp()` 成功只能验证语法，不保证计算复杂度。
- 有可扫描托管宿主和客机的用户可组合正则与可控进程／启动项文本。同步 `text.match()` 阻塞 Node 事件循环，异步请求超时无法中断它。
- 最小修复：线性时间正则引擎，或独立 worker 的可强制终止计算预算，限制规则与匹配文本。未执行阻塞型攻击。

### S05 中：Public API 产品可见性没有复用公开／私有套餐权限【代码确认】

位置：[产品列表](server/src/routes/public-api.ts:1225)、[详情](server/src/routes/public-api.ts:1292)，对照[公开目录](server/src/routes/packages.ts:797)。

`products:read` 只要求套餐 active／方案有效，没有检查 `globalShared`、`hidden`、分享或当前用户访问权。存在隐藏／其他用户私有套餐时，可读取描述、资源和定价。未证明可以购买或取得宿主凭据。应统一可见性谓词与详情授权。

### S06 中：无关联用户／未接受社交请求可暴露注册邮箱【代码确认】

位置：[托管拉黑搜索](server/src/routes/hosting.ts:133)、[已发送好友请求](server/src/db/friendships.ts:343)、[转移响应](server/src/routes/transfers.ts:435)。

- 托管准入用户可按用户名、邮箱或数字 ID 查询全站普通活跃用户，响应完整邮箱，不要求已有交易／好友关系。
- 发出好友请求后，发送方可从待处理请求列表获得接收方邮箱，无需对方接受。
- 不把已经双方同意的好友联系资料一概视为漏洞；问题在无关联或未同意时的数据暴露。
- 最小修复：返回 ID、用户名、头像和必要状态；若需支持邮箱精确匹配，可匹配但不回显完整邮箱。

### S07 中：长期 PAT 签发与账户恢复存在安全策略缺口【代码确认／策略风险】

位置：[签发 PAT](server/src/routes/api-tokens.ts:92)、[换密撤销 Web 会话](server/src/db/users.ts:1029)。

持有 Web 会话即可签发不设到期的写权限 PAT，不需当前密码／TOTP／邮箱 step-up；换密撤销 Web 会话，不会自动撤销这些 PAT。被盗短期会话可能转为长期 API 控制。不是只读 scope 越权或普通用户变管理员。

建议高风险签发 step-up、合理到期策略、账户安全恢复时明确撤销 API／OAuth 凭据，并补用户网页撤销入口（见 F03）。若产品有意让 PAT 独立于换密存续，须明确告知用户，不能把“退出全部 Web 会话”描述为已撤销全部凭据。

### S08 高影响条件风险：旧平面布局 OTA 在包不可用／验签失败后可回退到无独立发行签名的 Git 构建

位置：[获取 artifact](server/src/scripts/run-system-update-task.ts:485)、[平面布局回退](server/src/scripts/run-system-update-task.ts:747)、[验签失败转换为空 artifact](server/src/lib/system-version.ts:164)。

默认 `auto`；旧平面布局且有 Git 元数据时，无可用可信包会执行 Git 源码更新／安装／构建。固定仓库与 root seal 不是新源码发行签名。需要正常 OTA 权限及可信仓库/tag 被控制等供应链前提，不是匿名 RCE。

**原子 releases/current 已明确拒绝该回退。** 生产应默认 artifact-only，验签失败不降级；确需源码更新则先核独立受信签名绑定的精确 commit。

### 其他低级薄弱点

- [check-2fa](server/src/routes/auth.ts:125) 在密码验证前返回账户 2FA 状态，可辅助枚举已启用 2FA 的账户。属于信息暴露，不是 2FA 绕过。
- 登录失败键的归一化和无淘汰问题见 O09。
- `demo-safety` 依赖 Host／X-Forwarded-Host，不应把客户端可控头作为部署只读模式的唯一信任来源；没有据此证明普通生产用户可提权，未将其当作无条件生产漏洞。

## 3. 正式运营故障点

| 编号／优先级 | 已核实机理与触发条件 | 后果与最小修复 |
|---|---|---|
| O01 高 | [终端双向 send](server/src/lib/terminal-proxy.ts:274) 与 [反向转发](server/src/lib/terminal-proxy.ts:757) 无 `bufferedAmount`／队列硬上限或背压。高输出客机与慢浏览器可持续积压。 | 单会话 GC／OOM 可影响唯一后端全站。单消息／连接数限制不能限制累计缓冲；补高低水位、发送回调、暂停／恢复和排空期限。未做流量压力攻击。 |
| O02 高 | [deadline 到期唤醒](server/src/services/billing-scheduler.ts:94) 直接对所有 due 实例 `Promise.allSettled`，绕过 `expiryLimit(10)`；[停机事务](server/src/services/expiry-current-guest.ts:30) 持锁等待远端，最多约55秒；[默认池](server/src/db/prisma.ts:43) 20连接。 | 集中到期与慢管理通道可耗尽前台／心跳所需连接。deadline 也进入全局有界执行器并预留池余量；不能简单删除新鲜账期锁。规模是源码推导，不是生产实证。 |
| O03 高 | [三分钟流量调度](server/src/services/traffic-scheduler.ts:724) 无整轮互斥；[15分钟超时](server/src/services/traffic-scheduler.ts:347) 仅 `Promise.race`。`WorkerActivity` 只跟踪收尾，不阻止重入。 | 慢轮次重叠，超时旧轮仍继续，重复网络／SQL和停机等待累积。整轮防重入直到实际结束，并贯穿 deadline／取消及队列清理。 |
| O04 中 | [零增量采样仍进限速集](server/src/services/traffic-scheduler.ts:488)、[用户汇总无并发限制](server/src/services/traffic-scheduler.ts:536)、[带宽仲裁](server/src/services/traffic-bandwidth.ts:120) 每次远程重写及更新 DB。 | 千台低流量也产生大量冗余配置／事务。批量／有界汇总，只变化才 PUT，保留低频漂移修复，不能取消带宽恢复。 |
| O05 高影响条件风险 | [30秒带宽租约](server/src/services/traffic-bandwidth.ts:162) 对照默认120秒远程请求；[withLock](server/src/lib/distributed-lock.ts:196) 不续租、不取消失锁工作。 | 新执行接管后旧执行仍可晚到写入。这里是租约表，不是 advisory lock；需要短于租约的总预算或续租＋失锁取消／fencing。未证明重复计费。 |
| O06 高影响条件风险 | [IPv6 同步](server/src/services/host-public-ipv6-sync.ts:51) 全池 advisory 锁跨远端 I/O；事务内冷建连未传 tx，可能再申请全局连接。[停止扫描](server/src/services/host-public-ipv6-sync.ts:167) 不检查 stopped，停机等待整轮。 | 慢宿主阻塞健康宿主；池满时额外连接相互等待；OTA可能在503保护中等待整池。建连移到事务外后重核身份，细化锁；每目标停止接纳并安全取消探测。现有90／120秒预算不能冒称不存在。 |
| O07 旧实例备份恢复入口的条件风险 | [restoreTaskWorker](server/src/workers/restoreTaskWorker.ts:53) 重启后保留 `PROCESSING/manual_intervention`；队列只领 PENDING，PROCESSING 阻挡后续任务。 | 需持久阶段／远端回执 reconciler，不能直接清状态。**这是实例备份恢复，不是平台 OSS 整库恢复；一机一卖用户页未开放的旧入口不能泛化为当前所有用户都会触发。** |
| O08 高影响规模风险 | [财务启动校验](server/src/lib/financial-integrity.ts:144) 与 [鉴权启动校验](server/src/lib/authentication-integrity.ts:80) 整表加载、逐行查询 seal／原行，固定120秒事务。 | 历史账目增长后，正常重启可能超时并无法进入营业。批量读取、keyset分块消除N+1／内存峰值，仍验证完整历史，不跳验签或重签错误数据。未量出当前容量阈值。 |
| O09 中 | [loginAttempts](server/src/lib/security.ts:37) 没有周期淘汰／容量上限；未知用户[检查归一化键、记录原始键](server/src/routes/auth.ts:200) 不一致。 | 长期扫描增加内存与GC；统一规范键、清理过窗未锁条目、总容量保护，不能随意淘汰仍有效锁。不是单IP少量请求即必然OOM。 |
| O10 高影响升级风险 | [Agent Apply](agent/internal/upgrade/upgrade.go:124) 换二进制后只确认重启被接纳；[rollback](agent/internal/upgrade/upgrade.go:229) 定义但未在该自升级流程调用。[systemd路径](agent/internal/upgrade/upgrade.go:407) 明说不等健康。 | 正确验签但目标机不能启动的新版本，无法由本流程恢复旧 Agent。补独立受信监督器核新进程／健康回执，有限失败回退，保留配置、身份、客户。不是声称v1.0.17现已启动失败。 |
| O11 中 | [生成 systemd 服务](scripts/install-panel.sh:2123) 强依赖 Redis，但当前业务代码无 Redis消费者。 | Redis不能启动或被显式停止可影响后端／更新。核无消费者后移除强依赖，同步示例；不把单次Redis崩溃都推定为连带停站。 |
| O12 中 | [日志API](server/src/routes/system-update.ts:232) 整文件 readFile 后才截尾20万字符；失败返回空日志。 | 大日志反复轮询产生大分配；读取失败与无日志混淆。文件句柄限量尾读，处理UTF-8边界／轮转／错误。 |
| O13 中：支付故障兜底缺口 | [EPay V1查单](server/src/lib/epay.ts:222) 无独立请求／响应体期限；[V2](server/src/lib/epay.ts:454) 无主动查单。[Checkout后台对账](server/src/services/checkout-payments.ts:179) 不支持UPayPro主动查单，V2也不进入有效查询。 | 慢网关可卡查单／后台轮次；回调丢失或重复旧签名报文时缺可用查询兜底。补有界请求与响应体，按上游实际能力做持久对账／明确人工出口；**不延长签名时窗，也不假定上游不存在的API。** |

### 来源 IP 口径：有条件的运营误伤已合成复现

[TRUST_PROXY默认](server/src/lib/trust-proxy-config.ts:52) 只信本地地址，[Nginx](scripts/install-panel.sh:2357) 追加转发链。对于 `客户端 → Cloudflare边缘 → 本机Nginx → 后端` 的典型链，两个不同客户端都被识别为同一边缘IP。直接 Nginx 链的对照正确。

这会误伤按IP限流／注册配额／审计；**未检查实际生产代理拓扑，不能说全部部署已经误伤。** 修复须按真实可信代理地址／入口认证处理，不能简单信任任意 `CF-Connecting-IP` 或无限跳数。

### 已排除的运营误报

- 创建已有 prepared 重启续接和超时补偿，不是所有订单都会永远卡 creating。
- 到期有新鲜账期锁、Stopped／删除确认和库存保护；未确证新的“扣了续费却误删”路径。
- 正常 Agent 报告会更新 `lastSyncedAt`；50台/分钟是 Agent失效时兜底吞吐，不是正常千台必定20分钟才同步。
- 真实 advisory transaction lock 会随事务结束／连接断开释放，不能与30秒租约表混淆。
- 配置缓存有容量；导出、OAuth／登录码有过期清理；流量、操作日志、通知等已有清理策略，不泛称所有表无限增长。

## 4. 用户端功能

| 编号 | 确认问题／证据 | 修复方向 |
|---|---|---|
| F01【浏览器复现】 | [auth-session](client/src/api/auth-session.ts:82) 主动刷新遇503后发送过期JWT；随后401在5秒冷却内不再刷新，生成UNAUTHORIZED，[Store](client/src/stores/auth.ts:120) 清登录。有效旧JWT对照保留；过期JWT场景误退出。 | 区分refresh暂不可用与真正会话撤销；有界恢复后再决定退出，不放宽过期JWT或重放写操作。 |
| F02【代码确认】 | [详情优惠码按钮条件](client/src/views/InstanceDetailView.vue:2509) 仍允许显示，[/apply-aff](server/src/routes/instance-billing.ts:419) 无条件403“该功能已下线”。 | 同步收起已下线入口，不重开后端功能。条件满足的实例点击必失败，不是所有实例无条件显示。 |
| F03【代码确认】 | [个人设置挂载](client/src/views/ProfileView.vue:44) 没有个人PAT／OAuth授权管理；用户Vue无 `apiTokens` 或个人授权撤销消费。管理员OAuth应用管理是另一功能。 | 补自助查看／撤销，尤其账户被盗后的凭据处理；创建高风险凭据配合S07。 |
| F04【代码确认】 | [礼品卡](client/src/views/GiftCardsView.vue:106) 固定第1页100条；[操作列](client/src/views/GiftCardsView.vue:339) 只有显示／复制；后端[/revoke](server/src/routes/gift-cards.ts:535) 已存在。 | 补未使用自发卡撤销并退余额和分页，不靠自发自兑绕过现有禁止。 |
| F05【代码确认的功能缺口】 | [机器池选购](client/src/components/purchase/PoolPurchaseWizard.vue:149) 写死 `customInitCommandIds:[]`，虽扩展、购物车及后端支持该字段，购机无法选自定义初始化。 | 若该能力应支持首次开通，补现有选择器；不是当前所有开通都失败，重装入口仍另有支持。 |
| F06【代码确认】 | [OAuth绑定取消／超时](server/src/routes/oauth.ts:364) 在识别bind模式前回/login；已登录guest路由驱离丢错误。另[登录码兑换失败](client/src/router/user.ts:60) 只打印并移除参数。 | 安全地保留绑定目的和可读错误；不接受未验证state。模块级处理标志不单独列为已证明永久登录故障。 |

其他真实界面问题：批量销毁仍显示“预计退款0／手续费0”（[InstancesView](client/src/views/InstancesView.vue:2852)），虽后端及成功提示已遵守不退款；应去掉误导汇总，不更改账务。

类型维护问题：`users.get`、OAuth providers／bindings、help categories 的声明与真实响应包装不同，现有组件用强转处理。当前消费者已经读取正确包装，**不能把它们写成已复现运行崩溃**；应统一类型防止未来误用。

娱乐／签到等遗留视图未挂现行用户路由，且无可达死链。是否恢复为产品功能需要 Owner 意图，不自动当漏洞或增加菜单。

### 已核对／定向通过的核心链路

- 品牌配置返回后首挂载；导航、地区／购买关联和主题机制已有实现。
- 注册邮箱／Turnstile／来源限制、当前账户／会话、找回／敏感验证都有对应契约；来源IP有上面的部署条件问题。
- 直接购买草稿与购物车分开；余额与第三方直接购买分开；回调金额／交易去重和失败退款提示有保护。没有执行真实付款。
- 切地区丢弃旧镜像响应、只续1个月、幂等续费、重装密码随credentialRevision刷新、一机一卖隐藏共享端口／建站入口，有代码支撑。
- 单／批销毁强制账户邮箱验证码、集合／会话绑定及60秒冷却，保持不退款；未真实销毁客户。
- 登录刷新已有并发／跨会话保护，订单抽屉迟到响应保护与Markdown渲染本轮实跑通过；F01是既有刷新守卫漏测的过期JWT组合。
- 工单、站内信、钱包／托管等主要前后端契约经检查，不等于每条真实场景全部动态通过。

## 5. 用户端与管理端 UI

### 确认需要修复

| 编号／优先级 | 问题与证据 | 最小修复 |
|---|---|---|
| UI01 高：可操作性 | [镜像编辑弹窗](client/src/views/admin/ImagesView.vue:530) 实测390×600下高716px，top=-58、bottom=658；保存／取消595–633px，max-height:none，overflow-y:hidden。 | 100dvh限高＋纵向flex，正文min-h-0可滚动，footer不收缩；不能只验镜像下载列表的18组截图。 |
| UI02 高：死链接 | [接入任务宿主链接](client/src/views/admin/HostOnboardingView.vue:354) `/resources/hosts/:id`，管理路由为[/admin/resources/hosts/:id](client/src/router/admin.ts:322)。 | 复用管理端路径函数／正确路由。不是样式修改，需路由守卫。 |
| UI03 中：全局污染【编译＋浏览器】 | [错误global写法](client/src/views/admin/StatisticsView.vue:827) 等7处把`:global(.dark) .子项`编译成裸`.dark`。实际用户登录根文字rgb(252,165,165)，管理统计根背景rgb(251,113,133)。 | 改完整scoped/global选择器，核深浅／路由往返。不能假设源CSS看起来有子项就没污染。 |
| UI04 中：裸key【浏览器】 | [剪枝](client/vite.config.ts:137) 删除管理构建`orders/wallet`，但[礼品卡分页](client/src/views/admin/GiftCardsView.vue:418) 等仍消费。实际$t返回`orders.totalRecords`、`wallet.paymentMethods.alipay`、`wallet.status.pending`。 | 提取共用分页／支付名到共享域，保持双端剪枝边界；key完整性守卫不是实际构建语义验证。 |
| UI05 中：日期空白【运行确认】 | [i18n初始化](client/src/locales/index.ts:46) 未注册short／long，而[公告](client/src/views/admin/BroadcastView.vue:269) 使用这些格式；真实构建$d返回空字符串。 | 注册三语格式或统一当前locale日期工具。 |
| UI06 中：历史页跳回 | [更新轮询](client/src/views/admin/SystemUpdateView.vue:147) 每次loadTasks调用ensureSelectedTaskVisible；[定位](client/src/views/admin/SystemUpdateView.vue:279) 每5秒重设页码。 | 只在主动选任务／首次选中时定位，刷新保留用户翻页。 |
| UI07 中：错误被当空目录 | [镜像读取](client/src/views/admin/ImagesView.vue:121) 失败只toast，随后空数组显示“无镜像”，没有持久loadError。 | 保留旧数据，区分错误／空状态，给明确重试；不要把夹具故意503本身当成生产错误。 |
| UI08 中：移动信息缺失 | [HostingWallet手机卡](client/src/views/HostingWalletView.vue:1051) 无桌面已有的每笔log.frozen状态。 | 两种卡片都显示冻结／已解冻，保持金额逻辑。 |
| UI09 中：语言与错误呈现 | 更新／对账／OAuth授权硬编码简体；管理登录English模式仍显示“后台管理系统／仅限管理员账号登录”；登录及若干表单直接显示后端英文message而未翻译已知code。 | 三语覆盖关键确认与失败，品牌原文保留；未知错误提供目标／步骤／下一步。 |
| UI10 设计规范差异 | [Tailwind](client/tailwind.config.js:146) primary仍靛蓝，公共业务层有玻璃／模糊覆盖，与当前AGENTS黑白＋三状态色规范不同。 | 由token层渐进统一，保留首页地图和娱乐明确例外，不擅自重做或改业务。 |

错误 scoped selector 还见：AdminLoginView:496、UsersView:3439、InstancesView:2991、TwoFactorSection:554、HostRecoveryBatchModal:74、PoolPurchaseWizard:392。

### 有明确源码依据、但仍需完整页面布局复验的候选

- 实例列表用户列100%另加48px复选列；管理员110%再加复选列（[列定义](client/src/views/InstancesView.vue:1858)）。需要分别定义完整100%方案，不去掉table-fixed／改横滚。
- 套餐20%操作列无换行、多按钮；邀请码／转移平均列宽；订单8%操作列和大量nowrap；计费14／16列、审批10%列的多按钮，在侧栏展开的小桌面有挤压风险。
- ConfigEditModal／HostPublicIpv4Tab 的手机表格替代和长内容断词不足；一些行内／顶栏热区16–32px，需coarse-pointer实际测量。
- 某些公共白字主按钮与浅靛蓝背景的源码组合对比不足，但**用户登录按钮本轮实测用黑字，不能把所有按钮报为2.86:1**。
- 遗留 `btn-xs/btn-success/btn-error/badge-info` 不属于现行公共样式；逐消费者检查，不根据类名直接认定视觉结果。
- 更新失败行固定76px可能裁掉第三行；实例详情日志直接显示原字段，需和后端映射／主日志格式化共同核验。
- 存在源码乱码／无效UTF-8，主要为注释及宿主诊断文案，未把它当作安全漏洞或运行逻辑失败。

**已排除**：MyPackages“我的”和管理员“托管”所有者／操作20%列互斥，实际各100%，不是120%。非锁定用户／机器池表已有横向容器，不泛称全部溢出。网关已位于机器池上方，本机配置不填SSH。

## 6. 防注入、防篡改与依赖公告

### 已核实存在的防线

- Web JWT 重查当前角色、账户状态及会话撤销；恢复操作者有独立绑定，不把recoveryHeld下的角色赋值单独当提权。
- PAT／OAuth scope 与归属有校验；未在已核路径发现只读scope直接写操作。
- EPay／UPayPro／Checkout有商户、签名、成功状态、金额、交易唯一性；UPayPro绑定创建时trade／地址／网络。
- 已读的原生SQL使用参数，或仅拼受限数字／固定标识；`queryRawUnsafe`名称不自动等于注入。**尚未对全部原生SQL逐条做动态注入测试。**
- 出站封装有公共地址分类、连接期DNS复核；主要Webhook／附件／支付调用拒绝自动重定向。普通首次宿主验证是S03旁路，不能用封装存在证明所有调用安全。
- Markdown经过DOMPurify允许清单、属性转义和协议过滤；本轮浏览器危险标签／事件／协议控制未执行攻击脚本。
- Agent HMAC绑定方法、路径、时间戳、nonce及body；nonce有DB唯一／过期保护；响应绑定请求nonce；自升级有固定Ed25519、版本／架构／摘要和origin／重定向检查。健康回退缺口独立于验签正确性。
- root seal有集合、完整摘要、链接／权限和受限执行器检查；资金／鉴权HMAC及数据库外baseline能检测无签名改值。

**安全边界**：seal通过不等于整机可信；不能承诺防已经取得root、全部密钥或数据库最高权限后的所有行为。合法旧签名数据的整体回滚／重放未在本轮验证，不能宣称全部防篡改已经完成。生产SSH、PG、管理网关公开面和秘密整体轮换／可信重建没有本轮现场核验。

### 依赖扫描：9条公告匹配，不是9个已证明可利用漏洞

`pnpm audit --prod --json` 自然exit1：critical1、high4、moderate3、low1。无扫描接口错误。实际生产依赖路径包括：DOMPurify3.4.17、WebDAV→minimatch11.0.5、静态服务→glob→minimatch11.0.9、Prisma开发工具链→cross-spawn7.0.6。

- cross-spawn公告针对Windows batch／命令参数注入；本项目正式Linux后端不能直接套用其critical评分。Windows开发／构建链应更新并检查输入。
- minimatch涉及特定版本的复杂度／缓存／escape问题。版本匹配成立，尚未证明外部用户输入到对应生产模式调用的完整路径。
- DOMPurify [GHSA-hrxw-jjj6-2g2j](https://github.com/advisories/GHSA-hrxw-jjj6-2g2j) 已联网核要求：SAFE_FOR_TEMPLATES、允许form、二次解析、再进行模板编译。当前Markdown不启用该选项，排除form，v-html不重新编译Vue模板；不能直接认定当前已存在该CVE利用链。
- 建议版本化升级并做对应回归；本轮没有自动安装、修改锁文件或放宽签名。没有把npm扫描代替Go／OS／内嵌Incus全公告与实际生产版本核验。

## 7. 本轮验证结果、未做事项与下一步

### 已实际完成

| 检查 | 结果／范围 |
|---|---|
| test:check | exit0，所有清单项指向真实脚本并归类 |
| server/client type-check | exit0 |
| frontend-route-guards、frontend-i18n-keys | exit0 |
| 双端build、frontend-dist-boundary-guards | exit0 |
| client lint:check | exit0，0 errors／412 warnings，不称零警告 |
| test:agent | exit0，Windows可编译范围且含Go缓存命中，不冒称本轮Linux原生全跑 |
| review-auth-refresh | exit0；现有并发、28失效回执／冷却／会话保护控制通过 |
| review-order-reads | exit0；52迟到成功／失败、10坏回执、18语言／宽／主题场景等通过 |
| review-markdown-browser、review-markdown-attributes | exit0；真实渲染与危险标签／事件／协议控制通过 |
| 新增过期刷新组合 | 真实浏览器＋当前封装，503→过期JWT401误登出已复现；有效JWT对照正常。工具exit0表示成功捕获缺陷，不表示修复 |
| 合成代理链 | 两客户端识别同一Cloudflare式边缘IP，直接Nginx对照正确；无真实网络连接 |
| 实际构建UI | 裸key、日期空值、根CSS污染、镜像编辑716px超高均有运行／DOM证据 |
| 发布源码对比 | 运行代码与v1.8.15发布提交、Agent与f2e0f183基线一致 |

新增证据位于 [本地审计目录](logs/project-audit-v1.8.15-20261206/)，重点为：

- [过期刷新复现](logs/project-audit-v1.8.15-20261206/expired-refresh-2026-12-06T04-39-48.547Z/result.json)
- [UI尺寸与翻译观察](logs/project-audit-v1.8.15-20261206/ui-observations.json)
- [统计页根样式](logs/project-audit-v1.8.15-20261206/statistics-style.json)
- [依赖公告结果](logs/project-audit-v1.8.15-20261206/dependency-audit.json)

部分Browser pane截图／snapshot调用因权限分类服务超时未取得；不能记为新的完整人工截图矩阵。使用现有回归生成的制品及inspect/eval核验；这类工具错误不是产品失败。

### 明确未做

- 千台负载／长时内存曲线／真实PG等待链与查询计划／TCP黑洞／磁盘满／真实systemd强制停止。
- 真实付款渠道、完整用户账户矩阵、客户实例全部操作与生产外网攻击验证。
- 本轮全量pnpm test、全部原生Linux／双架构重跑和重新发行。业务源码未改，不重复发行矩阵冒充修复验收。
- 真实云OSS、公网DNS、A整机失联及原宿主接管、完整网关／72h、整机可信重建；原台账未验范围保持。

### 修复顺序建议（审计初版基线）

1. 优先S01–S04及O01–O03，收紧权限／资源边界；补能确证进入错误阶段的定向回归。
2. 修O05／O06／O08／O10、F01，并核真实PG、失锁、取消及服务恢复，不增加超时／连接数掩盖。
3. 修S05–S07、F02–F06及已复现UI；布局候选先实际测量再改，保留table-fixed／手机卡与现有行为。
4. 独立核依赖适用性后版本化升级；最终冻结源码，类型／对应守卫／双构建／必要原生与真实业务验收后，才考虑提交／发行。

任何后续修复、Git保存或生产操作按Owner下一步明确范围执行；不通过清hold、清故障标绿、重新seal或改客户数据制造通过。

---

## 8. 2026-12-06 授权修复落地与本地验证台账

Owner 审阅上文分级结论后明确指示「开始修复」。本轮在本地工作区完成高优先级安全、运营并发／背压、用户端断链与双端确定性 UI 修复，**未提交、未推送、未打 tag、未执行 OTA 或触碰生产／客户实例**。

### 已落地修复项

- **安全批次（S01–S06、O09）**
  - **S01**：[action-ticket.ts](server/src/lib/action-ticket.ts)、[terminal-proxy.ts](server/src/lib/terminal-proxy.ts)、[transfers.ts](server/src/db/transfers.ts) 在一机一卖带电过户事务提交后按 `(instanceId, fromUserId)` 吊销未消费终端票据并关闭原主人活跃／opening 终端连接，不影响新主人或未提交回滚。
  - **S02**：[request-budget.ts](server/src/lib/request-budget.ts)、[public-api.ts](server/src/routes/public-api.ts)、[tickets.ts](server/src/routes/tickets.ts) 将 Public API 工单写操作鉴权与 `ticketUploadBudget` 前移至 `onRequest`，双端工单 JSON 请求体统一流式限制为 `256 KiB`，大体积仅对已认证 multipart 开放并配对释放预算。
  - **S03**：[host-verification-identity.ts](server/src/lib/host-verification-identity.ts)、[hosts.ts](server/src/routes/hosts.ts) 对普通用户托管宿主创建／更新／验证强制执行 `assertSafeHttpUrl` 与连接期 `revalidatingLookup`，移除 `rejectUnauthorized: false` 裸连，改为预登记 HTTPS 证书＋SHA-256 指纹固定校验、15 秒超时、2 MiB 响应上限，并在标记已安装前于 `FOR UPDATE` 行锁内复核身份。
  - **S04**：[audit-worker.ts](server/src/lib/audit-worker.ts)、[instance-audit.ts](server/src/lib/instance-audit.ts)、[hosts.ts](server/src/routes/hosts.ts) 将自定义审计正则语法校验与匹配计算隔离到有界 `worker_threads`（全局上限 2、单账号并发 1、1000ms 超时强制 `worker.terminate()` 后释放槽位），不再阻塞唯一后端事件循环。
  - **S05**：[public-api.ts](server/src/routes/public-api.ts) 对 `/v1/products` 限定 `globalShared: true, hidden: false`，对 `/v1/products/:id` 校验公开／自有／受享／已绑实例权限。
  - **S06**：[hosting.ts](server/src/routes/hosting.ts)、[hosting-blocks.ts](server/src/db/hosting-blocks.ts)、[friendships.ts](server/src/db/friendships.ts)、[transfers.ts](server/src/routes/transfers.ts) 移除拉黑搜索／列表、未接受好友请求、用户名搜索及过户响应中无关联用户的完整邮箱暴露。
  - **O09**：[security.ts](server/src/lib/security.ts)、[auth.ts](server/src/routes/auth.ts) 统一登录失败键为归一化 `ip:username`、每 5 分钟清理过窗未锁定记录并设 10,000 容量上限（不淘汰有效锁）。
- **运营批次（O01–O06、O12、O13）**
  - **O01**：[terminal-flow-control.ts](server/src/lib/terminal-flow-control.ts)、[terminal-proxy.ts](server/src/lib/terminal-proxy.ts) 为终端双向转发增加 1 MiB／256 KiB 高低水位 `pause/resume`、单通道 16 MiB 与全局 64 MiB／4096 消息硬上限及 5 秒排空超时。
  - **O02**：[keyed-task-lane.ts](server/src/lib/keyed-task-lane.ts)、[billing-scheduler.ts](server/src/services/billing-scheduler.ts) 将 `executeDeadlineTargets` 纳入有界去重通道 `KeyedTaskLane(5)`，受停机与 `recoveryHeld()` 门禁约束。
  - **O03／O04／O05**：[operation-budget.ts](server/src/lib/operation-budget.ts)、[budget-client.ts](server/src/lib/incus/budget-client.ts)、[traffic-scheduler.ts](server/src/services/traffic-scheduler.ts)、[traffic-bandwidth.ts](server/src/services/traffic-bandwidth.ts)、[incus-traffic.ts](server/src/lib/incus/incus-traffic.ts)、[traffic.ts](server/src/db/traffic.ts)、[app.ts](server/src/app.ts) 补齐整轮防重入与 `stopTrafficScheduler` 停机排空、跳过零增量正常实例限速复算、`pLimit(5)` 限制用户额外流量汇总、未变化时跳过冗余 DB／Incus NIC 写操作，并将带宽仲裁预算收敛至 20 秒（短于 30 秒租约）且提交前 `FOR UPDATE` 核验当前 `distributed_locks` 租约持有权。
  - **O06（停机／恢复停止门禁）**：[host-public-ipv6-sync.ts](server/src/services/host-public-ipv6-sync.ts) 在逐宿主扫描前检查 `shouldStop() || recoveryHeld()`（跨宿主全池 advisory 锁细化仍单列留待实库验证）。
  - **O12**：[system-update.ts](server/src/routes/system-update.ts) 改为文件句柄限量尾读（`<= 800,000` 字节）并剥离截断的前导 UTF-8 续字节。
  - **O13（EPay V1 查单边界）**：[epay.ts](server/src/lib/epay.ts) 为 `queryOrder` 增加 15 秒 `AbortSignal.timeout`、256 KiB 响应体上限与非 2xx 流释放（V2／UPayPro 上游主动查单能力仍属独立对账范围）。
- **功能与双端 UI 批次（F01、F02、F04、UI01–UI08、已知错误码翻译）**
  - **F01**：[auth-session.ts](client/src/api/auth-session.ts) 在过期 JWT 遇 `502/503`/网络刷新暂不可用时记录短期不可用冷却并抛出 `SESSION_REFRESH_UNAVAILABLE`，不发送过期 JWT 也不把旧 token 的 401 误判为登出。
  - **F02／F04／批量销毁汇总**：[InstanceDetailView.vue](client/src/views/InstanceDetailView.vue) 收起已下线 AFF 绑定按钮；[GiftCardsView.vue](client/src/views/GiftCardsView.vue) 补齐未使用自发礼品卡撤销退回余额与分页；[InstancesView.vue](client/src/views/InstancesView.vue) 移除批量销毁弹窗误导性的预计退款／手续费 `0` 卡片。
  - **UI01–UI08**：[ImagesView.vue](client/src/views/admin/ImagesView.vue) 弹窗改为 `100dvh` 限高＋内部滚动正文＋44px 固定底栏，并区分 `loadError` 告警重试与空目录；[HostOnboardingView.vue](client/src/views/admin/HostOnboardingView.vue) 修正宿主详情管理路由；7 处 `<style scoped>` 的 `:global(.dark) .子项` 全部改为 `:is(:global(.dark)) .子项`；[vite.config.ts](client/vite.config.ts) 修复 `findLocaleObjectRange` 将字符串内 `{count}` 误判为对象花括号的缺陷并保留双端共享 `orders`/`wallet`/`oss` 键；[locales/index.ts](client/src/locales/index.ts) 注册三语 `short`/`long` 日期格式；[SystemUpdateView.vue](client/src/views/admin/SystemUpdateView.vue) 轮询保留当前历史页码；[HostingWalletView.vue](client/src/views/HostingWalletView.vue) 手机卡补齐 `log.frozen` 徽章；登录／改密／2FA／过户／礼品卡错误统一接入 `translateError`。

### 验证证据与未变边界

- **类型、构建与守卫**：`pnpm test:check`（240 项完整归类）、`client/server type-check`、`pnpm build`（双端构建＋`test:frontend-dist-boundary-guards`＋后端构建）、`pnpm test:agent` 均 exit 0；全量 240 项守卫完成闭环验证（前 224 项见 `logs/test-run-20261206-201443`，修正 `app-worker-lifecycle` 静态 `stopTrafficScheduler` 对齐后 `225–240`、新增 `test:project-security-fixes` 58 项、`test:project-operation-fixes` 及 `app.ts`/`traffic-scheduler` 关联守卫全部 exit 0，见 `logs/test-run-20261206-212146` 与 `logs/test-run-20261206-212941`）。
- **编译产物与真机 Chrome 复验**：用户端 47 个 CSS 文件与管理端 46 个 CSS 文件除主题变量根定义外零裸 `.dark` 污染；`node scripts/test-auth-refresh.mjs` 全量 9 组浏览器回归（含过期 JWT 503 保持会话）exit 0；双端构建真实 Chrome 复验（[post-fix-ui-receipt.json](logs/project-audit-v1.8.15-20261206/post-fix-ui-2026-12-06T12-43-28.900Z/post-fix-ui-receipt.json)）确认 `consoleErrors: []`，`/login` 深色根文字 `rgb(0, 0, 0)`，`/admin/statistics` 深色根背景 `rgba(0, 0, 0, 0)`，三语 `orders.totalRecords`/`wallet.paymentMethods.alipay`/`wallet.status.pending`/`oss.protectionTitle`/`shortDate`/`longDate` 全部正常解析，`390×600` 下镜像弹窗 `top=12, bottom=588, height=576`、内部滚动 `448/568`、底栏按钮高 `44px`。
- **明确保留边界（首批提交 `69cc60d7` 时点）**：`S07/F03`、`S08`、`F05/F06`、`O06` 跨宿主锁、`O07/O08/O10/O11`、`UI09/UI10` 及依赖锁升级转入紧接的 §9 第二批落地。

---

## 9. 2026-12-07 剩余全部问题修复落地与闭环验证台账

Owner 指示「提交后要推送。推送完毕后继续修完剩下所有问题」，并在第二批验证收口后明确「提交和推送」。首批修复提交 [69cc60d7](https://github.com/masta-lee/mastaincus/commit/69cc60d7de76190d7edaa63007440ce595b3cb71) 已推送到 `origin/codex/financial-integrity-audit` 并核对远端完整 SHA 一致；随后在同一分支完成报告内剩余全部安全、运营、功能、双端 UI 与生产依赖公告修复并提交推送当前工作分支，未操作生产或发版。

### 已落地剩余修复项

- **安全与凭据恢复防线（S07、S08）**
  - **S07／F03**：[api-credentials.ts](server/src/db/api-credentials.ts)、[users.ts](server/src/db/users.ts)、[api-tokens.ts](server/src/routes/api-tokens.ts)、[oauth-provider.ts](server/src/lib/oauth-provider.ts)、[routes/oauth-provider.ts](server/src/routes/oauth-provider.ts)、[public-api-openapi.ts](server/src/lib/public-api-openapi.ts) 将新签发 PAT 默认到期收紧为 30 天（显式范围 1 小时–365 天，拒绝无到期，旧令牌保留可撤销）；写入／操作类 scope 强制验证当前密码（启用 2FA 时加验当前 TOTP 并在账户行锁内二次复核）；改密、邮箱找回、管理员密码重置及禁用 2FA 同事务按 `users -> oauth_client_apps -> oauth_grants -> tokens/codes` 锁序撤销 Web 会话、PAT、OAuth 授权与未兑换 code／refresh；用户设置页挂载 [ApiCredentialsSection.vue](client/src/components/profile/ApiCredentialsSection.vue) 支持自助查看、单项撤销与一键撤销全部 API 凭据（保留网页会话、OAuth 登录绑定与 SSH 公钥），[PasswordSection.vue](client/src/components/profile/PasswordSection.vue) 与 [TwoFactorSection.vue](client/src/components/profile/TwoFactorSection.vue) 三语明确披露凭据撤销范围。
  - **S08**：[run-system-update-task.ts](server/src/scripts/run-system-update-task.ts)、[system-version.ts](server/src/lib/system-version.ts)、[start-system-update-task.ts](server/src/scripts/start-system-update-task.ts)、[routes/system-update.ts](server/src/routes/system-update.ts)、[install-panel.sh](scripts/install-panel.sh) 移除 `applyGitUpdate` 无签名源码构建回退，统一默认 `SYSTEM_UPDATE_APPLY_MODE=artifact`，任何入口缺少可信验签发行包均以 `OTA_SIGNED_ARTIFACT_REQUIRED` 失败闭合。
- **运营并发、恢复续接、启动分页与自升级监督（O06–O08、O10–O13）**
  - **O06（跨宿主锁拆分与事务外冷建连）**：[host-public-ipv6-sync.ts](server/src/services/host-public-ipv6-sync.ts) 将冷连接移至事务外并在行锁内复核宿主 URL／证书／指纹（变化即拒绝 `IPV6_MANAGEMENT_IDENTITY_CHANGED`），移除跨远端 I/O 的全池锁，改为最多 3 台并发、按单宿主锁＋有序冲突公网 IPv6 地址锁串行化，停止时通过 `AbortController` 立即取消在途请求。
  - **O07（旧实例备份恢复续接与原生 404 来源鉴别）**：[restoreTaskWorker.ts](server/src/workers/restoreTaskWorker.ts)、[restore-task-steps.ts](server/src/db/restore-task-steps.ts)、[restore-identity.ts](server/src/lib/incus/restore-identity.ts)、[incus-client.ts](server/src/lib/incus/incus-client.ts)、[incus-utils.ts](server/src/lib/incus/incus-utils.ts) 增加独立有界 reconciler（最多 2 并发、单次 90 秒预算、同批次持久最多 6 次退避 admission、永久人工任务不占槽饥饿后续任务），仅凭已存原批次 UUID／配置／原生 `Success/200` 操作回执续接；新增 `IncusTransportError`（`nativeResponse=false`），要求 `type:'error'`＋字符串 `error`＋整数 `error_code === HTTP status` 才认定为原生 `IncusApiError`，阻断代理 HTML 404 误过缺失门禁，并同步补齐 `EXCLUDED_FROM_SUITE` 本地 mTLS 夹具的 `error_code`。
  - **O08（启动完整性校验有界分页）**：[integrity-batches.ts](server/src/lib/integrity-batches.ts)、[financial-integrity.ts](server/src/lib/financial-integrity.ts)、[authentication-integrity.ts](server/src/lib/authentication-integrity.ts) 在保持原 120 秒期限、事务隔离级别、advisory lock 与 44 项签名／写保护声明不变的前提下，将整表读取和逐行 N+1 seal／原行查询改为 256 行原生单键／复合键 keyset 分页及流式钱包账本 SHA-256。
  - **O10（Agent 独立验签升级监督器与健康回退）**：新增 [cmd/incudal-agent-upgrade-supervisor/main.go](agent/cmd/incudal-agent-upgrade-supervisor/main.go) 与 [internal/upgrade](agent/internal/upgrade/) 监督协议、独立 Ed25519 用途 `payincus/agent-upgrade-supervisor/v1` 双架构打包签名（[build-release.sh](agent/scripts/build-release.sh)、[agent-package-signature.mjs](scripts/agent-package-signature.mjs)、[prepare-preview-agent.mjs](scripts/prepare-preview-agent.mjs)、[check-agent-release-state.mjs](scripts/check-agent-release-state.mjs)、[agent-install.sh](server/templates/agent-install.sh) 含 `INCUDAL_AGENT_SUPERVISOR_ONLY=1` 与 FD 锁隔离）、主控升级门禁 [routes/agent.ts](server/src/routes/agent.ts)（无已验签监督器拒绝下发裸升级指令并返回 `AGENT_UPGRADE_SUPERVISOR_REQUIRED`）及旧 v1.0.17 维护引导脚本 [prepare-legacy-agent-supervised-upgrade.mjs](scripts/prepare-legacy-agent-supervised-upgrade.mjs)；新版本必须取得匹配进程／二进制指纹与新鲜认证心跳回执且稳定运行 10 秒才提交，否则原子恢复原二进制。
  - **O11／O12／O13**：[install-panel.sh](scripts/install-panel.sh) 与 `deploy/*.service.example` 移除无业务消费者的 Redis 安装与 `Requires/After=redis-server.service`；[routes/system-update.ts](server/src/routes/system-update.ts) 日志读取失败返回 `503 SYSTEM_UPDATE_LOG_UNAVAILABLE` 且前端保留旧日志并持久告警；新增 [payment-query-policy.ts](server/src/lib/payment-query-policy.ts)，对无签名主动查单协议的 EPay V2 与 UPayPro 持久标记并展示三语 `callback_only` 核对／重发签名回调指引（[checkout-payments.ts](server/src/services/checkout-payments.ts)、[recharge.ts](server/src/routes/recharge.ts)、[CheckoutPaymentPanel.vue](client/src/components/CheckoutPaymentPanel.vue)、[WalletView.vue](client/src/views/WalletView.vue)），不伪造网关查单或放宽验签窗口。
- **用户端功能、双端 UI 收口与依赖安全升级（F05、F06、UI03 续修、UI09、UI10、依赖公告清零）**
  - **F05／F06／API 包装类型**：[PoolPurchaseWizard.vue](client/src/components/purchase/PoolPurchaseWizard.vue) 接入发行版关联 `InitCommandSelector` 并在切镜像／切会话时清空旧选择；[routes/oauth.ts](server/src/routes/oauth.ts) 在提供商返回 `error` 时仍先验证并消费一次性 `state` 再按 `bind/login` 跳回对应入口，配合 [oauth-feedback.ts](client/src/utils/oauth-feedback.ts)、[router/user.ts](client/src/router/user.ts)、[router/admin.ts](client/src/router/admin.ts)、[OAuthSection.vue](client/src/components/profile/OAuthSection.vue) 提供会话绑定的取消／超时／登录码兑换失败三语提示；统一 `users.get`、`oauth.getProviders/getBindings`、`help.categories` 前端返回类型。
  - **UI03 续修／UI09／UI10**：将 7 处 `<style scoped>` 深色规则由 `:is(:global(.dark)) .子项` 改为标准 `.dark .子项`（编译为 `.dark .子项[data-v-*]`，同时满足零裸 `.dark` 根污染与深色子规则真实生效）；补齐 [SystemUpdateView.vue](client/src/views/admin/SystemUpdateView.vue)、[BillingView.vue](client/src/views/admin/BillingView.vue) 日对账工作台、[OAuthAuthorizeView.vue](client/src/views/OAuthAuthorizeView.vue)、[AdminLoginView.vue](client/src/views/admin/AdminLoginView.vue) 与新增错误码的三语本地化及双端剪枝隔离；[tailwind.config.js](client/tailwind.config.js) 与 [kawaii-cloud.css](client/src/styles/kawaii-cloud.css) 将公共业务壳收敛为纯黑白（`#ffffff`／`#000000`＋`--kawaii-on-primary`，消除深色白按钮白字不可见与毛玻璃模糊），娱乐／徽章组件通过 `data-game-colors` 保留原彩色语义。
  - **生产依赖公告清零**：升级 `dompurify` 至 `^3.5.1`，锁文件 overrides 固定 `minimatch` `11.0.10` 与兼容 Node 22.12+／Windows shim 的 `cross-spawn@7` `7.1.2`。

### 第二批验证证据与保留的真实边界

- **全量守卫、构建与审计扫描**
  - `pnpm test:check`：250 项（含新增 `test:project-user-followups`、`test:api-credentials-guards`、`test:profile-api-credentials-guards`、`test:integrity-startup-batching-guards`、`test:restore-continuation`、`test:ipv6-sync-concurrency`、`test:update-artifact-failclosed`、`test:payment-query-policy`、`test:agent-package-signature`、`test:agent-upgrade-preflight`）完整归类 exit 0。
  - 全套 250 项守卫闭环通过：首轮全跑 248/250 通过（`logs/test-run-20261207-021101`），对齐对账与更新页本地化守卫断言后，`test:financial-reconciliation-guards` 与完整未删减 `test:system-update-guards`（含 193 组 Bash/dotenv 矩阵）复跑 2/2 通过（`logs/test-run-20261207-045107`），路径清理后凭据与启动分页守卫复跑 3/3 通过（`logs/test-run-20261207-051146`）。
  - `pnpm build`（双端构建＋`test:frontend-dist-boundary-guards`＋后端编译）：exit 0；编译产物扫描确认 `user`（48 CSS）与 `admin`（46 CSS）仅 1 处根主题变量 `.dark`，且各有 24／45 条有效 scoped `.dark` 子规则；双端 JS 解码探针确认管理端不含个人令牌面板文案、用户端不含更新／对账／管理登录文案。
  - `pnpm test:agent`：全包 exit 0（`internal/upgrade` 真实受控子进程监督／回退／空锁证明／安装锁互斥耗时 93.814s）；`bash scripts/test-install-panel-guards.sh`、`node scripts/test-repository-source-guards.mjs`、`node scripts/test-agent-installer.mjs`（66 组隔离安装与 `SUPERVISOR_ONLY` 场景）均 exit 0。
  - 独立传输与安全浏览器专项：`test:system-image-transport`、`test:review-restore-transport`、`test:guest-network-clock-transport`、`test:request-budget-transport`、`test:review-terminal-opening`、`test:review-terminal-reconnect`、`test:security-csp-browser`（双端×三语真实 CSP 头阻断内联脚本）、`test-markdown-browser.mjs`、`test-markdown-attributes.mjs` 全部 exit 0。
  - `pnpm audit --prod --json`：exit 0，`{ info: 0, low: 0, moderate: 0, high: 0, critical: 0 }`（`logs/project-audit-v1.8.15-20261206/dependency-audit-after.json`）。
  - 真实 Chrome 交互与截图复验：`logs/project-audit-v1.8.15-20261206/followup-browser-2026-12-06T19-53-37.363Z/receipt.json` 确认 `errors: []`，个人凭据三语×明暗 44px 按钮与原生确认撤销、选购向导初始化命令快照进入直接购买草稿、管理端深色白底黑字主按钮（`rgb(255,255,255)`／`rgb(0,0,0)`）、更新历史翻页保持及日志读取失败保留旧输出全部通过。
  - 全量 157 个候选改动／新增文件零 CRLF、零私钥／token／本机私有路径命中，`git diff --check` 零告警。
- **诚实保留的运行环境与运维边界**
  - 本机无独立测试 PostgreSQL 实例与 Linux root/systemd 环境：真实 PG 并发锁等待链／查询计划／120 秒容量阈值、Linux 原生 UID/GID/symlink/flock/systemd/OpenRC 服务切换、已部署旧 Agent `v1.0.17` ELF 的真机首次引导升级仍须由同提交 Linux CI 与隔离测试机验收，不以本地内存／子进程夹具冒充。
  - 来源 IP 口径（`TRUST_PROXY`）属部署拓扑配置项，须按实际生产边缘／反代地址配置而不在代码内盲信任意转发头；锁定宽表候选与整机公网灾备／OSS 首要目标继续按 `OWNER_REQUIREMENTS.md` 既有门槛管理。

## 10. 2026-12-07 CI 失败精修与本地实证

第二批提交 [a2d1f843](https://github.com/masta-lee/mastaincus/commit/a2d1f8435fc4a4f36761fc2488d0b79d0dd2c278) 已按 owner「推送 main 跑 CI」同步工作分支与 main。原 [CI 47716433416](https://github.com/masta-lee/mastaincus/actions/runs/47716433416) 终态 failure（23 项成功、7 项失败）；[Alpine SSH security 47716433415](https://github.com/masta-lee/mastaincus/actions/runs/47716433415) 与 [Agent Build & Release 47716433422](https://github.com/masta-lee/mastaincus/actions/runs/47716433422) 均终态 success。原失败不删除、不重跑掩盖，完整日志保存在原本机私有目录。Owner 先要求「仅本地修复」，后追加「做完请推送，并追踪CI状态」，本批依最新要求完成本地验证后提交推送并跟进新完整 SHA。

### 三类根因与最小修复

| 根因 | 修复与保护 |
|---|---|
| Incus 错误来源分类与旧 mTLS 夹具不一致 | [incus-client.ts](server/src/lib/incus/incus-client.ts) 只对 `/1.0/operations/<id>/wait` 接受真实 Incus 6 的 HTTP 200＋`type:error`＋字符串错误＋整数 `error_code` 400–599；保持 `statusCode=200`，不制造 404 缺失证明。非 wait 路径仍要求错误码严格等于 HTTP 状态。8 个删除／到期／续费／存储／端口／赠送／网络夹具补原生 numeric `error_code`，不放宽产品门禁。 |
| Agent 正向升级夹具未提供新监督器合同 | [test-agent-release-concurrency.ts](server/scripts/test-agent-release-concurrency.ts) 与 [test-agent-heartbeat-upgrade-deadline.ts](server/scripts/test-agent-heartbeat-upgrade-deadline.ts) 补已认证心跳中的监督器回执和双架构 Agent／supervisor 的独立用途 Ed25519 签名；并发哈希断言从 2 个 Agent 资产更新为 4 个完整资产。只用运行时生成的测试发行密钥，不访问真实私钥，不修改生产验签或拒绝旧裸升级的逻辑。 |
| 批量销毁浏览器仍读取已删除的退款汇总 computed | [test-instance-batch-billing.mjs](scripts/test-instance-batch-billing.mjs) 改验真实可销毁项的零退款／手续费，并要求销毁弹窗实际存在且不含误导 `¥0.00` 汇总。断言只检查目标弹窗，不把页面其他正常零金额当作错误；不恢复已删除 UI 或退款业务。 |

### 本地验证已完成

- **真实 PostgreSQL 集成：11/11 自然 exit 0。** 新建只监听 loopback 的独立 Windows PostgreSQL **16.14**，每个用例使用独立空 `_pool_test`／`_expiry_test` 数据库并执行真实 Prisma migrations；不使用旧库、生产数据或 SSH 转发端口。覆盖 Agent 并发发布下载、心跳升级期限、存储容量与导入、管理员删除、续费后自动开机、批量端口、完整赠送准备、单连接 IPv6 赠送、宿主网络同步与到期停删／回执丢失。真实 Fastify／HMAC／PG 与本机 mTLS Incus 模拟分别说明，不冒充 Linux 原生 Incus。源码 SHA 冻结前后相同，任务自有 PostgreSQL 正常停止，原测试服务保持。
- **Incus mTLS 错误回归通过。** [test-review-restore-transport.ts](server/scripts/test-review-restore-transport.ts) 直接断言 HTTP 200 wait 错误是 `IncusApiError/nativeResponse=true` 而非 transport，且真实恢复流程只读取一次精确操作回执并产生 `IncusOperationFailedError`；HTML／任意 JSON／缺码／字符串码／错码／非字符串错误及非 wait HTTP 200＋404 仍不能成为原生缺失证明，原超时／取消／换 pin 拒绝保持。
- **相关守卫 9/9 通过。** Agent upgrade preflight、Agent install command、frontend route、frontend i18n（原本地 `test-run-20261207-101754` 4/4）；restore continuation（122 行为场景）、Incus pool、user destroy order、instance delete order、Incus certificate paths（本批私有 `test-run-20261207-110654` 5/5）。测试清单仍为 250 项，本批不新增脚本、不重新运行无变化全量。
- **真实 Chrome 浏览器回归自然 exit 0。** 批量续费／销毁的当前目标、预览 ABA、重复提交、余额／验证码、迟到写入、失败重试、会话／路由切换、卸载及三语手机触摸／桌面流程全部通过；API 为隔离夹具，不是生产付款／销毁。
- **双端 type-check、build:server、build:client 与最终 dist 边界守卫通过。** 用户／管理员两端均完成最终构建，`test:frontend-dist-boundary-guards` 直接检查最终产物并自然 exit 0；前端产品文件本批未改，双端原剪枝与路由守卫保持。16 个待提交文件的 LF／敏感模式扫描及 `git diff --check` 零告警。
- **环境／工具失败如实保留。** 初次单跑传输测试遗漏 `DATABASE_URL`，错误地用 suite `--only` 选择已登记为独立集成的脚本，以及把整页正常零金额纳入弹窗断言的失败均已纠正并保留输出。临时 PG 身份校验最初因 inet 文本格式比较拒绝；改用 `host(inet_server_addr())` 且继续检查完整数据目录／PID，原失败回执和正常停止保留。没有为跑绿修改产品鉴权、金额、期限或未知身份保护。

### 云端与生产边界

本批 [2474d415](https://github.com/masta-lee/mastaincus/commit/2474d41533349ec30ef3ea483d4bca28e94f3727) 已原子推送工作分支与 main，并核两远端完整 SHA 一致。[CI47742204353](https://github.com/masta-lee/mastaincus/actions/runs/47742204353) 已终态 29/30 成功、1 项失败；[SSH47742204345](https://github.com/masta-lee/mastaincus/actions/runs/47742204345) 为 9/9 成功，原三类 CI 根因已在相关 Linux 步骤通过，唯一后续失败及补充处理见 §11。Agent workflow 本批不匹配其 paths，未触发，不把前一提交成绩冒充本提交 Agent 工作流通过。旧 v1.0.17 首次引导升级的现场结果及原云 OSS／公网灾备范围继续独立记录；未打 tag／正式发版、OTA、连接生产、变更客户、消费旧恢复 ENTRY 或改原 ARM／B1／hold／72h 证据。

## 11. 2026-12-07 云端回归与恢复保护夹具收口

- **云端真实终态**：`2474d41533349ec30ef3ea483d4bca28e94f3727` 的 CI 已 29/30 成功；唯一失败是 `Pool delivery and deletion integration (0)`／job `146375736788`，停在 [test-review-restore-authorization.ts](server/scripts/test-review-restore-authorization.ts) 原第 212 行，actual=`PROCESSING`、expected=`PENDING`。此前管理员删除、到期计费、存储、并发 Agent、批量浏览器与真实 Linux Incus 相关原失败步骤已通过。完整失败日志 219046 B／SHA-256 `db70f7c5f82ac4368eb9560c69bec19ff7dae98b2af50857dbf1633dd93de76c` 私有保全，旧失败保持。
- **根因与最小修复**：现行 [restoreTaskWorker.ts](server/src/workers/restoreTaskWorker.ts:236) 在恢复保护或停止时直接拒绝新执行，不把已领取的原 `PROCESSING` 尝试伪装成可取消的 `PENDING`。旧集成测试混用了领取前与领取后的状态合同。仅修测试：领取前仍待执行，领取后保留处理门禁；比较整个原任务行不变、保护内零连接探测／零客机写、已领取取消返回 null；解除保护后由同一 `attemptId`／`startedAt` 到达受控 mTLS 准备拒绝，依旧零客机写。未修改产品 worker、恢复保护、取消权限或续接预算。
- **先复现再验证**：独立空 PostgreSQL16.14 上，原测试自然 exit 1 且同一行／同一 actual 与 expected 复现；修正后完整恢复授权专项 **20.11s／exit 0**，包括所有原归属／会话／工作流／队列／CAS 断言。其后被该 CI 步骤遮挡的完整恢复替换 **16 个 PG/mTLS 场景**也通过（**16.37s／exit 0**），包括特权与错身份拒绝、备份／快照清单变化、导入／删除／改名／开机故障、丢失回执和最终 DB 回滚。两项合计 2/2，自有 PG 正常停止，源码冻结前后一致；原本地失败回执保留。
- **本批范围**：只改一个集成夹具与证据台账。Server type-check、LF 与 `git diff --check` 通过；业务／前端源码未变，已有类型、双构建和其他守卫沿同来源证据保留，不重复整套测试。下一提交仍须实际推送并核同完整 SHA 的 CI，当前不把 29/30 或本地 2/2 记成最终 CI 全绿，生产／客户／ARM／B1／hold／72h 与两 OCIWorker 目录保持。

## 12. 2026-12-07 后续原生 CI 回归候选（待同提交 Linux CI）

补充 [e67f4765](https://github.com/masta-lee/mastaincus/commit/e67f4765b03d16e6e2f785f7f32a3683efeab36f) 已原子推工作分支与 main，远端 SHA 一致。[CI47747622286](https://github.com/masta-lee/mastaincus/actions/runs/47747622286) 终态为 **27 成功／2 失败／1 跳过**：原恢复授权失败已经通过，剩余是 Lint 任务中执行的 Go 监督器回归（job146392941197）与 AMD64 CentOS Stream 9 原生首次初始化（job146392941455）；Build 因前置失败跳过。两份完整日志分别 158284 B／SHA `b6e8bc1fe399c040ed140a30c45d997309743c4c218d257c6eb9832b0577e049`、234387 B／SHA `8f9958c7ae2b73ac3ec1824f052f8962a0bf5cc7f28a485082db58d5c442598f` 私有保留，未盲重跑原失败。

### CentOS / RHEL 初始化

- 原日志确认 `cloud-init-per` 和 DNF 从 04:14 到 04:23 仍处于缓存预热，`write_files`／必需初始化脚本尚未执行；网络路由、系统 CA 与独立 HTTPS 对照正常，但没有足够原 DNF 日志认定具体失败镜像站。代码中 `dnf makecache`／`yum makecache` 没有总时限，而且 cloud-init 随后还有独立默认包更新／安装，未经过现有受检安装器的重试与元数据修复。
- 先新增对应守卫并复现缺失总期限及重复默认更新，再修 [incus-config-container.ts](server/src/lib/incus-config-container.ts)、[incus-config-vm.ts](server/src/lib/incus-config-vm.ts)：可选缓存预热 `timeout -k 5 120`，保留现有安装器使用的 DNF/YUM 15 秒／retries=2 选项；RHEL 容器／VM 显式 `package_update:false`、`packages:[]`，完整原必需包统一走已有受检安装器（容器仍含 curl/wget/sudo/CA/SSH/文本与网络工具，VM仍含 qemu-guest-agent/SSH客户端/curl/CA）。仓库 URL、GPG、TLS、重试次数与真实初始化成功标记不放宽；旧客户磁盘不执行这些新盘初始化动作。
- [DNF 官方配置](https://dnf.readthedocs.io/en/latest/conf_ref.html) 已核：timeout/minrate 是连接／传输限制，retries 主要描述包下载，不是整个 makecache 的总时限。没有用增加开通期限、禁用验签或更换仓库来跑绿。[smoke-provisioning-six-incus.ts](server/scripts/smoke-provisioning-six-incus.ts) 只在原生 CI 诊断增加 DNF/YUM 等待状态与限量 DNF 日志，沿原脱敏处理。
- [test-dedicated-delivery.ts](server/scripts/test-dedicated-delivery.ts) 新增健康／受控超时后的下阶段继续、完整包清单及容器／VM重复默认包处理禁止；原19镜像别名×容器/VM×密码/公钥、真实 SSH 登录／错误密码／pin／旧算法与身份保护守卫保持。最终四个服务器文件 SHA 冻结前后相同，server type-check、build:server、dedicated-delivery、Alpine SSH 守卫均自然 exit 0；Linux 原生 CentOS 同提交结果仍待 CI，不把本机受控 shell 适配器说成真实 DNF 下载或 Linux process cancellation 通过。

### Go 监督器

- 原 CI 的 `TestSupervisedUpgradeActualChildrenFailuresRestoreOriginal/unauthenticated-heartbeat` 在认证健康判断前的 ready 交接读取报单链接校验错误。已确定性构造对应文件生命周期：监督器原子替换状态时，已打开的旧 inode 可退休为 Nlink=0；原读取器拒绝。Windows真实POSIX删除／同步原子替换证明相同机制（旧读取自然 exit 1），不是对原Linux CI具体FD的轨迹回放。
- 最小修复仅 [files.go](agent/internal/upgrade/files.go:166)、[files_linux.go](agent/internal/upgrade/files_linux.go:25) 与现有两份监督器测试：Nlink仍必须1，只有其他安全元数据／私有模式均通过的Nlink=0旧FD，且当前命名路径为不同普通inode时，关闭旧FD并最多3次完整重新打开。每次继续检查安全父目录、NOFOLLOW普通文件、属主／权限／单链接、16KiB大小、读前后身份／尺寸／mtime与严格JSON；不休眠、不延长期限，不接受退休inode为二进制身份，不吞硬链接、坏权限或泛化错误。认证心跳、签名与健康稳定窗口未改。
- 已审窄diff与验证日志：Windows真实成功及六种故障回退／三种泛化错误拒绝／状态边界 focused **28.925s／exit 0**；成功helper实际exit0、失败helper实际exit3，旧／候选已退出，当前运行证据匹配自有活进程，原字节／配置／身份／保护子进程保持。退休FD受控诊断七正反控 **exit 0**（重开2次、连续替换最多3次、旧／新硬链接、坏大小／JSON／尾随数据及FD关闭）；三项签名／安装／controller升级preflight守卫均0。Linux AMD64／ARM64测试二进制ELF架构与完整SHA已核，交叉编译0但未执行。
- **Windows全量仍未通过**：第一次私有TMP使AF_UNIX路径过长；核实同一私有目录的NTFS8.3短路径后，report相关项通过，但最终全Agent仍exit1，剩两项Windows rename-over-open共享拒绝／ready交接失败。它们是Nlink=1共享冲突，不是退休FD分类；不将其吞成重试、不再盲跑第三轮，完整两轮失败与共享冲突确定性控制均保留。Linux原生退休FD回归、完整Agent和最终同提交CI尚须实际验收，当前不记为已通过。

本批 [99582af0](https://github.com/masta-lee/mastaincus/commit/99582af091763793a517ce8c639777088e6f9d7a) 已在现有授权下原子推工作分支与 main，完整远端 SHA 一致。[CI47761681285](https://github.com/masta-lee/mastaincus/actions/runs/47761681285)、[SSH47761681360](https://github.com/masta-lee/mastaincus/actions/runs/47761681360)、[Agent47761681409](https://github.com/masta-lee/mastaincus/actions/runs/47761681409) 已触发，当前仍在跟踪实际终态，未记为通过。不因此发版、OTA、操作生产／客户或改原ARM／B1／hold／72h材料。

## 13. 2026-12-07 最终同提交 CI 终态与保存

前文「待CI／进行中」是各轮候选时点记录，以本节及 HANDOFF 顶部最终结果为准。已核三个完整回执的 `headSha` 均为 **99582af091763793a517ce8c639777088e6f9d7a**，工作流均 `completed/success`，没有失败或取消：

| 工作流 | 终态证据 |
|---|---|
| [CI47761681285](https://github.com/masta-lee/mastaincus/actions/runs/47761681285) | **30/30 成功**，无跳过job；Lint中的完整 Linux Test Agent、两架构 CentOS原生交付、六机器池分片及最终Build均success。 |
| [Alpine SSH security47761681360](https://github.com/masta-lee/mastaincus/actions/runs/47761681360) | **9/9 成功**。 |
| [Agent Build & Release47761681409](https://github.com/masta-lee/mastaincus/actions/runs/47761681409) | **8 项成功、1 项预期跳过**；唯一跳过为 Publish Agent Release，不是测试失败或正式发行完成。双架构旧官方仓库、客户网络保护、兼容构建与Build Agent均success。 |

完整终态回执保存在原本机私有目录，SHA-256 **1542d00435abd2921f483bd570d0b15ccf206c66835076ed4a9ae1834148c6e2**。原47716433416、47742204353、47747622286的失败、Windows全量两轮失败与POSIX／共享冲突诊断全部保留，未靠重跑旧失败掩盖根因。

本节只保存最终CI文档；文档提交不改变任何业务／测试源码、依赖、版本或工作流，业务树与上述已通过99582af0完全一致，使用文档专用skip-ci标记避免重复同套源码CI。源码CI终态、文档提交及生产证据分别记录。

**保留边界**：Windows全量Go的两项原子改名共享拒绝未改记为通过；LinuxCI通过不等于Windows全绿。旧已部署Agent首次引导升级、真实OSS／公网A完全失联及原完整灾备／72h范围仍按原实机证据管理，不因本轮源码CI闭环而宣称完成。未打tag、正式发版、OTA、连接生产或操作客户，原ARM／B1／hold／身份及两OCIWorker保护保持。

## 14. 2026-12-07 Windows本地测试兼容性闭环

Owner在确认重要性／优先级后明确「修Windows测试」。本节记录新的本地源码验证，前文Windows未通过是旧源码时点事实；本轮未提交推送或派发远端CI，不把99582af0的LinuxCI算作这批源码的CI。

### 原因与最小修复

- 在相同私有短TMP目录，真实打开状态读FD后同步调用原writeJSON，旧实现自然exit1，明确为Windows标准原子替换在目标仍被读时Access denied；仅加入DELETE共享仍同位置失败，未靠重复盲跑或延长期限赌通过。
- [file_identity_windows.go](agent/internal/upgrade/file_identity_windows.go) 用Windows原生只读句柄，允许READ／WRITE／DELETE共享，打开重解析点本身并拒绝非磁盘、目录及重解析对象；真实单链接仍强制1，只有已退休的0链接FD沿既有严格状态读取流程识别，硬链接及泛化错误不重试。
- [state_file_rename_windows.go](agent/internal/upgrade/state_file_rename_windows.go) 只允许同目录状态发布，使用锚定的Go `os.Root.Rename` 原生POSIX替换语义。此API在Go1.25已加入，与原go.mod1.26.11兼容；本次实际工具Go1.27.3 windows/amd64。没有自写未验证的Win32结构体／复制覆盖回退，也不绕过只读目标或禁止共享句柄。
- [files.go](agent/internal/upgrade/files.go:285) 仅将状态发布切换至平台helper；[state_file_rename_other.go](agent/internal/upgrade/state_file_rename_other.go) 继续原os.Rename操作。Linux UID／GID／权限／单链接验证、签名／认证健康、16KiB状态上限、三次重开和原期限均未放宽。其他非Linux／非Windows的原打开逻辑只原样移动至现有platform文件。

### 已完成验证

- [state_file_windows_test.go](agent/internal/upgrade/state_file_windows_test.go) 同步制造打开后发布，确认真实旧FD links=0、读到新ready状态、两次完整打开及所有句柄关闭；连续替换仍最多3次。旧／新硬链接、目录、空／超大／坏／尾随JSON拒绝，禁止DELETE共享及只读目标仍发布失败且原状态保持。
- 原安装锁忙→释放→就绪、安装锁持有至发布、回滚启动／停止失败及禁止重放，以及新正反控和泛化错误／状态边界，focused **49.62s／exit0**。
- 冻结七个Go文件与go.mod前后SHA一致，一次完整Windows **`go test ./... -count=1` 105.21s／exit0**，其中upgrade **63.955s**；report等其余包也通过，原两项共享冲突已在当前本地源码消除。
- Agent签名、controller升级preflight、安装命令三守卫均exit0。Linux AMD64／ARM64升级测试交叉编译分别 **12.41s／9.92s，均exit0**；本轮未执行Linux原生测试或远端CI，未把交叉编译当成实际运行。
- 一项Windows符号链接负控因缺少本机创建权限明确skip；没有启用开发者模式、改变安全权限或记成通过。Linux-only测试按既有平台条件跳过，Windows整套命令的exit0不代表所有平台用例均执行。

所有旧失败与本轮before／仅共享／修后／全量日志及源码SHA回执在仓库外原私有目录保留。仅清理本任务新生成的两份交叉编译测试二进制并保留架构／完整SHA记录，不删旧证据、真实备份或恢复输入。已有清理文档改动、原ARM／B1／hold／72h与OCIWorker保护保持；未commit、push、tag、发版、OTA、生产或客户操作。

## 15. Windows修复独立提交与CI跟踪

Owner随后明确「提交推送Windows修复，并追踪CI状态」。本批将七个已冻结验证的Go源码／回归文件及对应Windows授权、验证记录独立提交推送，硬盘清理段仍保留本地，不上传生成缓存、私有日志或无关未跟踪文件。源码字节与已通过的Windows完整全量、定向回归、三守卫及双Linux编译记录一致，不重复已通过测试；本批独立提交 [b0889017](https://github.com/masta-lee/mastaincus/commit/b0889017f2c8dced9e286d533d14217a1bd09bb7) 已原子推工作分支与main，完整远端SHA一致。源码与验证字节匹配，同文件内清理段仅留本地，暂存／提交中不存在该清理段。同完整源码SHA **b0889017f2c8dced9e286d533d14217a1bd09bb7** 的 [CI47854010600](https://github.com/masta-lee/mastaincus/actions/runs/47854010600) 已 **30/30成功**，无失败／取消／跳过job；其中Linux完整Test Agent步骤success。[Agent47854010530](https://github.com/masta-lee/mastaincus/actions/runs/47854010530) 已 **8项成功、1项预期跳过**（Publish Agent Release），工作流success，不代表正式发行。两份完整终态回执已逐项核headSha/status/conclusion，合并回执SHA-256 **07e375fb43e08a6184e1eaa51022791b36fdfba39408d28493eb4c602510bb72**，不以旧99582af0成绩代替本次CI。

远端现有工作流运行Linux；Windows-only回归是本地实际全量105.21s／exit0，Windows符号链接负控权限skip未改记通过，不冒充远端Windows job。最终只保存本节及对应Windows交接文档，不修改已通过b0889017的业务／测试／依赖／工作流，文档提交使用skip-ci避免重复无变化源码CI。硬盘清理段仍仅留本地，原失败、当前源码与CI／实机／生产范围分别留证。未tag、正式发版、OTA、生产／客户操作；未放宽文件、签名或健康验证。
