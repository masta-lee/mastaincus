# v1.8.16 JWT伪造登录与凭据用途检查

日期：2026-12-08。Owner提供其他项目的alg=none／MD5账号示例作为参考，要求检查本项目管理员和普通用户伪造登录；正常使用自动退出问题一并保留。发布源码fbe4d68a／当前HEAD3d48dedc，产品源码未修改。本轮只读源码及本地隔离验证，不向生产发送伪造请求，不读取／打印生产密钥、token或cookie，不提交推送或再发行。

## 结论

**本轮没有复现alg=none、无签名、改身份／角色或错误密钥能伪造本项目管理员／用户Web登录。** 本项目用真实签名JWT及数据库当前会话／用户权限，不用MD5(username)作为登录证明。不能因别项目示例中的account字段在本项目无效就声称安全；本轮同时用了本项目正确的id／role／sid／iat／exp字段。

共用会话路径的**误401／误退出是已确认可靠性缺陷**，不等于攻击者能通过验签，详见[双端会话检查](upgrade-admin-session-audit-2026-12-08.md)。另确认OAuth state与登录码的解析用途区分不严，应定向加固；当前后续数据库绑定门槛挡住已测试混用，未证明可借此任意伪造他人或管理员会话。

本结论有明确范围：不是所有业务接口的动态渗透或完整生产身份审计，也不保证签名密钥／数据库最高权限失陷后仍不可冒用。

## 1. Web JWT签名与当前权限

- [app.ts:312](../server/src/app.ts:312) 注册@fastify/jwt并配置静态服务端JWT_SECRET，默认签发HS256。[三认证入口](../server/src/app.ts:469) 实际调用request.jwtVerify，再核原会话和当前用户，未使用jwt.decode作为HTTP授权。
- [ensureActiveAccessToken](../server/src/app.ts:407) 要求用户id／iat、当前恢复用途、有效未撤销会话，重读数据库的username／role／status；[ensureCurrentAdmin](../server/src/app.ts:456) 再限定当前admin／active。客户端把role改为admin不修改服务端数据库角色。
- [security-config.ts](../server/src/lib/security-config.ts:22) 在生产启动前拒绝缺失、短、已知development/default及复杂度不足的配置。[app.ts:844](../server/src/app.ts:844) 不合格即退出，普通监听在检查之后。已核六个实际配置控制，不把源码development fallback误当已确认生产签名密钥；未核实际线上环境值。
- JWT注册未显式列出允许算法；当前实际插件拒绝none和测试中的非受信算法／密钥，并未主动采用token头中JWK或JKU。可显式收紧允许算法作加固，但当前不按无签名绕过统计。
- 前端为刷新时限／身份快照解码payload，只影响UI／请求准备，不能据此通过服务端签名与权限校验。浏览器localStorage被改不等于后端授权成功。

## 2. 已实际执行的48个伪造请求

使用当前Fastify JWT注册、三真实认证回调及当前会话校验函数，挂在本地测试路径；有效原账户／会话为受控数据库数据，不加载生产应用或触及实例。三入口authenticate／authenticateAdmin／authenticateUser，每入口16类输入，共48请求：

- 正确管理员字段alg=none、正确用户字段alg=none、对方account/MD5格式alg=none。
- 缺签名、修改id／role／sid、仅改role、改exp、替换算法头但保留旧签名。
- 随机错误HMAC密钥、公开development fallback用于生产测试服务。
- token头嵌入攻击者JWK、攻击者JKU、攻击者自签RS256。
- 不透明refreshToken冒充Web JWT、正确签名但已过期、正确签名但nbf尚未生效。

**全部返回401，零数据库查询、零受保护handler执行。** 控制JKU接收器请求计数为0，未因头部URL访问它。本轮没有打印任何可用原始token或签名密钥。

## 3. 18个合法／权限正反控

三入口各6组，共18请求，均符合预期：

| 输入 | 普通认证 | 管理员认证 | 用户认证 |
|---|---:|---:|---:|
| 有效用户会话 | 200 | 403 | 200 |
| 有效管理员会话 | 200 | 200 | 403 |
| 测试服务端故意签入admin声明，但DB仍是普通用户 | 200，响应role=user | 403 | 200，响应role=user |
| 正确签名但sid属于另一用户 | 401 | 401 | 401 |
| 正确签名但账户已封禁 | 401 | 401 | 401 |
| 正确签名但sid缺失 | 401 | 401 | 401 |

“故意签入admin”仅由隔离测试发行密钥生成，是验证当前DB角色复核的正反控，不意味着普通用户有该签名能力。生产缺签名／篡改请求在前节已于DB查询之前拒绝。

## 4. OAuth登录码与类型混用

[security.ts](../server/src/lib/security.ts:1320) 的OAuth state和[一次性登录码](../server/src/lib/security.ts:1632)是两段payload.HMAC，不是JWT三个segment；都用服务端密钥、常量时间比较、TTL和单次nonce。修改userid／role、无签名／错误key、alg=none三段、过期和正常重复消费的控制符合预期。

**已确认解析器加固缺口**：[verifyAndConsumeOAuthState](../server/src/lib/security.ts:1381) 与[verifyAndConsumeOAuthLoginCode](../server/src/lib/security.ts:1659)签名消息未区分用途，反序列化也未完整验证对应结构。因此新鲜、服务器合法签发的bind-state可被登录码解析器接受，反向也可接受；这不是签名被伪造，必须先有真实合法签名输入。

已使用真实[exchange-code路由](../server/src/routes/oauth.ts:655)、真实[createOAuthLoginSession](../server/src/db/oauth.ts:295)与受控事务数据执行六HTTP控制并检查Cookie／会话生成：alg=none、缺HMAC、signed-state-as-code、foreign-binding均401且零新会话／零Set-Cookie；有效自己的login code成功且重复兑换拒绝；测试签入admin声明仍签发DB当前user角色。state缺原OAuth绑定时，后续门槛返回null，不生成登录会话。

应给两类消息独立用途前缀／严格schema，覆盖类型错配和nonce／时间范围，同时保留原当前账户／绑定／撤销复核。当前没有执行真实提供商回调、跨浏览器state/登录CSRF端到端实验，不把“解析器接受别类型”说成已能任意登录他人；这个剩余边界仍需要专门验收。

## 5. 其他凭据入口

- **终端／OAuth-bind短票据**：[action-ticket.ts](../server/src/lib/action-ticket.ts:104) 使用服务端内存登记的随机32字符票据。实际函数控制通过：错用途、未签发／过期、重复消费、错实例全部拒绝。终端发行入口需现行Web认证；[terminal.ts:265](../server/src/routes/terminal.ts:265) 消费后再查会话／当前用户，[terminal-opening-authorization.ts](../server/src/db/terminal-opening-authorization.ts:36)核归属／宿主和角色。当前未执行真实远端exec或完整WS协议攻击。
- **Caddy安装票据**：[caddy-script-token.ts](../server/src/lib/caddy-script-token.ts:21) 严格限定版本2数组、长度／数值／角色／sid／期限和凭据摘要；实际函数控制确认改actorId／role不保签名则拒绝，OAuth对象票据不能充当该grant。未运行真实安装脚本或改宿主。
- **Public API PAT／POA**：[public-api-auth.ts](../server/src/lib/public-api-auth.ts:257)区分不透明前缀，使用数据库tokenHash、有效期、撤销、账户／应用及scope检查，不以Web JWT payload宣告role作为PAT认证。此次只核调用链，不冒充全部PAT/OAuth grant并发实测。
- **平台恢复登录**：[platform-recovery-operator.ts](../server/src/services/platform-recovery-operator.ts:92)走受保护密码／MFA与恢复操作者；[validateRecoverySession](../server/src/services/platform-recovery-operator.ts:87)依赖上游已验签JWT和当前hold／批次，普通系统拒绝recovery用途。未接触真实hold或恢复身份。
- **独立网关console**：[gateway-console.ts](../server/src/services/gateway-console.ts:80)是独立密码／session／Origin／CSRF路径，不直接采用Web JWT头；此次只核入口接线，未连接运行网关或宣称该独立组件已全量渗透通过。

## 6. 与反复自动退出的关系

本轮另外使用有效签名JWT执行三个实际认证入口的18项运行期控制，确认会话DB连接异常、当前用户读取池超时都会被catch成无明确code的401，仍禁止handler但把依赖故障误作失效。真实双端Vue／Store／API封装10个控制确认：普通401后refresh401，或refresh200后原请求再次401，都清token／用户态；正常／成功刷新／单次502保持。这些错误分类链路可影响管理员与普通用户，不需要升级或token到期。

正常管理员access15分钟／用户1小时、Refresh Cookie和数据库会话30天；源码清理只删expiresAt已过期会话，没有定位到每15分钟清所有会话的定时业务。禁止单纯拉长JWT、信任客户端role或在DB授权失败时放行来掩盖问题。应先修依赖错误和真401的区分、刷新cookie保留、管理员身份未知等待态，并同步核双端调度。

## 7. 证据与范围

主JWT48伪造／18授权对照、生产配置6控制、旁路凭据18控制组、OAuth code六HTTP控制、共用正常请求认证18控制、双端浏览器10控制均实际结束exit0；相关oauth-bind-session、WebSocket origin、auth-identity-state三守卫通过。来源／回执在原本机私有目录保留；不上传真实凭据，测试密钥全部运行时生成。

**未核这次生产退出的真实401 code、Set-Cookie、后端／PG等待链、部署环境或代理cookie状态。** 目前能确认产品源码缺口与本地触发条件，不能据此断定线上一定有数据库故障、所有退出都来自同一根因或整项目没有其他伪造漏洞。没有跑全量生产渗透、爆破、真实支付或客户操作，没有为了检查改产品代码／鉴权设置／密钥、commit/push、tag或Release。旧发行／失败／B1／ARM／hold／72h、清理本地记录及OCIWorker保护保持。
