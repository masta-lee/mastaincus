# 反爬虫、AI抓取与探测防护：选型和本地验证

Owner要求开始项目反爬、反AI抓取和防破解，随后要求查看GitHub高星项目，并明确“千万不能影响到正常用户和管理员的使用”。Owner最新追加做完、检视代码后发新版本，本轮继续源码及完整发行验收；不修改主控、不部署额外代理或挑战服务，正式发布须满足对应门槛。

2026-12-13最终交付：[v1.8.20及Agent v1.0.23发行](release-v1.8.20-validation.md)已完成，同771产品的分支/main CI各30/30、双架构正式流程73成功/候选准备预期skip、双首装/40原worker与CLI/26原Agent场景及8面板/6Agent公开资产核验均通过。下面记录的是原本地验证过程；原Git Bash中止保留，本次Linux源码CI与双发行构建已补齐安装守卫。本轮没有修改生产主控，默认观察和正常用户保护保持。

## 高星项目核查

2026-12-13通过GitHub API读取真实星标、许可、最近推送及官方README，以下数量为该次快照：

| 项目 | 星标 | 许可 | 接入判断 |
| --- | ---: | --- | --- |
| [Anubis](https://github.com/TecharoHQ/anubis) | 24,797 | MIT | 可作反向代理，但[官方默认策略](https://github.com/TecharoHQ/anubis/blob/main/docs/docs/admin/policies.mdx)会挑战带Mozilla的普通浏览器，不能按默认配置全站接入。 |
| [SafeLine](https://github.com/chaitin/SafeLine) | 23,597 | GPL-3.0 | 独立WAF，可另行评估；其挑战、认证挑战及HTML/JS动态加密均需关闭或严格限定，不能直接替换当前访问流程。 |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | 16,058 | MIT | 可通过日志/HTTP检测和代理组件接入；先检测，不盲目应用共享IP封禁或计算挑战。 |
| [BunkerWeb](https://github.com/bunkerity/bunkerweb) | 11,391 | AGPL-3.0 | 基于NGINX，适合作为后续独立WAF候选；先DetectionOnly、关闭Antibot，逐项核正常业务与许可要求。 |
| [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) | 4,308 | MIT | 本轮已接入其离线标识数据；无新增服务、API密钥、运行时下载或客户端计算挑战。 |

Arcjet JavaScript SDK仅704星，需单独核外部服务/密钥；BotD为1,519星的浏览器检测库，不能单凭检测结果阻断合法浏览器或授权测试。它们本轮未接入。上述WAF的作者指标不是本项目误报或性能验收。

## 最终实现与正常使用保护

- 从[固定上游提交](https://github.com/ai-robots-txt/ai.robots.txt/blob/fc9556847f224a2063a008f66fbe357977db9fbf/robots.json)提取213条真实UA标识，排除不属于UA的策略token。完整MIT许可保留在源码和双端分发的第三方声明中；不执行上游代码、不在请求期间联网更新名单。
- `web-abuse-protection.ts`只对匿名公开商品/帮助数据识别明确已知爬虫并返回403。来自新增数据的其他标识先观察；Code、Codex、Cursor、Spider、Scrapy、OpenAI等泛称及已有链接预览标识排除，匹配有词边界。
- Web JWT通过服务器签名/有效期及基本身份结构校验后，跳过新增反爬与公开抓取计数。该豁免只影响本来公开的数据，不授予任何私有接口权限；私有路由仍执行原会话、撤销、封禁、当前角色与业务权限检查。原始Cookie、伪造JWT、客户端角色或转发头不能获得此豁免。
- 新公开数据聚合窗口为120次/分钟、最多10,000个来源，IPv6按/64归一，使用原代理核验后的request.ip。**默认observe，仅记录，超过新窗口仍正常响应**；显式`WEB_PUBLIC_READ_MODE=block`才进入匿名限流，不能在未核误报时开启。管理员登录/刷新及bootstrap配置不消耗新窗口。
- 同来源每窗口每类观察最多一次，全部观察日志总计最多100次/分钟；只写固定代码、来源和明确标识，不写原URL/query、正文、Cookie或Authorization。窗口不延长、不驱逐仍有效的来源，关闭时清空。
- HTML和管理员页面不新增挑战或UA拦截；PAT/OAuth、Agent HMAC、支付/TG回调及WebSocket继续走原验证。原登录5次/分钟、失败锁、2FA/Turnstile、权限与CSP保持。
- 双端robots.txt及meta/X-Robots-Tag提供标准不抓取/不索引声明；具体敏感文件及非API脚本探测返回404。Nginx只改PayIncus根目录的服务器块，保留路由/TLS、证书挑战、合法点文件和已有自定义robots，避免新防护使旧配置升级失败。既有安装通过原`install-platform-backup.sh`的受信Nginx整理入口接续，身份/签名/组件清单不放宽。

## 已通过与范围

- 832项真实Fastify/HTTP与隔离控制：已知爬虫拒绝、原匿名数据负控、两角色JWT豁免/伪造拒绝、默认观察/共享IP/过期JWT普通浏览、可选限流/恢复、IPv6/映射/可信代理、内存/日志总量、原登录限流与接口保留。
- 原生Windows Nginx1.31.11通过官方HTTPS下载，2,798,452字节、SHA256 `1913c83d49159b2624106da6337095d34d835056ce585b91dd3aa76178f16538`；只用于隔离测试，不是发布签名验收。示例、真实安装函数生成、旧配置接续、自定义robots四流程共268项实请求自然0，含user/admin HTML、证书/合法点文件、API/Agent/回调请求体和头、真实101升级；业务身份认证仍由原守卫分别证明。证据在`logs/web-abuse-edge-20261212T170310Z/`。
- 6项Nginx精确修改/幂等/不覆盖第三方/TLS与路由/自定义规则守卫自然0。首轮Windowsnginx -t因隔离目录缺少logs/temp失败，修复夹具后通过；原失败目录保留。
- 原13 HTTP协议、72 JWT/Cookie认证、6 Axios/OAuth及12鉴权依赖控制通过；原PAT、注册限流、安全头、路由/i18n/dist、测试清单、CI YAML和空白检查通过。
- 双端及后端完整构建、后端最终类型/构建通过；最新24组双端三语/明暗/手机桌面CSP与登录按钮实页面通过。robots和许可双端逐字节一致。`pnpm lint`自然0，保持既有668条格式警告、无错误；server没有lint脚本，未把pnpm的None提示当验证。
- 本机完整安装守卫在Git Bash仅输出14项pnpm控制，随后未完成并停止；不记通过。受影响Nginx安装函数已被原生四流程验证，完整Linux安装守卫和新原生Nginx检查仍必须在同来源CI通过。首轮IPv6/代理夹具漏显式block模式及Python默认编码失败均已定向修正，原条件保留。

源码Git/同提交CI/main、真实旧worker升级/回滚、当前v19/Agent22起点和双架构正式包已完成，最终结果见本版发行验证；不执行生产更新。管理员按钮源码928ea614已推main，工作分支CI48994763242和main CI48999006221已各30/30，历史分项不混作本批771新CI。

robots和UA可以被恶意抓取者忽略或伪装。本轮提供有边界的数据防护与观察，不宣称识别所有AI，也不以误拦正常访问换取“全部阻止”。S11/E03/E04、原B1/ARM/失败/hold/72h/OCIWorker、真实OSS公网灾备及历史整机可信未验范围保持。
