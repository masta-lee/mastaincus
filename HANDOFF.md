# MastaIncus 当前交接

2026-12-08开始候选发版准备：目标面板v1.8.16／Agentv1.0.18，三package版本与Agent VERSION已准备；旧升级保留v1.8.14十场景并新增v1.8.15双架构正常／迁移后／回滚再升级六场景，原四份发行包SHA与公开API摘要一致且保留。已新增正式Agent17真实ELF＋同run签名候选的双架构systemd／HMAC首升入口，覆盖正常／历史空锁／坏响应MAC回退，尚未实际执行，不冒充测试通过。补入签名包的旧Agent首升helper与验证器，手动CI入口供候选分支验证；本地来源／原下载／校验守卫与三Agent守卫已过前轮，最新完整候选仍待验证保存。Agent VERSION推main/dev会自动发布，候选新18仅保存工作分支，Agent手动publish_release=false，面板手动预览不创建正式tag。未正式Release／OTA／生产操作；原清理段只留本地，原B1／ARM／失败／hold／72h与OCIWorker保护保持。当前进度见[候选验证](docs/release-v1.8.16-validation.md)。

2026-12-07 Windows修复提交与CI已闭环：[b0889017](https://github.com/masta-lee/mastaincus/commit/b0889017f2c8dced9e286d533d14217a1bd09bb7) 已原子推工作分支与main，完整远端SHA一致；只提交七Go源码／回归及Windows授权／验证记录，硬盘清理段按原内容SHA隔离并继续留本地，未上传缓存、私有日志或无关文件。同完整源码SHA的 [CI47854010600](https://github.com/masta-lee/mastaincus/actions/runs/47854010600) 30/30成功、[Agent47854010530](https://github.com/masta-lee/mastaincus/actions/runs/47854010530) 8项成功／Publish Agent Release预期跳过，两套均终态success，Linux完整Test Agent步骤成功。完整回执SHA07e375fb43e08a6184e1eaa51022791b36fdfba39408d28493eb4c602510bb72已核；本地Windows全量exit0与云端Linux验证分别留证，Windows符号链接权限负控仍明确skip而非通过。仅另存最终Windows验证文档，不更改已通过业务树／测试／依赖，避免重复源码CI；未tag、正式发版、OTA或生产／客户操作。以下为本地修复及前轮证据。

2026-12-07 Windows本地测试兼容修复已完成：owner明确「修Windows测试」后，仅修非Linux文件打开与Windows状态原子发布，Linux权限／单链接／签名／认证健康／原期限不放宽。先用真实打开读FD＋同步writeJSON复现Access denied，再验证仅共享DELETE仍不足；最终Windows采用共享删除且拒绝重解析的原生只读句柄、同目录锚定Root.Rename原子替换，退休零链接FD沿既有最多3次完整重开。原两项安装锁／回滚交接与新增拒绝控制focused49.62s／exit0；冻结源码的一次完整Windows `go test ./... -count=1` 105.21s／exit0（upgrade63.955s），旧两项共享失败已消除。三签名／升级／安装守卫0，两Linux架构交叉编译0（未执行本批Linux原生／远端CI）；一项Windows符号链接负控因当前创建权限不足明确skip，未改系统权限或记通过。owner随后明确「提交推送Windows修复，并追踪CI状态」，本批只保存Windows源码／回归和对应记录，清理段独立保留本地，下一步核新完整SHA的实际CI，不复用旧源码CI成绩。原失败证据保持，未发版／OTA／生产／客户操作；详见[修复台账](PROJECT_AUDIT_v1.8.15_2026-12-06.md) §14–§15。以下Windows未通过文字为前轮源码时点事实。

2026-12-07本批源码与CI回归已闭环：[99582af0](https://github.com/masta-lee/mastaincus/commit/99582af091763793a517ce8c639777088e6f9d7a) 已原子推工作分支与main并核完整SHA一致；同一完整源码SHA的 [CI47761681285](https://github.com/masta-lee/mastaincus/actions/runs/47761681285) 为30/30成功、[SSH47761681360](https://github.com/masta-lee/mastaincus/actions/runs/47761681360) 为9/9成功、[Agent47761681409](https://github.com/masta-lee/mastaincus/actions/runs/47761681409) 为8项成功／Publish Agent Release按条件跳过，三套工作流均终态success。已核完整回执SHA1542d00435abd2921f483bd570d0b15ccf206c66835076ed4a9ae1834148c6e2；Linux完整Test Agent、两架构CentOS原生交付、六机器池分片与最终Build均成功，前文待验文字为各阶段原记录。Windows全量Go两项共享拒绝仍未通过，不改记为成功；原失败、诊断与源码／CI／实机／生产边界保留。仅保存最终CI文档记录，业务树与已验证99582af0完全一致，不重跑无变化源码；未发版、OTA或操作生产／客户，原ARM／B1／hold／72h与OCIWorker保护保持。详情见[修复台账](PROJECT_AUDIT_v1.8.15_2026-12-06.md) §13。下文保留前轮证据。

2026-12-07前一轮：补充 `e67f4765b03d16e6e2f785f7f32a3683efeab36f` 已原子推两分支并核SHA；[CI47747622286](https://github.com/masta-lee/mastaincus/actions/runs/47747622286) 已终态27成功／2失败／1跳过。恢复授权原失败已通过；剩余为Lint任务中的Go监督器子进程回归与AMD64 CentOS首开DNF缓存预热停滞。本批先读代码／守卫并复现缺失总期限，DNF/YUM可选预热已加120秒总限＋5秒强制退出及原15秒／2次传输选项，原仓库、签名与严格初始化成功门槛保持；补包进程/日志诊断，dedicated-delivery、Alpine SSH守卫、server类型和build均自然0。RHEL容器／VM完整必需包已统一走现有受检安装器，显式停用cloud-init重复更新／安装；最终冻结源码的两个守卫、server类型及build自然0。监督器仅对安全元数据均通过且Nlink=0的退休状态FD，在确认命名路径已换不同普通inode后最多完整重开3次，硬链接／坏权限／泛化错误仍拒绝；窄diff已复核，真实成功＋六类回退／三泛化错误／状态边界focused 0、Windows POSIX退休FD七正反控0、三签名安装守卫0、两Linux架构编译0。Windows全量仍1（两就绪交接的Windows原子改名共享拒绝；原AF_UNIX长路径另已定位并用同私有目录8.3短路径修正），不称全绿、不吞错误或延长期限。候选源码／守卫／台账待本批提交推送；Linux原生与最终同提交CI仍需验收，生产／客户／原恢复证据保持。下文保留前轮记录。

2026-12-07 CI精修 `2474d41533349ec30ef3ea483d4bca28e94f3727` 已原子推工作分支与main并核远端一致；[CI47742204353](https://github.com/masta-lee/mastaincus/actions/runs/47742204353) 已终态29/30成功，唯一失败为恢复授权夹具仍要求已领取任务在hold下回退PENDING；[SSH47742204345](https://github.com/masta-lee/mastaincus/actions/runs/47742204345) 已9/9成功。本地同位置复现后仅修该夹具，明确未领取PENDING／已领取PROCESSING、整行原批次保持、hold零连接／零写、已领取不可冒充排队取消，以及解除hold后同一attempt到达受控准备拒绝。恢复授权与16场景恢复替换的独立PG16.14＋mTLS专项2/2自然0，原产品恢复worker与保护未改，server类型／LF检查通过；按owner最新「做完请推送，并追踪CI状态」继续提交该测试补充并核最终CI。第二批基线 `a2d1f8435fc4a4f36761fc2488d0b79d0dd2c278` 已同步工作分支与main；原 [CI47716433416](https://github.com/masta-lee/mastaincus/actions/runs/47716433416) 为23成功／7失败，原 [SSH47716433415](https://github.com/masta-lee/mastaincus/actions/runs/47716433415) 与 [Agent47716433422](https://github.com/masta-lee/mastaincus/actions/runs/47716433422) 均终态success，失败日志仍私有保留。本批产品仅修 `IncusClient` 对真实Incus 6 `/wait` 的HTTP200／整数error_code400–599错误信封识别，仍保留实际HTTP状态、严格非wait原生404来源与精确失败操作回执；同步8个mTLS夹具、Agent并发／期限两夹具的双架构独立监督器签名和认证心跳，并将批量销毁浏览器断言改为真实存在的弹窗及可销毁项、禁止误导0元汇总。全新独立Windows PostgreSQL16.14／11个空测试库实际Fastify＋HMAC＋mTLS回归11/11自然0（含单连接IPv6赠送），本任务自有PG正常停止且旧测试服务不变；原生wait分类／一次失败回执与未知404拒绝专项、9项相关守卫、批量续费／销毁三语手机与桌面Chrome、双端type-check、build:client／build:server及最终dist边界均通过。仅新增证据台账，不改支付、权限、客户生命周期或前端产品逻辑；本地通过不等于新CI通过。详见[审计与修复台账](PROJECT_AUDIT_v1.8.15_2026-12-06.md) §10；新提交SHA／CI终态继续核，未发版、OTA、连接生产或操作客户，原ARM／B1／hold／72h及两OCIWorker目录保持。

2026-12-07五维审计首批已提交推送且剩余全部问题已在本地闭环修复验证（详见[审计与修复台账](PROJECT_AUDIT_v1.8.15_2026-12-06.md) §8–§9）。首批提交`69cc60d7de76190d7edaa63007440ce595b3cb71`已推送`origin/codex/financial-integrity-audit`并核远端SHA一致；随后继续完成S07/F03、S08、O06跨宿主锁、O07、O08、O10、O11、O12日志失败区分、O13回调确认策略、F05/F06、API包装类型、UI03深色子规则生效、UI09三语、UI10纯黑白收敛及9条npm生产依赖公告清零：新PAT默认30天（1h–365d）且写/操作scope强制当前密码＋TOTP，改密/找回/禁2FA同事务撤销Web会话与PAT/OAuth凭据，用户设置新增API凭据自助查看与单项/全量撤销；OTA全面禁用无签名Git构建回退（`OTA_SIGNED_ARTIFACT_REQUIRED`）；IPv6同步改为事务外冷建连、行锁复核TLS身份、3并发＋单宿主与冲突地址锁；实例备份恢复新增有界reconciler（最多6次退避/90秒预算）与`IncusTransportError`原生`error_code`鉴别并同步mTLS夹具；财务与鉴权启动校验改为256行keyset分页＋流式账本SHA-256（44项签名/写保护声明不变）；新增独立验签`incudal-agent-upgrade-supervisor`双架构companion、安装器`INCUDAL_AGENT_SUPERVISOR_ONLY=1`与FD锁隔离、主控`AGENT_UPGRADE_SUPERVISOR_REQUIRED`门禁及旧v1.0.17引导脚本，候选须获新鲜认证心跳回执并稳定10秒才提交否则原子回退；移除安装器与systemd无消费者的Redis依赖；EPay V2与UPayPro持久标记并展示三语`callback_only`指引；选购向导补`InitCommandSelector`，OAuth回调在`error`分支仍先验签消费`state`并回显三语反馈；`.dark .子项`编译出有效scoped深色规则，公共业务壳收敛纯黑白（修复深色白按钮黑字对比）并以`data-game-colors`保留娱乐原色；升级`dompurify@^3.5.1`、`minimatch@11.0.10`、`cross-spawn@7.1.2`使`pnpm audit --prod`归零。全套250项守卫闭环（`logs/test-run-20261207-021101` 248/250＋修正对账/更新断言后`045107` 2/2＋`051146` 3/3）、`pnpm build`＋dist边界＋双端JS剪枝探针、`pnpm test:agent`（upgrade 93.8s）、66组Agent安装器、`test-install-panel-guards.sh`、CSP/mTLS/预算/Markdown浏览器专项及双端Chrome交互截图复验（`logs/project-audit-v1.8.15-20261206/followup-browser-2026-12-06T19-53-37.363Z/receipt.json`）均exit 0，`git diff --check`与157文件LF/敏感扫描零告警。第二批改动已按owner「提交和推送」授权在当前工作分支`codex/financial-integrity-audit`提交推送；真实PG锁/容量计划、Linux原生systemd/OpenRC/flock及旧v1.0.17真机首升仍须CI与隔离测试机验收，未发版或操作生产，原ARM恢复／B1停止盘／hold／72h及两OCIWorker目录不变。

2026-12-06五维审计授权修复已在本地工作区落地并完成验证（详见[审计与修复台账](PROJECT_AUDIT_v1.8.15_2026-12-06.md) §8）。按owner「开始修复」完成S01–S06、O01–O05、O06停止门禁、O09、O12、O13查单期限、F01／F02／F04及UI01–UI08最小化修复：带电过户提交后吊销原主人终端票据与活跃连接；Public API工单鉴权与上传预算前移至onRequest并限制双端工单JSON≤256KiB；普通托管宿主验证补公共地址／连接期DNS复核并改预登记HTTPS证书＋SHA-256固定校验；自定义审计正则迁入有界worker_threads（≤2worker／1000ms终止）；终端双向转发补高低水位与全局缓冲上限；到期deadline改走KeyedTaskLane(5)；流量采集防重入、接入stopTrafficScheduler排空、跳过零增量冗余写并在30秒租约内以20秒预算＋FOR UPDATE核租约提交；过期JWT遇refresh 502/503保持会话；收起已下线AFF按钮、补礼品卡撤销退余额与分页、移除批量销毁0元误导汇总；修复7处`:global(.dark)`全局污染、`vite.config.ts`字符串`{count}`剪枝截断、三语short/long日期格式、390×600镜像弹窗限高滚动（实测top=12／bottom=588／44px底栏）、镜像加载错误告警、宿主详情管理路由、更新任务轮询保页码及手机托管收益冻结徽章。`pnpm test:check`（240项）、双端`type-check`、`pnpm build`＋dist边界、`pnpm test:agent`、新增58项安全与运营行为守卫、240项守卫闭环（`logs/test-run-20261206-201443`＋`212146`＋`212941`）、`test-auth-refresh.mjs` 9组浏览器回归及双端构建Chrome复验（`logs/project-audit-v1.8.15-20261206/post-fix-ui-2026-12-06T12-43-28.900Z/post-fix-ui-receipt.json`）均exit 0，`git diff --check`零告警。S07/F03、S08、F05/F06、O07/O08/O10/O11、UI10及依赖锁升级单列未入本批；未commit、未push、未发版或操作生产，原ARM恢复／B1停止盘／hold／72h及两OCIWorker保护目录保持不变。

2026-12-06新一轮五维检查已形成[分级报告](PROJECT_AUDIT_v1.8.15_2026-12-06.md)。基线为正式7816e839／当前d92d85cb，运行源码与正式v1.8.15一致，Agent代码与原f2e0f183一致；本轮未改业务或操作生产。已核过户存量终端权限、Public API鉴权前大JSON、托管首次验证SSRF旁路、审计正则计算、终端背压、到期并发／流量重入／租约及其他运营缺口。真实浏览器隔离复现过期JWT遇refresh503误登出、管理员剪枝裸key／日期空值、统计页根背景误变粉色及镜像编辑716px超高；所有夹具不连接生产，未建模API不计产品故障。类型／前端守卫／双构建／Windows Go测试和四项浏览器回归均自然0，Lint有412警告；npm生产依赖扫描有9条公告匹配，适用前提单列、不等于9个可利用漏洞。千台压力、真实支付／客户操作、生产攻击、全量／Linux原生重跑及原公网灾备未验范围保留；未执行修复、提交、推送、OTA或新发行，旧发行／ARM恢复／B1失败与hold记录保持。

2026-12-05最终发行完成：[v1.8.15](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.15)固定源码7816e8390352f2a0cdb93625409f4e2fd307881b；源码CI47406507440为30/30、预览47407143565为17必需成功、正式47431926765为17必需成功／候选Agent准备预期skip，全部终态success。正式双包原签名、完整ZIP／tar、322固定Git文件、8个ELF、权限／链接／尾块及8个公开下载／API摘要大小／两份相同OTA清单均独立通过；AMD包221483291B／SHA1696199293c2281840fd1739d78ddf3aef73a71e48613b4f515ac967aa84f4e4，ARM包220508968B／SHA6e78bc023e5d40e862d125d4e6107e12573a7ac8cdad1201fd6f835739f34f41。审计deb219f6…、公开下载731f4ef7…在忽略logs目录，公开证据见docs/release-v1.8.15-validation.md。Agent v1.0.17保持原f2e0f183来源与正式资产，不覆盖。

ARM已实际安装正式v1.8.15，原签名平面安装／精确文件／seal／完整DB／双站保护就绪自然成功；backend3438117健康，PG2017429保持。147表中145严格不变，两张原d10d恢复诊断表变化逐条审计；230原身份、环境、hold、角色／序列／大对象及原更新任务保持。正式安装后27缓存文件及receipt完全保持，原118145420B／11557686…指纹由真实缓存重核SHA，列表／下载状态ready，新进程禁源请求0。完成证据logs/security-arm-native-recovery-20261204-r1/formal-arm-v1.8.15-completion-r1.json，SHAd561b27b056fae0c96d685d404bf870dfde3f1fbc5921bf0af5d6ffbef62236f。原d10d仍awaiting_review／hold；本轮生产、客户实例、DNS操作0。真实云OSS、公网DNS、A整机失联、原宿主自动接管、完整网关／72h及整机可信重建仍未验；B1原正常停止盘／45次、R43未消费及旧失败保持。以下在途文字为当时阶段记录，不代表当前仍待发行。

2026-12-05最新：源码 `7816e8390352f2a0cdb93625409f4e2fd307881b` 的 CI47406507440 已30/30终态success，预览47407143565已17必需成功／Release skipped；双包独审完成，322份固定Git文件、8个ELF、原签名、权限／链接及完整归档通过。Linux镜像界面18组三语／明暗／三宽0FAIL、中文可读、下载／重试最小44×44、根filter=none，UI artifact15880113351完整核验。原Windows全238为237通过／旧scheduler失败，修后专项及最终Linux全238通过；b185 CI终态failure、其预览cancelled，5dd CI及预览均终态success，原失败和缺字截图保留。

ARM实际已安装v1.8.15-test.7816e83。r2完整签名安装／精确文件校验／seal／真实启动完成，后续网页检查因工具遗漏原loopback代理而退出1；r3只续接已安装候选的原CLI、完整DB和数据／身份核验，自然成功，不重装或重做restore。147表中146严格保持，只有原批次platform_recovery_evidence诊断变化经逐条审计；230份身份、角色／序列／大对象、原更新任务、环境、hold、PG及输出隔离保持。原r1在写入前与正常恢复监督任务争锁失败，r2通过systemd After排序保留原非阻塞锁和45分钟上限；所有失败回执保留。原d10d0336-c75c-4d00-97f7-e043d92a8082仍awaiting_review／hold。后端3363795健康，PG2017429未重启。

ARM镜像r5真实下载Rocky Linux9 ARM容器（记录66），118145420B，指纹115576861066aad99363c8b28784a6473a81ae1a03e1a62ab61e93926e0de085；实际字节进度、完整hash、同进程及新进程禁fetch复用通过。此前超时是测试隔离只允许入口、未允许HTTPS302指定的官方fra1镜像站；仅本次cgroup增补确证官方站及DNS，结束精确撤两条规则、原NFT指纹恢复。原23份缓存文件／receipt、原镜像记录、backend／PG／tunnel、hold保持，只更新本测试先前失败请求的明确state并保全旧字节。未创建／重装客户实例，未开放业务出口。实际OCI首页首帧品牌／SEO／图标、桌面地图及手机球体已加载；管理员原密码登录直达恢复页、冷开其他管理页回恢复页、5个API和桌面／手机无横溢出通过，用户列表请求0。浏览器旧控件ID、截图过早及未按实际JSON请求头的失败保留，最终管理验收为browser-admin-7816e83-r4。合并候选证据：logs/security-arm-native-recovery-20261204-r1/final-candidate-7816e839-completion.json（SHA0a98e21b250eee90c3455123005041ac7f813ce0659358c0ffca1a6547c5c95c）。

v1.8.15标签已指向该固定源码并推送，正式47431926765正在构建／后续首装和十条旧升级；未把标签或在途流程记为发行完成。正式独审工具已仅绑定run／版本并准备在logs/mastaincus-formal-v1.8.15-7816e839-artifacts/，尚未执行prepare或下载。继续核17必需job和Release成功，再独审双包、核8公开资产／OTA清单，使用新绑定的正式安装工具把ARM从本次已验候选升至正式版并复核离线缓存。Agent v1.0.17保持原f2e0f183来源及已验正式资产，不覆盖。原B1停止盘／45次、R43未消费及旧失败／72h保持，本轮生产／客户／DNS操作0；真实云OSS、A整机失联、公网DNS、原宿主自动接管、完整网关及可信整机重建未验范围继续保留。

2026-12-05最新5dd8949608d6224358034ce393b2aabc67517acf的Linux镜像界面／Lint job已success，18组0FAIL、所有行内最小44×44、根filter=none。CI47401906895当前24success／6集成在途，预览47402461023在打包，尚未记完整通过。实际UI artifact15877257823／1313186B／API SHA9ec5e631…已完整核验，59顶层JSON／PNG，无profile／凭据／缓存；照片在logs/ui-ci-5dd89496-r1。人工截图复核发现该CI缺CJK字体，中文为缺字方框，不能作为可读中文视觉验收；已仅补CI的Noto CJK字体依赖，产品布局／行为保持5dd，随后新来源重取可读截图与完整发行证据。原b185预览47398795055已终态cancelled，原失败及原ARM／生产／B1事实保持。

2026-12-05新来源b185a5c9693407daa3836d1285e813f74ad1e34a的CI47398326749已进入真实Linux界面，job145269706596在44px控件断言失败；89738B完整日志／SHA99034457…私有保全。下载／重试按钮原来只有最小高度，宽度随字体变化，已补同样44px最小宽度；测试保留原严格尺寸条件，并在失败时保存真实尺寸、字体及祖先transform，CI只归档顶层测量JSON／PNG，不归档profile、cookie或缓存。新本地18组自然0，latest为logs/admin-image-download-ui-2026-12-04T18-44-48-764Z；对应前端守卫、双端build和dist边界自然0。b185预览47398795055因该源被后续尺寸修复取代已请求取消，终态继续核；不部署该包。原1beb CI已30job终态（28success、Lint failure、Build skip）；原Windows全238已自然1，237通过／唯一旧scheduler守卫失败，修后真实worker生命周期专项自然0。当前产品仅补下载按钮宽度，原恢复／镜像服务不再改动，继续新来源完整CI／双包／ARM及正式v15。

2026-12-05发行阻碍已定位并修测试：镜像阶段1bebf169cb07d26c77bf47e24b35ef4668c93eeb已原子推main和工作分支；CI47393647766的Lint & Type Check／job145253300293在浏览器启动前因新检出的logs父目录缺失而ENOENT，完整89385B日志／SHAafe6608b…私有保全。测试已显式创建并核真实非链接父目录，最新18组自然0（logs/admin-image-download-ui-2026-12-04T18-19-11-580Z），原44px／根filter／鉴权／恢复／进度等断言全部保留。完整预览47394006985已终态failure：ARM构建及两兼容job成功，AMD全238为237通过／旧scheduler-startup-idempotency字符串断言失败，首装／旧升级等后续均skip；188468B日志／SHA49e93dbd…私有保全。旧断言仍锁自动预取的early-return写法；已改为验证恢复取消的固定分支，并实际执行当前worker的重复启动、忙时去重、hold禁止drain、关闭等待与迟到timer、保护中重启场景，Windows自然0。原本地全量同一旧守卫的失败已确认并保留，继续查原238自然终态；这批只修两个测试入口，产品源码保持1beb。新来源CI／完整双包／ARM和正式v15仍须完成，原生产／d10d hold／B1停止盘保持。

2026-12-05最终镜像界面补核：繁体旧字段回退英文已补齐；截图发现Vue的`:global(.dark)`后接局部选择器被编译成整页filter，导致文字过亮、状态色消失，已改为完整的图标／弹窗选择器并新增真实DOM根filter必须为none的断言。冷打开及18组三语／明暗／1440、1024、390检查自然0，FAIL0，所有行内控件44px、无页面或单元格横溢出，最新证据logs/admin-image-download-ui-2026-12-04T17-46-33-633Z；已查看18幅截图，原17:30和17:41的漏检截图保留。两个浏览器WARN为12px次级字段与真实镜像别名等宽字体；源lint0FAIL，阴影／模糊关键词来自none覆盖和真实弹窗。相关6项镜像守卫、最终2项前端守卫、类型、双端构建及最新管理端冻结构建／dist边界、真实OpenSSL双架构mTLS均通过。238项全量正在logs/test-run-20261205-015251自然执行，尚未终态；本批先按已验证阶段提交推送，随后继续同来源CI／完整双包／ARM／正式v15，不将阶段提交或本地分项算正式发行。ARM新鲜只读仍7ab、backend2945385和PG2017429／NRestarts0、原d10d hold、持久输出隔离及14原镜像文件保持，生产动作0。

2026-12-05镜像灵活下载已实现，仍在最终验证／发行：首装现在下载／稍后后台下载，默认稍后；完整验签／CLI缺失仍拒绝，有效下载未完成只保留缓存并提示后续下载。普通升级不重下镜像；后台旧全目录自动预取已改为仅续接管理员明确发起的持久请求，两并发、进度、失败重试、停机续接／原hash复用。镜像页行内状态和下载／重试按钮，纯黑白、现有PC定宽表＋手机卡，删无用说明，操作触控44px；默认已缓存列表不再请求官方目录。实际源码AdminApp＋Fastify镜像路由＋真实缓存文件的隔离浏览器18组（三语×明暗×1440／1024／390）通过，鉴权／非管理员／错误ID／恢复保护、去重、进度／重试和旧GET不能覆盖已接受下载状态均通过。DB与上游为明确夹具，不冒充ARM／生产部署；证据logs/admin-image-download-ui-2026-12-04T17-11-19-262Z/completion.json与inspection.json，FAIL0，等宽镜像别名和12px次级／状态文字两个WARN按用途保留。首轮因夹具未加载client Tailwind失败已纠正；第二轮发现旧渐变／阴影／玻璃及紫色，已仅在镜像路由范围修正，旧失败截图保留。Windows原安装69＋25＋8和新增12可选下载控制自然0，真实Linuxenv symlink仍由CI核；两端类型及相关5／4守卫已过前一轮，最新并发磁盘保留／最终样式仍待复验。源HEAD仍dce77a97、已推两分支；其CI47365630037已30/30成功、Agent47365630186已8成功／既有发布预期skip、旧严格首装预览47365679071因需求调整cancelled。当前新源码未提交；最终类型／守卫／双构建／mTLS、同新来源CI及完整双包、ARM最新签名包和正式v15继续。原ARM仍7ab／d10d hold，生产ad2、B1正常停止45次／R43未消费及客户数据保持。

2026-12-04 owner将首装全镜像硬门槛改为可选预下载／安装后后台下载，并要求镜像页简洁显示状态、未下载项按钮、进度及失败重试，有效缓存直接复用。原严格首装来源dce77a97a0607598554ed3736b7a27b5ca3877cb已推main及工作分支；预览47365679071因本次需求调整已终态cancelled、未进入正式发行。原237项Windows全量logs/test-run-20261204-232438在检查期间按已核进程身份停止，保留日志，不将部分执行记全量通过。该来源CI47365630037仍24项成功且在途；Agent47365630186已终态success，8项成功／既有正式发布预期skipped，Agent v1.0.17原来源与资产保持。下一步从本仓库调整安装选择、后台按钮／状态和主动下载流程，完整新来源验证后继续ARM及正式v15；生产、原d10d保护和B1停止盤保持。

2026-12-04首装镜像批次收口：最新server build（session28663）已自然0；新预取／缓存／Agent发布门禁守卫、完整Windows安装守卫及实际OpenSSL双架构mTLS传输通过。官方目录于15:26:13Z只读核到全部88默认目标均有匹配的metadata及container／VM文件、合法combined SHA和支持大小，总目标18731027724B，无不可用或格式不匹配；记录logs/security-release-final-20261204/official-default-image-catalog-r1.json。原f2e0f183 CI47349977148重新逐job核30/30、预览47350024350核17必需成功／Release skipped、Agent47349977185核9/9。237项本地全量检查正在logs/test-run-20261204-232438运行，未将其记为通过。已验证源码本批保存后继续同新来源CI／完整双包／原旧worker、ARM最新签名包及首次全镜像准备和网页核验，最后正式v1.8.15；原生产、d10d恢复保护和B1停止盘保持。

2026-12-04 owner进一步明确“项目首次安装就全预下载”：原实现只有后台15秒逐个补齐，安装结束时不保证全部齐全，已明确纠正。新CLI／服务在签名安装和迁移后、启动业务和显示安装结果前预取所有可用默认目标；持久running／failed／complete回执、两并发、失败不中断缓存保全、重试复用原hash，普通升级只续接未完成首装，不为无marker的旧安装强制重下。原目录／客户／身份不变，创建及重装仍经既有mTLS管理通道复用主控及宿主同指纹。真实主控刚只读核88缓存记录、136数据文件、18659625852B，全部存在且大小相符／无缺失；本次未全量重算SHA，原backend3629954／NRestarts0／hold=false健康，下载／重装／客户操作0。全默认计划88目标（x86_64 48／aarch64 40，ARM容器限定保留）及双架构＋容器VM首次预取、断上游跨进程复用、失败／取消／坏marker／symlink控制通过；最初计划误按44/44计数的测试失败保留并按权威migration纠正。mTLS真实双架构缓存导入／并发单导入及重用通过，server类型／build及Windows原安装69case＋25文件控制通过（Linux权限另验）。Sourcef2e0f183 CI47349977148／预览47350024350结果仍需新鲜核；Agent47349977185已9/9成功并正式agent-v1.0.17，四公开资产完整下载／API digest,size／原pubkey签名及反控制passed。另查明旧Agent发布job未依赖legacy-repositories，5a7失败后仍生成security.11预发布；源码已补发布依赖和守卫，既有正式Agent17保持原f2来源与资产不覆盖。当前新增预取源码仍未提交，新来源CI／完整包／ARM预取及最终版网页／正式平台v15待；不执行已消费原ARM restore／R5安装／B1 R43，45次与旧失败72h保持。

2026-12-04发行收尾补充：5a7eba74同提交CI47337778819已30/30成功，完整预览47337810125已17必需成功／Release skipped；独审仅prepare完成，尚未下载或部署此包。配套Agent47343163293的两个legacy-repositories均在准备原20261117 cloud根文件时HTTP404，Go原恢复方法尚未执行，完整失败日志私有保存。已保全公开历史root：AMD为原20261112/BF0424，ARM为原20261117/0B4457；均Python3.14.10-r1、未拆ndbm且world同C3B24D，旧测试及相关包／world保护不改。固定至fixtures-legacy-cloud-python31410r1辅助预发布资产并实际重新下载核SHA／大小；原20261117入口仍优先，失败才使用各自精确缓存hash。初始辅助标签误以validation开头而匹配v*，已更正为fixtures，误触发47346759345已终态cancelled、未发行平台包，旧tag／资产未删除或覆盖；原provenance作为创建历史保持，新正确映射另附legacy-cloud-roots.json。当前准备稳定Agent v1.0.17；版本／安装守卫通过，首次Windows Go各包测试全通过但临时EXE清理Access denied导致命令1，保留失败后用独立GOTMPDIR及-work留存重验全包自然0，Linux原生范围仍另验。新来源CI／双包／Agent／ARM最终安装与正式发行继续，不能用5a7结果代新来源。Owner同时复核客户镜像缓存：代码已有/var/lib/incudal-images持久库，默认创建／重装先校验复用、宿主已有同指纹则不再导入；实际主控清单待只读核验，Git源码不含客户系统大镜像，本辅助资产仅旧故障测试root。原生产客户／ARM d10d hold／原B1停止盘45次与72h保持。

2026-12-04最终前端收尾：首页静态标题／描述／图标不再预填默认品牌，双端等公开品牌配置请求结束后首次挂载；首页SEO沿用后台品牌名称与副标题。恢复操作者的经验证布尔身份标记保留在前端，只进入原备份恢复页面；普通管理员路由、用户权限及服务器恢复门禁保持。7项相关守卫／client类型、双端构建和dist边界通过；实际构建的Chrome四场景覆盖用户／管理端、2秒慢响应／失败回退，成功场景逐帧无默认品牌，桌面和手机无横向溢出。原首轮浏览器脚本误将管理页尚未出现的正文当品牌证据的失败保留，R2用真实品牌Logo及标题核验通过。前一0314源码CI47324101778与预览47324104304终态成功，但独审仅准备、未执行；不能代替本次最终前端来源。新提交CI／双包独审、ARM最终包更新与真实登录直达恢复页、正式发行继续执行。原ARM d10d／hold、147表与230身份、生产客户及原B1停止盘／45次／72h边界保持。

2026-12-04发版收尾：已接续7ab3b23f（CI47301192594为30/30、预览47301311014为17必需成功，双包独立核验passed）。ARM任务71确实在新后端recovery-startup处因旧版清单拒绝而回滚，已只读保全原日志和旧seal；原ad2清单仍完整通过。当前恢复保护下普通OTA本来禁止更新，本轮转用已授权ARM平面安装的原完整验签安装流程。实际发现安装器未清根node_modules，留下12,384旧文件和340旧链接；已修源码及25项安装文件控制，原证书、环境、外部链接目标保持，Windows完整安装守卫通过。ARM R5原签名安装和迁移完成后，精确认证全部签名成员及旧seal/链接记录，将仅根依赖内12,724旧成员移入私有保全目录，未修改签名包或客户/身份文件。R6原生完整文件检查和正常启动通过，实际已是v1.8.14-test.7ab3b23、backend2945385健康且原d10d hold保持，PG2017429及invocation不变。R6网页检查因遗漏原loopback代理被正确隔离拒绝；R7复用原受限代理后完整DB和双公开站保护就绪通过，25项真实Linux文件控制通过。升级后145表、230身份资产、schema/角色/序列/LO/旧更新任务/.env/hold/防火墙均完全相同；仅原d10d恢复核验的两张诊断表持续更新，按既有恢复诊断范围继续审计，不称147表全部字节不变。主控新只读仍原backend3629954/NRestarts0、ad2且hold=false，原10台实际Running客机UUID/PID保持；50面板记录中的其余40项远端读取失败不计为运行实证。源码已准备v1.8.15；最终同来源CI/签名包、ARM最新包和正式发行待。原restore、69/70/71/R5安装入口及B1 R43 ENTRY不重跑，45次/旧失败/72h事实和两OCIWorker目录保持。详情见[ARM实机证据](docs/arm-native-backup-recovery-2026-12-04.md)。

2026-12-04 ARM更新失败已定位并修源码：任务69因测试PATH误命中受限systemctl而拒绝；任务70实际完成原worker下载、当前程序保全和DB迁移核验（零待迁移），随后缺少PG17/18客户端且严格隔离阻断PGDG公钥DNS，安装钩子失败并回滚ad2。原后端健康、hold仍为原d10d恢复，不能把任务70记成功。原完整22553签名包中的客户端安装器已在专用cgroup仅访问官方PGDG，16.16／17.12／18.7三套工具通过，临时两规则已精确撤掉，原PG／backend／隧道进程及PG身份启动时间保持。另确认原就绪检查在hold下误要求WS101；新增明确VERIFY_RECOVERY_HELD=1模式核root原marker、两公开站及直连health、真实503恢复门禁和Agent门禁，DB检查仍强制执行，正常模式仍要求101。Cloudflare在真实503上回显Upgrade头的首次工具拒绝保留，按HTTP状态与完整JSON判定修正后，ARM45控制／原生保护下分层及完整DB就绪检查通过（只读CLI挂载命名空间，不是新版已安装）。本地相关类型、分层／来源／备份及193场景系统更新守卫通过；新源码提交／CI／完整签名包、ARM最终更新和发行仍待。详情见[ARM恢复与更新证据](docs/arm-native-backup-recovery-2026-12-04.md)。不重复原restore、69／70或B1 R43 ENTRY；原B1正常停止／45次、旧失败／72h、生产客户及身份保持。

2026-12-04 ARM直接恢复已通过：主控原ad2新备份fd62ae89-5af5-46b2-91fa-7bc7da731ebb已保全逐文件核验，ARM原签名同版安装完成、实际Node22.23.5／PG16.16。持久输出隔离后，原root restore d10d0336-c75c-4d00-97f7-e043d92a8082于13:50:21.842成功到awaiting_review，实际systemd／数据库／身份恢复均执行。R5只续核同一恢复，147表／208宿主记录／50实例记录／230身份资产、序列／大对象、客户资金／权限／认证、真实登录及业务保护全部通过，自然0、hold保持。工具SQL／模块路径和合成账号密码／ID适配失败均保留，未再次还原。22553 ARM完整包已在该机直接下载并匹配API摘要／大小／SHA／原签名，但尚未升级，实际仍ad2；网页、后续更新及正式发行待完成。主控新只读原backend3629954／NRestarts0健康hold=false、生产／客户零操作。OSS云传输和完整公网灾备未验，原B1 R42／45启动／R43未消费及72h保持。见[ARM实机验收](docs/arm-native-backup-recovery-2026-12-04.md)，不重跑已消费ARM restore。

2026-12-04 owner最新要求改为直接在原Debian13 ARM测试机做主控真实备份恢复，并将该机更新到最新完整可信候选；生产宿主／客户保持。ARM真实回执读取方法12项零skip、八组保护全部一致通过，原R42的NameError已确定为缺stat导入。R42已真实完成严格隔离和C2可信工具安装，随后在主机读取回执时失败，actor／QEMU自然0、正常关机／无forced，累计45次；正常停止盘8908963840B／SHA7d256171…及完整新停止绑定已保全。R43准备材料已派生但未消费ENTRY、未启动第46次，转按ARM实机优先执行。主控新鲜只读仍ad2ca04、唯一backend3629954健康、hold=false；最新22553候选／双包已通过但未新部署或正式发行。原a241／3116／旧失败／hold／原72h及两OCIWorker边界保持。

2026-12-04当前接续：R41 已正常关机，累计44次；恢复工具在严格隔离及C2安装后，误要求原恢复所持有的受保护文件为root/root，原文件实际为root/incudal、0640，未执行本轮restore。原失败与8907325440B／SHA4572c6ae…停止盘保留。R42 `43235482fdfb413094ad8d9195ad738c` 仅修该工具的精确属组判定，原pin Debian13 ARM实机21场景零skip／八组保护一致通过；来源与停止守卫、原盘准备通过后于10:34:48实际启动第45次，QEMU9712／creation134408252887078749。当前原SSH已认证，正在等待本boot初始化资格，实际isolate／restore及正常收口待查；唯一已消费入口为logs/security-b1-recovery-20261204-r42/reviewed/ENTRY.json，不得重复启动。22553d26同提交CI30/30、完整预览17必需成功／Release skipped及双实际包独审均已通过，完成回执logs/mastaincus-named-22553d26-independent-artifacts/completion.json；旧502审计准备失败保留，不再作为当前阻塞。原a241／3116／hold／旧失败／原72h、客户资金身份与OCIWorker边界保持，尚未新版发行或新生产部署。

2026-12-04本轮实际接续：R40 已在原资格／受保护后端健康／conntrack adoption 通过后，以 `B1_SELF_SSH_DEADLINE` 拒绝；actor／QEMU 自然0、正常关机、无forced，累计43次，原停止盘8904572928B／SHA61142fdd…保持。R41 `9691f0af0ef947af9be5256f4da6d8eb` 已通过18项来源／接口／预算／转发绑定控制及实际Windows ARM64 GLib两次全新连接，保原128KiB上限、原应用及全部期限。原生停止守卫72.150秒自然0，453份私有回执／210份来源pin；准备通过后已实际启动第44次，QEMU13512／creation134408205004205187，当前exec session68499，资格、真实隔离、恢复及正常收口待查，不能重复执行ENTRY。源码仍22553d26e275174f3d02062b60f777179a154799；CI47223279684 attempt2、预览47223441732 attempt1的最新run元数据均completed／success，本次逐job查询返回502、双包审计准备在下载前拒绝，未正式发行或新生产部署。Owner ARM测试机确已用于真实PG隔离、维护回执与连续SSH核验；Windows ARM64转发控制与Linux ARM实机证据分开。详情见[转发与恢复接续](docs/b1-command-transport-recovery-2026-12-04.md)。原a241／3116／hold／R34失败／72h及客户资金身份保持。

2026-12-04当前接续：12c12f15aee1aa475a57e57259811e3aa5a201b2 的 CI47215660726 已终态 30/30 成功；6ece 完整候选47212628482为17必需成功/Release skipped，双首装实证 sourceGate=true、onlyTestCompiledConstant=false。原生内核47212635936双架构均成功，两份实际 ZIP/API digest/限定 JSON独审通过，各5次真实boot、4次QEMU start，含两类回滚及再次更新。原管理路径208/208只读检查全部Alpine3.24/linux-virt/GRUB，源码只开放两个精确架构组合，相关类型、328内核控制（128平台skip）和正式入口1/1 hardening守卫均自然0；最终新来源CI/包和部署仍待。R38已完成原资格和受保护后端健康，上传工具后因不存在的Inputs.directory接口在isolate前失败；正常关机/累计41，原失败保留。R39 eb9e5b6fb2ee42ed86488d391b39bdad已修原生目录API和固定探针只读复用，6+5控制及63.009秒原生停止守卫通过，沿8899461120B/d589ffd5...停止盘于06:49:24实际启动，累计42，恢复动作及收口待查。原a241/3116/hold/R34失败及72h保持，未新生产部署或正式发行。详情见[自动维护与接续证据](docs/automatic-maintenance-release-validation-2026-12-04.md)，不重复启动已消费ENTRY。

2026-12-04阶段已推：6ece4ade86daa65f32277899b0544c4368c9d84d已原子推main／工作分支并核远端SHA。CI47212490811的Repository and installer guards在Linux原生pending回执测试中失败：开启策略按原persist调度五分钟重试，测试仍要求旧截止保持；完整日志87589B／0ea181cf...仅私有保存。已仅修此测试同时核关闭／开启的正确截止，304本地通过（79平台skip），原pin ARM真实RAM单方法／两布尔分支自然0，原backend／PG PID保持、零服务动作。产品437559B／c8136265...未再改。完整候选47212628482及内核47212635936仍在运行，未记通过；新守卫提交CI待查。R37停止日志完整解码1139条，确认原backend5799实际启动并正常停止；R38同作用域沿已核当前停止盘启动入口执行中，仍须核实际收口，不重复执行旧ENTRY。

2026-12-04自动维护接续：已逐项核 d674 双首装的自然 timer／重复／hold／坏回执及共享 PG 保护；E03 产品只将已审发布布尔值开启，完整源码反向归一后仍为原77d25503。304规划／29执行器／163主控／328内核、本地类型及完整升级193 Bash场景／安全修复守卫均自然通过，Linux专用跳过单列。E04补实际回滚后再次原请求更新和精确回执，生产许可仍为空，新同提交CI／预览及原生终态待查。R36正常停止／39次；R37已完整资格后被漏改的实际入口默认路由断言拒绝，正常停止／40次，原失败保留。R38 08cbc3427971458ebbdc408a6ebe93da已完成三处资格和自环对端控制，历史锚在任何开机前纠正，尚未启动；当前停止盘8899395584B／7ed5e175...，先核原服务日志再接续。详情见[自动维护与接续证据](docs/automatic-maintenance-release-validation-2026-12-04.md)。当前仍未正式发行或新生产部署，原a241／3116／hold／失败及72h不变。

2026-12-04最新实测：d674db133d92478c6728985ce18a80dd113ed2f5已原子推两分支；CI47176194750终态30/30，完整预览47179275830终态17必需成功／Release skipped，双包独审自然0，原签名／321源码／8ELF／权限链接完整归档通过。ARM确定性重载控制47176324813已证明原生执行字段清空时原判定拒绝、同invocation历史回执正确验收并正常重试。原B1 R35新增自环初始化顺序错误使QEMU在客机开机前退出1，累计38次，原盘SHA／FileID／元数据未变，未进入恢复；此轮不是正常客机关机，原失败保留。已修正延迟连接与初始化退出即时检测，R36 be680ff90e824571b363b7be5fd0203b通过6控制及原生源/停止守卫后正在准备／运行，最大39次；具体收口待查。当前仍未正式发行或新生产部署；E03自动运行许可及E04自动内核许可还需完整资格验收。详情见[ARM与恢复接续证据](docs/arm-rollback-receipt-validation-2026-12-04.md)，不重复执行旧ENTRY，不重置原72h或删除hold。

2026-12-04 ARM回执接续：1aa75bd13b8f66e9037fc19ba19367992b6f0dbc的CI47162823575已终态30/30成功。固定f141 ARM专项47163223306／job144456164594成功，原worker自然0，已下载artifact15755088358的三份限定JSON；回滚／重试前／升级后均有实际成功启动执行字段。原f141失败没有这些字段，原因仍未确定，不能因专项成功放行原失败预览。本批仅补普通旧worker的同invocation历史回执覆盖及确定性daemon-reload控制，保持原完成断言、签名、故障退出和期限；来源／44个pin权限身份控制及Node/Python/Bash/YAML检查均自然0，新的原生控制尚待。详情见[ARM回执验证](docs/arm-rollback-receipt-validation-2026-12-04.md)。原R34正常停止／37次启动、hold及原失败／72h保持，当前agent继续R35和发行。

2026-12-03最新继续要求：owner明确当前agent「做完、修好、发新版」，继续ARM旧worker回执问题、原B1恢复与完整候选／正式发行验收；下面交接收口为阶段记录，不再作为退出点。已只读核原B1仍为R34停止材料，未发现新R35目录或原B1 QEMU进程，当前agent沿原锚接续前继续核唯一执行人和绑定，不重复启动已消费入口。原失败、37次启动、72h、客户／财务／身份及两个OCIWorker保护目录保持。

2026-12-03提交与交接收口：产品／测试源码`f14182a1652f98fb6460c9bc33dd2a20552e6b11`已原子推main和工作分支并核SHA，之后只更新交接记录。CI47132492232终态30/30成功，原登录刷新失败步骤及Tiny Cloud两架构均通过；f718预览47129516582终态17必需成功／Release skipped。f141预览47134301023终态16必需成功／1失败／Release skipped，双首装成功；ARM旧worker回滚job144358426084失败，原包及80项Linux控制通过，预定故障注入后日志记录自动回滚／旧后端健康；随后smoke-legacy-online-upgrade.mjs:106的systemd启动回执断言未通过，实际执行字段待取证。29652B／eefb751b...完整日志仅私有保存，不宣称候选通过，独审未执行，未正式发版或生产更新。Gemini按[GEMINI_R35_HANDOFF.md](GEMINI_R35_HANDOFF.md)接续R35；Codex没有启动R35，原R34／37次启动／失败及72h保持。

2026-12-03本批已保存：`f718eb330d1f9973da4e7432640b911ec5841320`已原子推送main及工作分支并核远端完整SHA，Gemini可按[GEMINI_R35_HANDOFF.md](GEMINI_R35_HANDOFF.md)接手R35；Codex只继续本批CI／候选检查。源码CI47129344081与预览47129516582已派发。该CI的Tiny Cloud原生job144334443422在DNS修复后组合检查返回1，原日志114375B／24f4bfea...仅私有保存，具体子步骤待取证；后续只补原生测试的有限脱敏输出和固定检查跟踪，保原条件／15秒及8秒，类型及交付守卫均自然0。当前失败仍保留，不宣称DNS已修或新候选已通过。

2026-12-03 R35接手安排：owner明确Gemini等待本批提交后接手R35。Codex已完成原生链接／共享环境23项、启动归一化63场景、完整登录刷新浏览器回归，以及安装器／系统更新／来源／路由／备份／安全修复守卫，均自然exit 0；系统更新实际Bash／dotenv矩阵193场景通过。新helper c2a63020...保完整两次SHA和链接记录，仅批量readlink并严格检查生产者失败，保精确历史5ab／2c／15fd及原a241 seal要求。浏览器夹具冷却期准入已先复现旧3秒误超时后修复，客户端API未改。原37份启动记录已逐份核验，R34正常停止盘8894152704B／76eca90e...、PID5152 creation134407528691358497、hold／protected_start及旧失败保持；Codex未派生或启动R35。UTC提交63e42d17已推两分支，预览47110879756为17必需成功／Release skipped，CI47110270256终态29成功／1失败；唯一浏览器夹具失败已在本批本地修正，新批CI／签名候选仍须独立验收。详见[GEMINI R35交接](GEMINI_R35_HANDOFF.md)与[修复验证](docs/security-fix-validation-2026-12-03.md)。

2026-12-03继续修复：owner已明确修好并推送GitHub、期待新版。UTC覆盖漏项已从源码修复，三类连接池共用原生PostgreSQL选项解析／重转义，保其他URL参数及重复参数的实际优先级。server类型、备份守卫和资金／启动／恢复中断三守卫通过；Debian13 ARM真实PG16私有RAM／PID／网络8场景全部通过，原后端／PG PID和身份文件保持。正保存本批并跟进同提交CI，原B1继续收口。已完整解码R34同boot1874条systemd记录；旧R32巡检锁问题已在R34隔离前定向停止并核flock，当前受保护启动仍需具体子程序的身份及耗时取证。详细见[修复验证](docs/security-fix-validation-2026-12-03.md)，原失败／停止盘／72h保持。

2026-12-03 Gemini修复复核：本地HEAD及只读远端main为b7182a78ba67c0ba64b861ddf83e909844f4f29d，今天两笔提交修UTC时间处理、PG故障停止观察和同请求内核准备续接。最新源码CI47017360912为30/30成功；3cecce56具名预览47006326557为17必需成功／Release skipped，双包独审通过。E03的47017448570／47017453325分别AMD64 KVM／ARM64 TCG成功，调用器b718、候选固定3cecce56；E04的47017457874双架构实际内核启动及回滚成功，独立备份ACK清理job skipped。本次本地163主控／327内核测试均exit0，分别9／128平台相关skip。原B1最新R34已正常关机，journal仍protected_start、结果failed／manual_recovery_required，底层OSS_BACKEND_SERVICE_FAILED，hold保持；ARM真实3116的147表／资金／身份隔离核对通过但使用systemctl适配器。另已无联网复现DATABASE_URL含options时覆盖UTC的P2配置漏项，尚未修改。首要完整灾备、原72h及生产可信恢复仍未完成；详情见[本次复核](docs/gemini-fix-review-2026-12-03.md)，下文原失败和安全事件证据保留。

2026-12-03宿主植钥事件：已按原主控SSH身份取证并逐台认证208台宿主，134台仍有 `sockspool@local`，指纹与11月主控入侵完全相同；另singapore2-arm-2/#54虽已无恶意key，仍有两条旧恶意SSH会话及相同转发篡改。已按owner明确批准精确撤销134把恶意公钥，断开135台共278条现场核验的恶意SSH连接，对491个已绑定进程身份的sshd子进程发送pidfd SIGTERM；其余授权字节、原管理key保持。135台 `/etc/ssh/sshd_config` 只差 `AllowTcpForwarding no→yes`，完整原始文件保全后精确恢复至73台未改配置的同一SHA，并只reload。134/134撤钥及135/135配置恢复均重认证成功，原客户6实例Running／UUID／PID及Incus/Agent进程保持。

208台后续实查全部只剩原管理key／同一授权文件SHA，SSH转发均no，处置截止后未发现已知来源新的Accepted。11条捕获的后续TCP连接含sshd-auth，须区分认证前重试与成功入侵。主控当前v1.8.14-test.ad2ca04的220451829B完整ARM包已本机独立验签，25763文件／1180链接、权限无新差异，version.json仅正常deployedAt差异。主控密码轮换后日志只有localhost受限网关、当前执行源132.226.15.244及owner确认的168.110.109.229成功登录，已知攻击来源均未新Accepted；这不等于整机已恢复可信。

最初保留窗口中11-20 02:03:26～02:05:42有119.39.35.179的11次root密码失败，02:06:03密码成功，随后该小时89次成功；符合口令猜测／撞库，但旧密码已移除、日志不足以确定泄漏渠道。宿主植钥／开启转发文件时间集中11-21及11-23，同一文件内容和后续公钥登录证明批量持久化；缺少原始exec/file audit，不能把读取主控管理密钥横向扩散的高可信解释写成已严格绑定的执行命令。更详细的证据、135台清单、范围与公网SSH防护方案见[本次报告](docs/security-incident-2026-12-03.md)。私有原始材料与操作工具在 `C:/Users/adminuser/.codex/private/payincus/incident-20261203/`，不提交日志／公钥正文／凭据。新公网SSH防护13项Linux私有网络namespace控制及209台只读部署预检全部通过，Source SHA271d3ed2d25ed4078ca778e0e989205c6d98158268fb76868a47eb257c0129d2；外侧真实宿主原NAT/FORWARD正文保持。Owner访问范围选择尚未返回，不安装新限制；主控及首台空闲宿主公网SSH基线可达，后续应先单台、再全宿主、最后主控并复核新连接。原R31／S11／E03／E04及72h失败保持，未重置原B1、客户、财务、生产数据或两个OCIWorker目录。

包外进程补核：116020为/root/incudal-gateway-journal-9KS7S3/management/browser-server.mjs旧测试，Node映射已deleted；152038为正式incudal-gateway-console.service，运行独立组件中的gateway-console.cjs，不能误作旧测试停掉。该源码35482B／SHA c869d1b45b3dd823db32a7f523bcc0b1923a3cb807d56652ae11e4c48c9ca4be，TLS1.3、密码+TOTP、CSRF与会话校验只读核查；未把该源码检查当独立组件完整验签。原始证据2784文件／173314065B，私有manifest SHA0c7c5b79f437a18300a25edebe5f62c299aaca81ebcc36be39fa187dc7565a8f。对应Alpine SSH守卫已自然通过；业务TS/Vue源码未改。

2026-12-02 R31接续：原R30停止盘只读核验定位工具安装首因，旧version.json为269B／SHA c10e47c3ad9a0d8167a5bde38f4ad9bde7a5342884692c8993328288caa46c33，含gitCommit=a241daf2196d但无sourceCommit；R30工具错误读取该不存在字段。安装临时目录为空，候选三输入完整SHA与原应用助手均正确；原管理SSH密钥尚不存在。没有改旧版本、包、worker、seal或原身份。只读诊断6.769秒／12651640B，报告SHA721ca008fe6a20dc9990400af7188dc36f9b82e39f8ccfca497ecb134950775f；随后仅导出原公开版本、双签名清单、catalog、原验证模块及release seal，6.757秒／21370056B，无备份／凭据正文读取或整盘重hash。

新恢复工具130e6376e1feb6fd025e0e9964d87783c5f8c1725d92c82913c8f6a8c3112d4c复用原8b68e27b完整验证模块、原发行公钥与双架构签名清单核完整40位来源，12位gitCommit不单独授予安装；管理SSH密钥存在或原本不存在均保持原状态，链接／权限仍拒绝。ARM私有mount namespace真正执行原／新工具整个main、实际安装器及归一化程序，12控制／零skip／3.225秒通过，原面板、PG、包、网络及身份八组一致；仅daemon-reload替身，不能冒称原B1或实际systemd重载已验。结果NEW_ARM_RECOVERY_TOOLS_MAIN_R2.json、私有证据SHA e7857878db720e3e2373314cdca1a54b5fec9253dc942fa71f5bbae1aaaad424。首轮夹具write意外重声明700目录为755，在main:169拒绝；原失败／来源保留，修夹具后通过，首轮临时目录仍待精确清理。

R31已保原33份真实启动及R30正常停止，以8.856秒小记录／NTFS元数据核验接续。输入SHA ea14fbdcd6665029e7ce16f08540257d6ba110e6a9574a0e84bd5f896a89bab7、预算7e69e55ceb423a4d84e2931f6fda6684ed960aad7a9a1d310ccb0e3207e0fc49、私有metadata1a8f422ee9d3900fcfcb378ab0270784bd317ea4bf7bef4545dfe4b24df52d66。作用域2380b701fea74a428229a508145b780f，11来源／原预算／真实还原委派控制及两JS语法通过；只读--plan通过。构造时错选第一个replace语句，漏换计数器预算SHA并叠加旧数字替换，静态审查在任何plan／开机前发现；已从原R30实际函数精确重建，原失败提案保存在before-local-budget-binding-correction，同作用域未重置。最终入口logs/security-b1-recovery-20261202-r31/reviewed/ENTRY.json，operator SHA a1e3a5c1d8936ea683cd1d8711c7f02cb03d1047a11f2facfc279fd2cade1242，root-flow81b9349e65906419598bc4701273feba16723809f7eb38b68e2cd7aad539705c。

R31实际第34次已启动：QEMU3104／creation134406901895255306，13:03:09 UTC创建，原pin SSH第13次在96.473秒认证成功，已建立新context。当前实际恢复仍在执行，未记完成；对应本机exec session26389。原a241同版应用及3116、原失败与72h起止保持，不因新作用域／ARM控制重计。原安全20项仍17项源码及对应验证，S11／E03／E04未闭环。

7e26ec8d5912ecf575d1545c8381f8b0af041fe4已原子推main／工作分支，源码CI46877842689终态成功。具名预览46877898679首次ARM143448845138在官方Node24.22.3下载curl56连接重置，172817B／SHA ad724f0b36279b79efd661899c7e6d2694c98fcfd5ca5b76b8946cdcb8dc36d6一次私有保存；官方SHASUMS源重新HEAD返回200后仅派发--failed续跑，原失败保持。第二轮双构建及多数升级成功，AMD legacy rollback143471031947失败、首装仍收尾，须读取完整终态，不称预览通过。未新正式发行或生产部署。

E04同提交46877907584已终态AMD完整实启／两类回滚成功，ARM143448872190失败。65875B／SHA8d7280444167dab8e65222d99f65ea962d5b0e73fbddee7fef1a11f01f1addea仅一次私有保存；本次在pre-rollback准备阶段copy_modules:785及stage_boot:2105请求过期，尚不是新增rollback接续的终态验收。E03以已独审6dd候选46859077222、当前7e26调用器分别派发46883393575／46883403728；AMD143468119742在database的FAULT_KILL_BEFORE以SYSTEM_SECURITY_DATABASE_PROCESS_CHANGED_L2035失败，53330B／SHA0af95d550364c3e491c0fe1821b3a303116ce0e78bdc4287e1a8bdaaf17abd3a一次私有保存，ARM仍在途。候选、调用器、平台维护和原B1分别核，不把守卫或局部成功当三项闭环。

2026-12-02 R30终态：e5555b3f19d04cbca08f8a537ac28215已实际第33次启动，QEMU10352／creation134406852574119648；原prefix与完整verifier通过，真实网络隔离后新增工具安装以B1_R30_VERIFIED_RECOVERY_TOOLS_REFUSED拒绝，尚未读3116或切换数据库。根主失败B1_RECOVERY_GUEST_ACTION_NONZERO保留；actor自然0，QEMU正常关机／自然0、无forced、端口释放、原key／seed／准备与NTFS身份保持。最新停止盘8756199424B／SHAef52096dd8819b53f9b30d8daa65ecbc2b34abc714fc365b18c36a25b529e353，cleanup SHA9be84c45d444756689651e6451d05b2d91b91fe335ec1792981d462dadb9c719。工具拒绝的具体旧环境差异待从该停止盘只读取证；未第34次启动，原72h失败与17／20保持。

E04接续：516 ARM完整日志已先前一次私有保存，65881B／SHAd19a73bcaaad005473f81717e12861691c2b4ddbee536252be8ef697b4c4671c。准备阶段首个请求过期已续接，pre-rollback后续rollback在local_incus前仍过期；原控制器保留该intent后30秒重试，native此前只运行一次rollback。本批仅补同一真实journal／request／plan／非零prepareHash核验后的最多六次59秒回滚调用，未知错误／身份／计划漂移立即拒绝，耗尽保原异常、不生成成功回执。两产品模板字节不变；325 Windows控制自然0／128原skip、12原生ARM准备／回滚控制零skip／八组保护相同并清理、server类型／Bash及来源守卫通过。同提交完整内核实启／回滚仍待，不能以12夹具称E04完成。

2026-12-02本批终态：6ddcae964fe1b5ec1c2fefe290700a7a2c9022f5已原子推main及工作分支；源码CI46859076154为30／30成功，具名预览46859077222为17必需全部成功／Release跳过，实际版本v1.8.14-test.6ddcae9。之前三项失败的双架构current回滚及AMD首装均已通过。双包独立核API ZIP摘要、原公钥签名、321份固定Git源、8个ELF及完整tar尾块／权限／链接通过：AMD221456689B／SHA bbffeb5a768e67aa9d5c76a4e75efbc154ef1d8985c5a4cf26873934a3bc8082，ARM220498966B／SHA29766a658933ec693a73de59f3b00292309e17182fc2d883964ac944acd54f26；completion SHA8a1c936370c8195157f1533d3122e035c762c56f97a0168a21fe662f272aeba1。各架构一次RAM下载／自然0，归档落盘0。

旧独立control仍固定09cef启动助手及旧native守卫，首次以AUDIT_CONTROL_NATIVE_OR_NORMALIZER_UNEXPECTED_CHANGE拒绝，未下载；该失败与旧control源保留。只把两者从同一固定Git提交独立重建、补回完整反向还原替换表，原完整审计实现／验签／路径和权限拒绝不变；之后11项离线反控及双实际包审计通过。证据在logs/mastaincus-named-6ddcae96-independent-artifacts/。

原B1 R30已沿R29正常停止盘构造e5555b3f19d04cbca08f8a537ac28215接续，先核原32次启动和原失败；不是重新建B或重置72h。新工具只在原严格隔离之后，发布候选中完整5ab311助手／相同安全副本，并用候选152647B／30878cb1安装启动守卫；原a241应用、worker、seal、身份与资金基线保持，随后仍走原3116还原。实际发布函数在ARM两正向／四篡改、权限、链接反控和错误机器拒绝通过，八组保护一致；未在ARM运行B1恢复。R30来源／原还原委派等10控制及两JS语法通过。当前只读--plan正在核原盘，尚未第33次启动或数据库置换；入口logs/security-b1-recovery-20261202-r30/reviewed/ENTRY.json，17／20及S11／E03／E04未闭环保持。

2026-12-02继续核验：d676427477ed7d712c8b1be8ac05c83337ac7158的源码CI46832427924已终态30／30成功；完整预览46832426925为14成功／3失败／Release跳过。三个固定失败job143297969733、143297969968、143297970053已各一次完整私有保存，分别为AMD首装自动维护夹具、两架构current安装器的实际root回滚后观察。两条旧worker日志明确实际升级、自动故障回退及之后的root回滚均成功；失败不能写成实际升级未执行或归因于新增a241夹具缺失。原日志与失败保留于仓库外ci-d676-preview-failures-20261202-r1，脱敏索引CI_D676_PREVIEW_FAILURES.json。

本批只修测试核验：实际root收尾chown -R会在内容／inode不变时更新助手ctime，长窗口不再逐项比较两个独立读取的时间戳，而继续核同一原inode／dev、候选完整SHA／大小、root属主、0755和单链接；单次FD读取的完整时间戳前后守卫保持。自动维护原进程自然退出后，其他合法维护可短暂取得全局锁；夹具重获原锁时仅在原15分钟阶段截止内等待，权限错误立即失败，耗尽关闭自己FD，原worker失败不被收锁异常覆盖。产品助手、维护程序、业务TS及生产时限未改。

原生ARM使用本批实际函数验证：同owner重声明导致旧比较拒绝、8项内容／权限／inode反控拒绝、真实独立进程持锁后自然退出并重获原inode均通过，约0.359秒收锁；八组原面板／PG／身份／包／网络保护一致，临时材料精确清理。来源守卫含36观察控制、29自动源控制、7收口／锁竞争控制及server类型自然0。结果NEW_ARM_OBSERVER_LOCK_REPRODUCTION.json、NEW_ARM_OBSERVER_LOCK_VERIFICATION.json。本批同提交完整预览与原3116恢复仍待，原32次启动／停止盘／72h失败和17／20保持。

516b8030的内核46806080028已终态AMD成功／ARM143204327600失败，ARM完整失败日志待本轮取证；不得继续按旧段落写在途。bd94943a预览46829519100已17必需全部成功／Release跳过，实际资产版本是preview-bd94943；旧具名审计器因期望v1.8.14-test.bd94943拒绝且未下载，原拒绝保留。下次新预览应显式输入具名测试版本，绑定其实际元数据，不打正式tag。

2026-12-02原恢复版本兼容：已从原a241daf2196dcdd1ca2d2475c856c9701a54f61d独立读取16323B完整root助手，SHA9a12a1a9b680ba2b86d6d232f24962aae1dea7bee6c3a93af6f4292f3007e77c。该恢复应用早于当前助手演进，现有启动归一化会拒绝它搭配新恢复工具；旧应用须先完成同版恢复，不能先升级应用绕开版本门禁。本批仅在该完整旧SHA且原封存清单认证后，允许保留完整当前5ab311助手及受保护、逐字节相同的database-secure-task副本；未加入三项pre-seal白名单，缺清单／链接清单／坏清单、旧工具、未知内容／属主／权限／硬链接仍拒绝。原a241应用、包、worker与封存清单未改。

原生ARM完整73场景3.594秒零skip自然0，含14个新恢复正反控；源码／封存文件／身份／Git前后保持，八组本机原保护一致，测试源码及夹具精确清理。原历史助手只作为完整公开测试数据加入scripts/fixtures/recovery-a241-root-helper.sh，所有native CI默认运行新增控制。仓库来源守卫通过；当前Root助手5ab311本身、Corepack函数及TS未改。首轮SFTP使用x模式没有写权限，仅创建了0字节源文件，尚未执行测试；按原intent核root身份／精确目录及0字节后清理，改wx后完成上述结果，失败证据保留。

bd94943a安装器纠正已原子推两分支，CI46829517332及预览46829519100已派发；预览双构建／组件／Agent准备已成功，正在实际双首装与10条旧worker升级。最新恢复兼容批次的同提交完整CI／包和原B1实际还原仍待；未作现场旧worker补丁、重seal、生产部署或发行，原32次启动／3116／72h失败及17／20保持。

2026-12-02安装器纠正：278f8e8fd328ff7090370e7fd2a7cffd9cdf6e32已原子推两分支；源码CI46823330420终态30／30成功，完整预览46823332320失败。固定AMD构建job143262181264在全套守卫被test-split-deploy-config拦下：上一批仅npm路径违背原Corepack＋npm回退约束。184126B／SHA3ff97679bbe87c95edd8d560e50257cfdbc323fe2c2cda23262658d8a8a7adc7完整日志只取一次私有保存；不是完整预览通过，后续首装／旧worker未执行。

本批保留原方案：先Corepack准备固定9.14.2，成功后才enable pnpm并核版本；准备失败走原npm固定包回退，入口创建失败、缺入口、不可运行或版本错误继续拒绝。原生ARM14分支及真实Corepack2.337秒／故障注入后的真实npm2.599秒均自然0，两路径完整包metadata SHA相同；八组保护一致且临时prefix清理。原分层部署与仓库来源完整守卫通过，server类型和Windows其余安装控制按完整字节相同来源复用，不重复未改的193环境子例。当前仅此pnpm函数和控制块的产品改动；具体证据NEW_ARM_PACKAGE_MANAGER_NATIVE_COMPLETION_R3.json及COREPACK_CORRECTION_UNCHANGED_SOURCE_PROOF.json。

新ARM实际KVM配置为内建且module已在，但内核明确HYP不可用、无/dev/kvm，不能称可做硬件加速guest；没有加载模块或修改系统。原B1 R29停止盘、32次启动／3116／72h失败及S11／E03／E04未闭环保持。新同提交完整预览与可信材料继续待，未生产部署或发行。

2026-12-02新增ARM实证与安装验证修复：owner提供的Debian13／aarch64已通过固定SSH身份核验，原面板v1.7.4、0宿主／0客户实例、约24GB内存及190GB可用磁盘，无KVM。旧安装、原生dump／角色和身份266746622B已加密保全本机，完整密文读取及解密回读通过，服务／原版本／身份保持；连接与备份均在仓库外私有目录。首轮本机空密文按原每块1MiB写入合同续接同一远端归档，未重复dump。

48affe1a源码CI46807682834成功，预览46808043249失败。已确认ARM首装在pnpm安装退出，及旧worker实际升级成功后快照仍固定历史启动助手09cef9b5／13538B误拒当前4d5e1e43／13763B。本批首装改用固定npm包pnpm9.14.2并核安装结果；正常观察从独立验签候选提取完整SHA／大小，实际root权限、单链接、全字节、D-Bus执行与收口保持，旧4a诊断及默认pin保留。

当前验证：仓库来源完整守卫及23新旧pin反控通过；8个pnpm分支与原生ARM真实临时prefix安装／幂等2.812秒零skip通过，八组保护一致且精确清理；相同源码ARM30文件控制零skip、Windows完整内核320方法自然0／128原Linux skip、server类型及236项清单检查通过。Windows完整安装守卫已自然0，原坏尾归档正确拒绝；本批新同提交CI／完整预览与包继续待。原20项仍17项源码及对应验证，S11／E03／E04未闭环；原R29停止盘／32次启动、3116、72h失败、两个OCIWorker目录与生产边界保持。详见[新ARM实证](docs/security-arm-native-2026-12-02.md)。

2026-12-02第二批接续：516b8030259a5990369cab37855fe62afade332e已原子推main及工作分支，CI46806030442、具名预览46806073350、内核46806080028及SSH46806030553已派发，固定来源见logs/security-resume-20261202-r3/CURRENT_BATCH_DISPATCH.json。内核AMD143204328007已完整实启与两类回滚成功，ARM143204327600仍运行，不能代报通过。

该提交CI的AMD组件job143204157298在原318方法中仅旧KernelCommandTests.test_real_timeout_terminates_the_command_group_before_replay报ERROR：已退出子进程的/proc/stat返回ProcessLookupError／errno3，观察器只捕捉ENOENT。12470B完整日志／SHAba919c17b151a747c1e796f8041213cd110d4f94fb5028bb0bcc32a91c0c158d已通过固定job API一次私有保存，原失败保留。本批只补测试观察器ESRCH分支并加ENOENT／ESRCH死亡、EACCES仍失败的反控，产品模板及任何时限不变。原pin B新反控与原真实进程组超时合计2方法4.384019秒零skip通过，八组保护一致，精确临时清理；证据kernel-command-lifecycle-completion.json。本地派发器一次数字子串替换把原14写成24，在连接B前拒绝；修正为完整字面量映射后完成上述实证，旧失败工具保留。Linux v7.0官方fs/proc/base.c已联网读取，proc_single_show在目标任务不存在时明确返回-ESRCH，98558B／SHAd0132fbbd6e949bf4eed76e990871d7a0dc82274aaa81f44a27da84b05f17ee8；proc手册也保存，但未找到ESRCH说明，不用它充当该返回码依据。来源在internet-proc-exit/sources.json。

原B／R29停止盘、32次累计启动、原3116、原72h失败及两个OCIWorker目录保持。当前只有这份观察器守卫与进度台账待保存，新同来源CI／可信包继续验证；当前安装兼容59／共享配置18／目录反控1及原28方法的通过证据保持。E03新增固定失败状态诊断的156方法Windows自然0（9原Linux专用skip）已通过，实际ARM原PG active后的后端失败仍待新实机诊断，S11／E03／E04未闭环。

2026-12-02接续校正：原20项仍为17项已有源码与对应验证，S11／E03／E04未闭环。当前实质批次补齐根helper演进的完整SHA白名单，保留原15fd、前一2c240及当前5ab311，历史回滚保留安全入口时仍须独立保护副本与实际入口全字节相同；修正两份守卫遗漏的前一版本期望。共享配置正向夹具改用实际账户及其主组，覆盖Ubuntu的nobody／nogroup和未知账户拒绝，产品helper5ab311字节不变。paired路径链候选已进入产品，65534B／SHAfb96dbeead68efe20e2edeb2e8c4fb168b50d9de120013649f4cedbbad88d65b；仅路径与FD复用，每次仍刷新全部目录身份和逐文件完整SHA，原kernel131056B／a6e46eee、59秒、20秒来源预算和128／64KiB上限不变。

本批真实Linux/root验证：normalizer完整59例92.610763秒通过、共享配置18方法4.985369秒零skip通过、新目录属主／权限变更反控1方法0.279269秒零skip通过；各自八组保护一致，临时源码与夹具精确清理。原28项文件系统与四轮性能比较仍有效，约7.6→5.1秒且完整文件证明相同；没有重复性能试验。旧失败normalizer的4份源码213300B及3个空目录已按原失败／intent完整SHA核对后精确删除，无递归，原失败证据保留且八组保护一致。证据集中在logs/security-resume-20261202-r3/的normalizer-evolution-completion-r2.json、shared-env-native-completion-r3.json、copy-ancestor-native-completion.json、copy-chain-native-completion.json及FAILED_NORMALIZER_FIXTURE_CLEANUP.json。Windows内核318项自然0（126原Linux专用skip）、仓库来源守卫、server类型及安全修复守卫通过；上一轮完整system-update守卫已自然通过，约22分15秒，顶部旧“在途”不代表当前状态。本批完整同提交CI／安装包／实机终态仍须随后核验，不重复未变的193个Windows环境子例。

已核旧运行终态：956417e4的CI46796861757为28成功／Lint & Type Check失败／Build跳过，准确失败是共享环境两个正向夹具，而不是该CI的normalizer；108988B完整日志SHA35b48a27d4a31f0294c83ac02168980acab2892a2ee0e6d6d7688cc88c6e07b9仅一次私有保存。956预览46796931925的双build则是normalizer第31行白名单遗漏，原日志保留。365的Debian ARM46791882717／143156102612已失败，50356B／SHAc833e19cde3c0d1e81f9179ceeaaaf6e05b6069697d19f876ba6220ea0afbfb3；已过candidate／installed／reboot，在database、原PG active之后由ORIGINAL_BACKEND_START_FAILED拒绝，不能继续写“运行中”或称根因已修。当前仅给已绑定原等待函数的这类拒绝补固定ActiveState／Result／PID／查询数／耗时诊断，不发新服务／SQL调用，不改原错误、启动门禁或预算。

S11保持R29第32次启动的正常停止盘与原失败；没有第33次启动，尚未完成原3116数据库置换。下一轮先取得通过完整预览与独立签名／全包核验的可信安装材料，保留原a241同版应用、备份、seal、平台／SSH／WireGuard身份，再在新具名scope接续；禁止直接修改旧worker或任意重seal。Python3.12 os与Linux open官方文档已实际联网读取，原字节／SHA／来源及下载后大小写摘录错误的纠正在logs/security-resume-20261202-r3/internet-filesystem/sources.json；确认目录FD稳定不代表路径身份不变，前后检查继续保留。两OCIWorker目录、原B QEMU14180、原72h失败与生产／客户边界保持。

以下保留原始检查点；其中旧“在途／未修改产品”须以本页顶部新实证为准。

2026-12-02最新实证：365dc95b317988f6bec5f59b173379d9da6709d7已原子推两分支，源码CI46783554275全部30项成功、具名预览46784137810全部17必需成功／Release跳过、SSH46783554236成功。双包独立签名／321份Git原字节／8个ELF及完整tar尾块、权限、链接均已通过，每架构仅一次RAM下载、落盘归档0；AMD221468960B／SHAc752813b26cf607a7e6a7a347596c9c4a1ec58151cfc3ac3f0690d5de7ad45fa，ARM220496212B／SHA8dcdf32fced59871343b6341bf118b95249272fed164915e0101354d2a50eeee，completionSHAf72d00c98be1c24848c0bc33689b86de4d6dfe64db91049187646957d689a5ac。精确候选Debian AMD46791876982／143156084424已完整成功，ARM46791882717／143156102612仍运行；完整事务不以先前来源代替。

同提交内核46783599241的AMD完整启动及回滚成功，ARM143127830684越过原copy_modules后，在save_before:1922原current_request拒绝，随后原command以HARDENING_KERNEL_STEP_TIMEOUT拒绝。完整65929B／SHA36945b66d3ff3cbdc271f087f4002bd827d64f5721a4464d4942f1ce87b0feb1仅一次私有保存。新的FD路径链候选只在logs/security-resume-20261202-r3/copy-chain-candidate/，65534B／SHAfb96dbeead68efe20e2edeb2e8c4fb168b50d9de120013649f4cedbbad88d65b；未修改产品或运行新内核，必须先做真实比较及完整身份／内容反控，原59秒及两个模块大小上限保持。

S11 R29 scope4cc4a5d010e74719b506e61442de9003真实完成第32次启动；原prefix、verifier、isolate及原7份备份只读认证均成功，原整库导入／完整性／资金认证及原preview已越过。根恢复入口随后以固定消息“release symlink escapes the sealed tree”退出，尚未运行数据库置换脚本；不能将其记为还原成功。QEMU12820／creation134406476668707702已正常关机、自然exit0、无forced、端口释放；新停止盘8706916352B／SHA6e5a7004b608f30289db4a205e23f0eaedd945b9265fda82de6413028d0e1946，原NTFS FileID／key／seed保持。原actor0／logDrain空／根主失败和窗口均保留；接续入口logs/security-b1-recovery-20261202-r29/，没有第33次启动。

停止盘只读取证已定位根因：已封存发行目录的.env是root:root／单链接符号链接，绝对指向/opt/incudal/.env；该固定目标是root:incudal(989)、0640、2530B、单链接普通文件，/、/opt、/opt/incudal均root:root且无组／他人写权限。原完整文件及链接清单比较通过后，通用“所有链接目标必须位于发行目录内”规则误拒绝该共享配置链接。没有读取环境内容或更改原seal。原生读出summarySHAa9dc56faf9fbb271c931002a0184aeabde7f59e5f1456579cc342b961bfab826，worker61B／SHAd077968f06e981db0bb924e5af94b68652d3255ee9a6763c76a7b878190fc1c0。

当前源码只给完整封存清单比较之后的该.env链接增加精确检查：仅原子releases内的.env→固定/opt/incudal/.env，源链接root:root／单链接，目标非链接普通文件root:incudal／0600或0640／单链接／非空不超过1MiB，全体绝对父目录root:root／非链接／无组或他人写权限；其他外部链接继续拒绝，不跳过全SHA或链接清单。新守卫已注册并加入CI的真实root运行。最终helperSHA5ab311eb30e4eff76c6f1fd96939f73bc7315fce9b695a5c10c517d7be4dcf23／testSHAca66888eef9bdd90fd67c6fb2f6ea9d5e9909061e3e6571aec515eaa17c6b27e，原pin B16方法4.283574秒零skip、八组保护一致且精确清理；Windows1方法通过／15原生专用skip。server类型、平台备份／安全修复守卫、Bash语法与236项清单均通过；本机system-update守卫仍在101项环境子例之后运行，未记整体通过。完整新候选安装及原完整同版恢复须随后实际验收；未对原B1磁盘、旧worker、生产作现场补丁或重新seal。

本轮诊断工具错误保留：Windows文本写入把reader的记录文本SHA与实际字节SHA变成不同值，已以可逆换行转换核验并新增实际绑定（原已消费reader字节未改）；后续生成均以二进制保存及实际SHA绑定。一处构造脚本运算优先级及一处PowerShell嵌套引号错误在生成阶段拒绝，已改为明确脚本生成，未启动额外VM或改变产品输入。原20项仍17项源码及对应验证，S11／E03／E04未闭环；原72h失败、两个OCIWorker保护目录及客户／资金／身份边界保持。

2026-12-02最新接续：原3d93cc44efdd265d92d00fcfdfe519c5b3793aab的源码CI46765059839已30／30成功，具名预览46765177058已17必需成功／Release预期跳过，SSH46765060015成功。内核46765169485的AMD成功、ARM固定job143063849900在save_before→copy_modules:785请求过期；Debian ARM46765184009固定job143063902084为ORIGINAL_BACKEND_START_NOT_READY_ASACTIVATING_PID0_Q43_MS20003_SH0。完整失败日志各仅一次私有保存；不能用前一来源的成功替代下一来源实机。

本批五个源码／守卫文件已冻结：原kernel131056B／SHAa6e46eeec93c11f7868fea4873118983178cd393d41811e592d0e32d51f82df8保持；paired65484B／SHA5b79a78bce6d3d5deb093f6f12b714193227b4f45c7f07ab8cd17961e0c2f48a仅缓存目录句柄，逐文件完整SHA、O_NOFOLLOW、前后文件及目录身份仍核验，最多256目录，扫描manifest前关闭缓存，调用结束恢复原函数及关闭句柄，低FD／非Linux回原实现。原函数仅kernel_prefix_bind、kernel_fd_manifest的AST改变。317注册内核守卫通过（125原Windows skip），原pin B的28方法22.629660秒零skip、八组保护一致并精确清理；证据logs/security-resume-20261201-r1/copy-descriptor-native-20261202/copy-native-completion.json。E03只在安装后且原策略采集前给测试单位runtime-lab.service增加After=incudal-backend.service并daemon-reload；不改原后端或20秒产品观察。154 lab通过（9原Windows skip），新15架构守卫自然0，server类型／安全修复守卫／build通过；完整同提交双架构内核与Debian事务待。

S11 R28 scope05f293ee1247425baccbff2a803a0bf2已失败并正常停止，累计31次真实启动；QEMU15320／creation134406401534150206自然exit0、无forced、23116／23117端口释放。停止盘8551333888B／SHA3e446b729a719e3a0f4f6b72595633b9155c1c320e96f171cefd5c181451d24f，原NTFS FileID及key／seed保持。失败在prefix的B1_ORIGINAL_UNIT_NOT_RUNNING_DURING_HEALTH，尚未进入verifier、isolate或备份读取／还原。停止盘journal的102条原后端日志只读取证确认先active但HTTP不可用，Prisma P2028及pg-pool checkout超时，约118秒后原Node exit1并进入systemd自然重启；连接池占满的实时等待链仍未取得，不宣称根因已修。

R29准备已越过上一轮private_identity阻断：只加强新journal摘要614B的DACL，字节SHA45780816de3e32c0bed1d855edabca58248c1e0daa404df2773b4c75a3d386e8、NTFS文件身份／owner／创建及写入时间保持，原日志／凭据仍按严格私有身份验证。原31记录、R28失败及停止盘元数据在8.296秒内核验成功，无新VM、整盘重hash或3116读取；输入SHA90b2419e3ccb318f25b323e554c1af83b13dcd793fe8524a0f7de7fa91c92d20、预算SHA80ae5f47736fb61b49d62aadb798d8d0d13754938304dc32757d953d4a99c2ba、原生metadataSHA02cb1a4dc33bd7a825775489e9eb1519f11546cb30e9a72aa999a0b47396cf1b。新作用域／来源与停止守卫仍须完成后才允许一次新启动，累计上限32，旧窗口和原72h失败保持。

本轮继续联网取得PostgreSQL18监控、node-postgres Pool及Prisma ORM7连接池官方说明，实际读取分别854／196／1213ms、URL／完整字节／SHA保存在logs/security-resume-20261202-r3/internet-pool/sources.json。等待池中连接归还不等于数据库断线；后续以只读pg_stat_activity／wait_event及实际池状态定位，不据此扩大池容量或产品预算。原20项仍17项源码及对应验证、S11／E03／E04未闭环；两个OCIWorker保护目录、生产客户与资金边界保持，未新生产部署或正式发行。

以下段落保留历史检查点；旧“在途／尚未启动”不代表当前状态。

2026-12-02现场接续已纠正旧“在途／尚未启动”记录：855c75ef的源码CI46750684457已30／30成功，完整预览46750995865已17必需成功／Release跳过。内核46750989733的AMD143013765916完整实启及两类回滚成功；ARM143013766571在pre-rollback的restore_module_tree之后、原rollback第2317行以HARDENING_REQUEST_EXPIRED拒绝，35096B完整日志／SHA51fed8483d9d7837fd7f5b9519c139fef231a1e0f4ef614505c4a773492d5a81保留。精确5b候选Debian AMD46748677435成功、ARM46748684410在database阶段ORIGINAL_BACKEND_START_NOT_READY失败，30250B／SHAc4fed621f0da2340d1003daef448ab57c4a1abcd61cdf8326ccaf16151f060c5保留。

当前实质批次保留原kernel131056B／a6e46eee…不改；paired65491B／SHA3de7cbae4eed89b7783852755107f96e18902199e23bb44f9a664b1053db9f31仅在完整原备份和当前模块目录全SHA／权限／身份均等于原baseline、根目录0755时跳过重复逐文件回读，仍fsync目录；不等或异常继续原恢复／拒绝。为保持原64KiB上限，只压缩原FD函数缩进，完整读取与256目录回退不变。303注册内核守卫自然0／114原Windows skip，原pin B的8个真实Linux/root文件控制4.782561秒自然0／零skip，八组系统保护相同并精确清理。新增后端启动诊断只在绑定原函数的拒绝帧导出固定ActiveState／PID／查询数／耗时／shared标记；4专项及149完整lab自然0（5原Windows skip），server类型、安全修复守卫和server build自然0。完整同提交ARM内核和Debian事务仍待，不放行生产自动许可。

S11 R27 scope b1183983d92840939260392acaf50996实际已在06:32正常停止，累计30次真实启动；PID14116／creation134406370317745271，QEMU自然0、无forced、原端口已释放。新停止盘8548712448B／SHA2b8581fa125ddaab776289888a34161437d0c546384147c73a9db782ada3e18e，原NTFS FileID／key／seed保持。新实际restore Caller和隔离已通过，原七份上传材料完整校验且未再上传备份；解密、原整库导入、完整性及资金校验已越过。停止盘只读取证6.555017秒／2687736B定位真正首因：演练工具第432行的OSS占位accessKeyId含连字符，原normalizeConfig正确以OSS_CREDENTIAL_INVALID拒绝；尚未调用原preview／restore worker。原R27失败、作用域输入、正常停止和原R26强制停止分别保留，不能再用R27入口启动。私有报告SHAa2b2fd603d18a801161963dc32f2ca3a322cbed5308402b871b1fb530f28fb85；入口logs/security-b1-recovery-20261202-r27/。读取器先拒绝已存在目标目录，后拒绝由原演练程序setgid产生的incudal组诊断文件；新具名只读取证严格核root属主、0600及root拥有/etc/group中的唯一incudal GID，原NTFS／QCOW2／ext4读取器未改，无新VM／备份或密钥读取／整盘重hash。

本轮联网已实际保存systemd v257官方service源、Netfilter nftables手册和PostgreSQL18 pg_restore官方说明，URL／原始字节／SHA在logs/security-resume-20261201-r1/internet-research-20261202-r2/sources.json。systemd资料说明simple/exec启动状态不等于应用就绪，仍须核原后端与PG证据；未据此延长原20秒或重启服务。git.netfilter.org返回HTTP200的bot页面，不作为文档证据。原20项仍17项已有源码及对应验证，S11／E03／E04未整体闭环；原72h失败与两个OCIWorker保护目录保持，未正式发行或新生产部署。

2026-12-02当前接续：f3d06242bea8d7a58dd2c5ce42dcd495d393a310已原子推两分支；其源码CI46745649391和完整预览46745714071仍在收尾。内核46745707233双失败各一次私有保存：AMD142994738935为46981B／SHA7223403d759e77695cc6f199b924d1acb08c72ab2d6e5d8bc51a509595a68329，已通过pre-rollback及候选activated，后半程回原内核后在empty_remote／rollback以HOST_BUSY拒绝；原fixture先phase rollback、后host_ready，实际维护门禁未被放宽。ARM142994739663为29587B／SHA829a9901fe874b8148aead495eef9b55c15f3f92ddeb629d6a26748f38e85046，首个官方镜像curl耗尽原300秒，尚未启动guest或进入内核维护；不能把它当FD优化无效或ARM包失败。

本批只改native准备：host_ready用原内核empty_remote只读核全项目实例和任务，忙时沿原45轮／2秒观察，其他产品错误立即拒绝；post-rollback在实际回滚前后都核就绪，原clock检查和所有产品时限保持。官方curl资料确认连接限制覆盖DNS／TCP／TLS，低速检测覆盖传输；下载增加20秒连接、30秒低速／1024B/s检测，原HTTPS／同一官方镜像、2次重试、300秒总窗口、大小／SHA和QCOW布局保持。原两产品模板完全不改。5个新增控制及注册294方法18.458秒自然0（106原Windows skip），原pin B的GNU Bash -n自然0／未执行脚本；server类型及build沿f3d未改来源复用，新的同提交完整native／CI待。初轮完整守卫准确拦下旧clock文本约束，已保留原if clock_ready语句并在外层增加闲置条件，未放宽原断言。

5b1dd835完整源码CI46739670813已30／30成功，预览46739675005已17必需成功／Release跳过，两包独审完成：各ZIP仅下载一次，321份Git来源／8个ELF／原签名／完整归档、权限及链接均通过，RAM已释放，归档落盘0。AMD221441131B／SHA9364da8d02b7bf0fd55295d5eed9bbb88d2703537a649946d9cc363ea3ca7424；ARM220489262B／SHA87fccd9ebc41125248da0338361504237e30e5d48bf660e6386feea83cb2ddfa；completion2261693749fcaefe4c3943aec40180067b7fb42cb4bd133c8ef1bc7855900530。精确5b可信包的Debian AMD46748677435／ARM46748684410已派发，caller为f3d，controller相关工具及产品来源与5b相同；八阶段终态仍待。入口logs/mastaincus-named-5b1dd835-independent-artifacts/。

S11原R26失败停止已以原NTFS接口实际核验：29份真实启动记录、PID／creation／端口／最新盘身份和元数据、prefix／verifier／隔离／3116已上传／restore失败均绑定。输入a185825ea73b07233de1f30c3983c69b65c6e102bc6e41683083b087e3c5764c、预算ee82e3fad4db3f86d177698963b0d6de8262e8d9ca159083218827999a814cef、私有metadata86d088e60f6ae690507e9a59bf84be710489e8cc5f8af1ff7c2ac3b31ff51031；8.267秒自然0，仅小记录及盘元数据，无盘体重哈希／3116重读／新VM。明确forced=true、正常关机失败，不能继承R25成功状态。R27继续准备实际restore Caller绑定、具名输入／失败目录和原上传材料只读认证；尚未开机。原72h失败和S11／E03／E04未闭环保持。

2026-12-02目录读取优化已完成当前源码及原生文件系统验证：原内核模板131056B／SHAa6e46eeec93c11f7868fea4873118983178cd393d41811e592d0e32d51f82df8保持，paired65523B／SHA0b22132a8bbde19fbfd8c83e282abdddb9654f799fad07e2b36c0c1aba3a074c低于原64KiB。受信paired在Linux持有目录FD，以dir_fd／O_NOFOLLOW读取并对每个文件计算完整SHA，核打开前后身份、最终名字、目录身份及原根路径；不使用DirEntry.stat缓存。最多持有256个目录，达到边界时关闭后回原完整reader；低FD上限和非Linux也回原reader。单文件64MiB／总768MiB／20000项、完整APK验签／MAC数据缓存、原25秒mkinitfs调用及59／55秒通道、最终基线、空生产许可矩阵均保持。

注册内核289方法23.092秒自然0（106项Windows平台skip）；server类型、加固及安全修复守卫、server build自然0。原pin B的6个FD控制已真正执行，8.170秒自然0／零skip：完整清单等价、无FD泄漏、恢复mtime后的内容篡改、替换目录名字、链接／属主／权限／容量以及256目录回退均验过；八组原后端／PG／版本／boot／软件数据库／防火墙／身份保护全部一致，测试目录和来源已精确清理。私有证据SHA b7d212215f34d9073a4ccc7ef9d9e04c279db1e56e64dc936d09f96295c3f98b；入口logs/security-resume-20261201-r1/fd-continuation-20261202/。原完整双架构内核实启／两类回滚仍待本批同提交运行，不能以文件系统控制宣布E04完成。一次直接守卫启动缺DATABASE_URL在断言前失败，已用仓库标准run-tests占位配置自然通过，原失败日志保留。

本次联网实际取得Python os、QEMU、Debian proposed-updates、Alpine mkinitfs官方源码和systemd shutdown资料。Python文档说明scandir状态可能缓存，当前优化仍用真实stat和全SHA；Alpine默认gzip -9说明压缩成本，但没有据此改启动镜像参数或放宽时限。Paramiko官网403后取得官方GitHub channel.py，明确无exit status时返回-1；R26原关机未保存具体exit status，不能据此认定其实际根因。研究来源及原始字节／SHA在logs/security-resume-20261201-r1/internet-followup-20261202-continuation/。

截至2026-12-02 05:07北京时间，5b1dd835源码CI46739670813为29成功／1在途，完整预览46739675005为15成功／双fresh在途，十个旧worker升级均成功；尚未独审5b双包或派发它的完整Debian事务。S11旧调用路径已核：guest-flow仅为isolate绑定shadow Caller，restore仍调用完整未改原guest-caller，因此旧验证器实际被执行；旧acceptance-input及restore-final已存在，后续必须使用具名恢复续接并认证原上传材料，不覆盖失败或重跑R26。三项未闭环、原72h失败及两个OCIWorker保护目录保持。

2026-12-02继续联网核验：Debian官方proposed-updates说明确认稳定更新包先进入待发布队列；Snapshot说明时间请求会取此前最近快照。API精确定位libc6 2.41-12+deb13u4 ARM，first_seen=20260711T202405Z；历史proposed ARM索引26760B／SHA332dd0f23f00dc7149ae35384b9540118d6ea12a97891e8f95e4194e7fc6f2eb由原未改解析器找到同版本／架构，deb2483572B／8784eda966b189c777a384dac5ce009e8fc9b52d006926c5a013e7fa8aa688cc。Git GnuPG2.4.9验证两个InRelease自然0，proposed只用原已信任Debian12／13自动签名主指纹，无新增信任身份；Windows验签不代替Linux整条实证。此前三个性能输入实际为AMD64索引，对ARM参数返回None不能当成ARM旧版不可用。

本批仅补Before历史材料的有限proposed候选及suite独立索引缓存：先查首次出现后一天的历史proposed，再保原稳定hint，共最多2候选；原Before/Expected分界、20秒／12请求、完整gpgv／签名指纹／index与deb SHA、版本／架构／控制脚本及历史日期保持。默认稳定及安全源缓存格式／路径保持；新suite独立cache key和proof，未知suite／串用／篡改拒绝。原解析器、spend闭包和GateFalse不改，不修改APT配置或给Expected开放proposed。product437560B／SHA77d25503fb421ec960a27532af4a66499bf9e8b4a198c62e6c44b74604ba87de；同步native诊断白名单及test-only worker／adapter完整pin。304规划守卫自然0（79原skip）、145 lab自然0（5原skip）、安全修复守卫通过；源绑定错误由原守卫拦下后只同步真实摘要。新同提交CI／候选／ARM完整运行待，不能将查到包或便携验证说成E03完成。研究证据在logs/security-resume-20261201-r1/internet-followup-20261202/。

81dc1c99a892819dfb5f367603be7f9eb0eb4479完整预览46727260037已17必需成功／Release跳过，包尚未独审。内核46727249526 AMD142928528053成功，ARM142928528752失败；完整65632B／SHA1458ca9c847dfe5813e3e93172263af5c877d8f66e1464a611b454a1bad7ed10一次私有保存。缓存已越过原复制及真实安装，新失败在stage_boot的mkinitfs：余16292ms、实16385ms而原调用上限25秒（原记录30秒已按第2062行纠正），按原请求拒绝，未获候选实启通过。Debian cff候选ARM46718306514已failure，完整49802B／SHA3ee7f0e19bd7c10ecd008224bb24a89e4131989911a99db221f2461e18876db8保持；candidate源解析wall18813ms／CPU16895ms、累计23182ms耗尽原20秒，未进入安装。AMD46718294442成功保持。S11／E03／E04未闭环、原72h失败、两个OCIWorker保护目录保持。

本文件保留当前可用结论、未完成项及下一步。原完整版本证据已逐字节保存至 [历史台账](docs/archive/handoffs/HANDOFF-through-2a0309c0.md)，不是删除历史或改写旧发行包。

2026-12-02接续实证：a500源码CI46712164099已30／30成功；内核46712164878的AMD142874311118成功，ARM142874310535失败，固定完整日志66058B／SHAb3dfd439bc8e57f32b10891d41bbd5b21d5e2f6a1e7753b6ad8e41cb442ae0f0一次私有保存。失败仍在pre-rollback准备，末尾installed_packages耗尽原请求；完整包解析被重复执行。新批在配对模块增加只读解析数据MAC缓存：绑定完整APK proof、原编译解析及缓存函数、Python版本、版本／架构及原容量限制；每次仍走调用者的完整APK验签，缓存命中仍核包前后全SHA。缺失／坏key、坏MAC、重复／额外字段、内容／代码／容量变化拒绝或回原完整解析，不重建已有坏证据；新32B key仅认证数据，不替换平台／网关／SSH身份。kernel131056B／a6e46eee…完全不改，paired61058B／a55b1fbc…低于原64KiB，原两inspect／六prepare／55／59秒、最终基线及空许可矩阵保持。7缓存控制和原17来源控制自然0（1新增Linux权限控制待CI），server类型／安全修复守卫／后端构建已自然0；最终注册283守卫19.509秒自然0（101原Windows及新增Linux权限skip），新同提交完整实启仍待。旧baseline夹具mock的kernel_payload被真实绑定拒绝，已只从实际原源码编译该方法供夹具绑定，原13错误和全部旧断言保留，不放宽产品绑定。

cff65979cea4fe441361e4df34b9844f669f35fa完整预览46695630457两包独审已自然0：各ZIP仅下载一次、全部321份Git源、8个ELF、原签名／权限／链接／完整尾块通过，原审计实现仅绑定来源，反向还原字节通过。AMD221445792B／e20c98784c95b22f4e89842ffcfa2b3d9ab7e5373f657c5a2310b2d1ebd2c7f6，ARM220475784B／e351f8813c55f712d109e1ecd14a3621774201a2a3cb50ea64a161f1ac1641aa，completion84375a54…。同该可信候选、a500工具的Debian AMD46718294442／142896399219已成功，ARM46718306514／142896440468仍在执行；不能将ARM在途记成功。未发行／部署。

R26 c7f341ed65a34c2d9d2f2af417b583ee已实际启动一次，累计29次。原盘准备、prefix、完整verifier及真实隔离／完整ACK-DROP证据通过，3116已在门禁后读取并上传。restore失败于原guest-caller第436行仍调用旧security-isolated-backup-acceptance.mjs，以DRILL_NETWORK_REPLY_RULE_INVALID拒绝；R26只上传了新shadow，未覆盖该内层实际调用，原worker未获恢复成功回执。rootPrimary B1_RECOVERY_GUEST_ACTION_NONZERO保留。actor自然0但QEMU17836／creation134406239496318373为exit1，forcedOwnProcessCleanup=true、正常关机验收失败，不能沿R25正常停止材料假称本次成功。最新真实停止盘8537309184B／SHA8ee0aa406201c3c60da1197c3abd7e7977040b6a0f4930786b96337435bb4da4；原FileID／key／seed／prepare保持。下一步先审该失败停止及原恢复输入，再给实际内层调用绑定新验证器并保留已上传原材料和旧失败；不得重跑已消耗R26或覆盖旧acceptance-input。原72h失败、两个OCIWorker保护目录、S11／E03／E04未闭环保持。

2026-12-02 owner指出反复试验像死循环并要求联网查资料。已读QEMU官方system/introduction及devel/multi-thread-tcg、Python shutil快速复制说明，核实际ARM日志使用TCG；GitHub资料中的macOS ARM嵌套限制未套用于Linux。没有改生产计时或验签。cff65979源码CI46695617490终态30／30成功、完整预览46695630457终态17必需成功／Release跳过、SSH46695617331成功；内核46695620274 AMD142814676760成功、ARM142814677287失败，完整36127B／SHA52d82b404e0120c3ef6fc43776b936f419a0d8c78c7eab5509c3ba1ec1bb08ab已一次私有保存。下载及完整规划已越过旧失败；两次原copy_modules都因HARDENING_REQUEST_EXPIRED拒绝，原失败保持。

回查实际产品resumeAutomaticHostKernelMaintenance：原20分钟intent内保留有所有权的准备状态，普通wire过期不消耗安装失败上限；copy_modules会核对并沿已完成目标文件继续。此前native虽然有原六次prepare额度，却人为在第二次过期退出，未完整覆盖产品续接。本批只取消该单次过期限制，仍总共最多六次、每次59秒、仅原owned_preparation_retry认可的同request／plan／身份／boot／私有准备文件；第六次失败原样抛出、未知错误／漂移拒绝、绝不生成完成receipt。7方法含实际六循环耗尽反控及完整276（100原Windows skip）自然0，Bash语法通过，两产品模板字节保持。新同提交完整native仍待，未开放自动许可。

R26只计划检查已自然0：沿R25真实8335785984B／891a1f24…停止盘、原NTFS身份／权限和全部28个started回执，生成c7f341ed65a34c2d9d2f2af417b583ee单次候选，计划SHA92de0c7f…。最初复制模板残留R24 scope号，准确拒绝B1_R26_ORIGINAL_R25_NORMAL_STOP_CHANGED；已仅修当前停止点的scope文字、保留原候选及全部旧R25来源，新计划核验通过。尚未prepare／VM／3116，后续须先完成原对抗控制和实际停止守卫。原72h失败、OCIWorker两个保护目录及S11／E03／E04未完成状态保持，不把联网或交接当闭环。

2026-12-02兼容修正：bd02d951b935e32a892ce8aa1ee5b4bb931b37ec的内核46690894716双失败已各一次私有保存（AMD142797717021：32281B／9ffaaf11…；ARM142797716727：31299B／021bf3e7…）。AMD APK fetch在51ms自然exit1，读550275B、stdout59B，未下载／安装；核官方apk-tools v2.14.10 app_fetch.c确认非递归分支仅按名称／glob匹配，不能沿用add的flavor=version语法，不能改为递归并下载依赖。本批只恢复原名称查询；仍核原policy精确candidate、当前官方源文件，确认main才缩小下载索引；原canonical档名／size／SHA、完整APK验签与payload仍决定实际版本。kernel131056B／a6e46eee…不变，paired58035B／a1ea6b3f7fb7e4c20bbf3aa836114ed1495c880c795c49c83d697fc098bb985a。7来源控制、完整276（100原skip）及paired25（1原skip）自然0；原类型／构建与未改业务证据复用，新同提交完整native待，原失败保留。bd02源码CI与预览继续核终态，不能把本地参数构造测试当真实APK执行通过。

2026-12-02新批次：1c892c968333bbc106f19640ab651edfaca27652已推两分支；源码CI46674322003终态25成功／5失败，五个固定job日志均一次私有保存，全部在Ubuntu依赖下载遇HTTP503，尚未进入对应客机／清理断言。完整预览46674819642终态17必需成功／Release跳过，修后的PG公钥端点已通过原ARM migrated-atomic旧worker升级；尚未独审这批实际双包。内核46674809216的AMD142739618930成功、ARM142739618035失败，31307B／SHAaad02801ce64313847b4401ccb927f409de6ee283f3f5d4917a5ade88cb9a04c一次私有保存。失败在首次来源准备的APK fetch：原10秒截止，实际10155ms／CPU7550ms／读41347266B／写37881674B，剩余请求28990ms；不是本轮备份续接或原59秒过期。原软件SHA测量默认41ms／软件53ms且selected=false，未切换算法。

本批只收紧下载参数：配对模块复核原已验证policy的精确候选与当前官方仓库文件；确认候选来自main时，APK fetch只加载main并固定flavor=version，community合法候选保留原仓库集合并同样固定版本。原全部索引／keyring、policy、模拟、APK验签、完整payload、缓存SHA、最终基线与所有10／8／55／59秒仍保留；不删除原缓存或增加inspect。kernel131056B／SHAa6e46eeec93c11f7868fea4873118983178cd393d41811e592d0e32d51f82df8，仅signed_planning_cache改变，其余119函数AST及原行号全部保持；paired58077B／SHA000b361c870fdb624acf9e4116418b61cc4dbea1a66e1f6772b4eeef2165cce3，仅增加kernel_fetch_args及原bind挂接。两份CI空宿主脚本对原APT调用增加3次重试／20秒连接超时，不改变软件源、包或验签。新7个来源控制、注册276内核守卫（100原Windows skip）、配对25（1原skip）、诊断34、类型／加固／安全守卫及server build均自然0；新同提交Linux／完整native仍待，许可矩阵仍空。

本次错误与纠正：初试native下载只读重试候选虽7纯控制通过，但完整paired source_only路径会用尽原两inspect，已逐块撤回并归档两文件，未提交／未增加调用。新控制先拦下不存在的repository_sources调用，已改用实际official_repositories字节接口并增加实际方法存在性检查；后因新增一行使原固定诊断锚偏移，6个原控制拒绝，已只合并本次新增语句保持其余函数全部行号，34诊断及完整276复验通过。B新只读r3采集50.448517秒自然0，2393206B／SHA8eb1660d…、两catalog前／dump／后同4711；原1162行、当前1139历史新增、原认证、SQL3a与完整catalog投影核对通过，3761仍真实failed，未生成accepted checkpoint、未启动B1或读取3116。原72h失败、两个OCIWorker保护目录和S11／E03／E04未完成状态保持。

2026-12-01本次接续先核实际状态：owner截图中的本地文件读取停留半小时；22:40本机未发现仍运行的项目测试或对应读取进程，新本地读取自然约1–3秒返回。此前模型/API延迟没有定位证据，不能排除API站，也不能把界面旧“正在运行”当实际进程。纠正措施是短步骤核进程、自然退出和固定job终态，持续报告实际结果，不能以整理交接结束原安全工作。

最新4d9fd82ddc954ad5aed5854eb2b942ff7ed00b1f已在main及工作分支；源码CI46661918320成功。内核46661926736的AMD142693533471成功、ARM142693533889失败，完整36897B／SHA34344eea804954db28640b78309de2cd9eebb7afb270d272afb424769ecb2606一次私有保存；原HARDENING_REQUEST_EXPIRED保留，未出现owned resume。原native助手误调用产品不存在的optional_journal，被其异常拒绝分支吞掉；旧mock人为提供该方法使本地漏检。本批改用现有journal_present／read／strict_json／validate_journal，新增实际产品方法存在性检查，原一次续接、六调用、身份／plan／boot／私有文件和终态journal限制不变。269内核及注册计划守卫自然0（100原Windows平台skip），两产品模板131066B／04de90ed…和56235B／2e608fd6…保持；新同提交完整native仍待。

f0f0fb792e9ea7d39946ba1173ae04714ace94ec源码CI46657090732成功；SSH46657090501九job成功；完整预览46657102958为16成功／ARM migrated-atomic legacy142683446073失败／Release预期跳过。固定失败日志26552B／SHAf4287fb8…保持，准确阶段old-worker-upgrade，PostgreSQL软件源签名身份校验失败伴随curl HTTP502；不是首装或模型API失败。本批只将PG公钥下载改用官方APT端点，实际4812B文件SHA仍0144068502a1eddd2a0280ede10ef607d1ec592ce819940991203941564e8e76，HTTPS／60秒／原pin／错误拒绝和客户端不动服务保持。原PG密钥与客户端完整守卫块f6583c9a…及安全修复守卫自然0，两sh语法和diff检查通过。入口logs/security-resume-20261201-r1/reader-pgdg-final/。3116未读取或恢复、原72h失败及两个OCIWorker保护目录保持，S11／E03／E04未闭环。

本轮额外启动的Windows完整更新守卫在未改动的193个Bash/dotenv配置控制中耗时过长；没有断言失败结果，却拖延实机派发。已按原进程／创建时间核对，只停止本任务Node14884及其已核后代（共8个进程），外层自然收口-1；记录为cancelled而非通过，部分日志及进程清单保持。以后PG端点或native助手小改只跑实际受影响专项，完整原守卫由同提交Linux CI执行，不重复跑未变环境矩阵或等待其收尾取代原恢复目标。未停止B/QEMU或其它项目进程。

2026-12-01原生SSH修复f0f0fb792e9ea7d39946ba1173ae04714ace94ec已推两分支；SSH46657090501终态9／9成功，含3.22 AMD142676362091／ARM142676362426，其他五branch原密码／持续SSH/SFTP与维护两个job全过。源码CI46657090732、具名预览46657102958继续核终态；未部署／正式发行。

本批E04仅修native测试入口：实际主控resumeAutomaticHostKernelMaintenance在原身份、空宿主、当前许可及20分钟intent内保留失败并排队续接；root已拥有preparation.json时会沿原缓存和文件检查继续备份。此前native在第一次59秒过期后直接退出，未验这条原路径。本批只在精确ValueError/HARDENING_REQUEST_EXPIRED、原私有prepared-artifacts文件完整校验、同request／plan／身份／boot、无匹配活动journal（或同身份不同request的已终态旧journal）下，允许原六次prepare调用内最多一次续接；第二次过期、未知错误、缺证据／读取失败／漂移仍原样退出。未生成完成receipt、不更改两产品模板、空许可矩阵、59秒／55秒通道及原scope预算，原失败单独打印保留。

新增6方法含循环实执行的二次失败反控全部通过，注册内核计划／协议及268方法自然0（100原Windows平台skip）；全部旧测试class AST、两产品模板字节保持，Bash语法通过。新同提交完整native仍待，不能将测试续接候选当ARM全流程成功。B原成功3572／1162的实际文件已重新定位并核SHA：仓库外原PG私有目录的e03b1-after-1-stdout.bin／e03b1-after-root-result.json，4ace2e12…／847088f4…保持；误猜r30-checkpoint文件时精确SHA检查拒绝，未接受旧中间结果。原3116仍未读，原72h失败不重置。

2026-12-01 SSH连带更新根因已实证：762489f40dc8b0f5df47ce1fe596466e548077eb的源码CI46651048917已30／30成功；SSH46651049178两3.22 job的安全诊断均指向patch中新添klogd的passwd／shadow／group记录，其他原账户未报告变化，原保护准确拒绝。两日志19815／20014B、SHA79a64988…／11730ae2…各一次私有保存。已核官方apk-tools v2.14.10：add的UPGRADE标志继承到依赖，指定名称的upgrade不继承且不升级整个world。本批保原同系列SSH约束，用不带UPGRADE的add对齐这些约束，再只upgrade原已选择SSH包；两调用共同置于原60秒timeout内，原85／90秒通道、签名、仓库、账户／密钥／有效配置、映射与reload核验不改。不改busybox、klogd账户或现有失败记录，也不加账户变化豁免。

新增六个真实Bash/子sh故障控制已通过：精确两组argv、add失败阻断第二步、upgrade原非零保留、空集合／非SSH包／非法版本在APK前拒绝；SSH完整守卫、加固通道守卫及server类型自然0。模板SHA d5093fec7518a9aa7b5661a9a4b58687cf693455b09fbbe497cf721b157bdea9。新同提交3.22双架构和其他五branch的原生SSH/SFTP仍待，不把本地控制当客户实机通过。

762完整预览46651186807最新15成功／ARM fresh失败／AMD fresh后续仍在途，ARM准确失败继续取证。内核46651177975中AMD成功，ARM仍失败；日志36897B／SHA986a79c5a6d5fc05daa87c8375068599a8a9a5b7ad4d30ccbc1891800f32d40b一次私有保存。本次prepare初读重用已生效，payload前剩45437ms（上轮37551ms），真实失败已推进到copy_modules第785行，原HARDENING_REQUEST_EXPIRED保持。继续检查原已拥有preparation.json的中断续接，不增加59秒或伪造完成。3116与原72h失败、两个OCIWorker保护目录保持。

2026-12-01本次接续已核到0c4036f37347ce5dba9bf58283116cffd2efd552：源码CI46642634456终态30／30成功；完整预览46642636163终态15成功／双fresh失败／Release预期跳过，十个原旧worker升级场景全部成功。f413的四失败日志各一次私有保存，两个fresh都在adapter.setup第126行拒绝旧WORKER_SHA256；实际worker已为2c8debd0…而adapter仍绑定ffce15af…。本批仅把该绑定更新至实际完整SHA，并在注册lab增加绑定检查与篡改反控。f413的两个旧升级分别停在legacy-install和old-worker-upgrade，准确根因仍待；最新0c对应场景的成功与旧失败分列，不重跑旧入口。

本次具名内核实机46644967259严格绑定同0c：AMD固定job142633684028成功完成原启动和两类回滚；ARM固定job142633683664失败，完整日志36889B／SHAfb5082545d23900a8cadb687746e3bd5af0f6047ea412e66d69c0e749aa7763f已一次私有保存。ARM完整inspect实际通过，随后prepare的source_transaction完整payload15809ms、两simulate3372／3420ms后，在save_before第1912行由current_request拒绝HARDENING_REQUEST_EXPIRED。本批只让受信paired初次基线数据重用覆盖带合法expectedPlanHash的新prepare；同boot、新nonce、原来源与缓存身份／SHA要求继续，末尾完整基线重读、planHash比较、备份、原APK写入／回滚与55／59／60秒保持。原kernel131066B／04de90ed…完全不改；paired56235B／SHA2e608fd69e51f048e77819fa8803ad28a9c93986c17a086c81218d1d0bae1ff1，新同提交实机仍待，不提前开放自动许可。

另核0c的Alpine SSH工作流46642634603：3.22双架构在原账户文件比较拒绝，passwd／shadow／group内容变化已由脱敏diff确认，但变化主体与根因未确认；原r10／r11三包控制脚本和依赖只读取证未见相应差异，本机TLS下载不当作独立APK验签。本批仅增加一次性容器的阶段／账户名／字段编号诊断，绝不输出账户行或密码hash，也不放宽产品保护。诊断守卫第一次未给纯函数注入assert，ReferenceError；已补显式依赖并通过原完整SSH守卫与秘密不输出控制，原失败保留。

本批Windows注册lab145自然0（5原平台skip）、自动入口29、内核262自然0（100原Linux专用skip）、paired25自然0（1原skip）、注册内核计划／协议、安全修复、SSH及完整更新守卫均自然0；完整更新守卫实际193个Bash配置控制通过，server类型与server构建均自然0。新同来源Linux／签名候选／完整native按实际回执续记。入口logs/security-resume-20261201-r1/。本次截图中的读取命令自然返回、未发现对应活动读取进程；截图前的API／模型延迟尚无定位证据。原3116仍未读取或恢复、原72h失败及两个OCIWorker保护目录保持，不把此次接手或本地绿算三项闭环。

2026-12-01 E04第二次完整规划精修：kernel131066B／04de90ed…完全不改；paired55967B／b7d5449004ffe046a222e55b1e74948b0cc851a35edba551067db69704fb60b3。新受信paired绑定仅在原source_transaction初次baseline赋值之前、普通inspect／新nonce／相同boot身份及未过期完整来源下，读取原来源已认证基线的私有SHA数据；原末尾boot_baseline完整重读／比较及全部planHash定义保留。回滚重激活、prepare、其它调用、旧nonce／失联来源／缺文件回原完整检查，篡改文件原样拒绝。基线独立数据文件沿原MAX_JOURNAL_BYTES32MiB，来源索引仍64KiB、两模块128／64KiB、55／59／60秒及最多两inspect不变；原43 paired函数AST保持，不改原内核执行函数。

本批261内核控制自然0（100原Windows专用skip）、25 paired自然0（1原skip）、maintenance能力8、server-plan、安全加固、类型与server build自然0。额外误跑Windows全gateway40方法13错误、recovery-route11方法1错误均因原POSIX O_DIRECTORY／O_NOFOLLOW及回收夹具不适用于Windows，未修改产品文件检查来让它们通过；首次加固守卫未提供测试DATABASE_URL而拒绝，补原不可连接专用测试URL后通过。本批同提交Linux CI／完整native仍待，不能将便携通过算完整网关或内核实机。冻结logs/e04-baseline-reuse-20261201-r1/SOURCE_FREEZE.json。E03缓存批次f4134946已推两分支，源码CI46639279664／具名预览46639281179在途，旧72h失败及3116未读保持。

2026-12-01 E03新批次：product435450B／SHA3d7d681a2034623c86946ae8b09c7f71cfe4ed8b6a4be25981fc65ea0226994e。原完整解析器、spend的12请求／20秒及207个其它原函数／全部非函数AST不改；只接入已认证索引解析结果的私有MAC数据缓存。MAC绑定完整压缩索引SHA、原包／版本／架构／archive／snapshot及当前已加载原解析器与缓存函数代码指纹；重用前仍走原keyring／InRelease签名指纹和完整索引SHA，之后核私有32B数据MAC key及精确memo结构、权限和MAC。该key仅保护源数据缓存，不替换平台／WG／SSH／发行身份，不赋予Expected或维护权限。未知／坏key、MAC、字段、上下文与文件拒绝且不重建标绿，memo容量或尺寸超过缓存上限仍走原完整解析。原晚解析耗尽预算的请求继续拒绝，缓存其已完成数据供下一独立准备复核。

新一次性native源准备仅在新增有效MAC memo后最多3次，各次保留原预算并重核原boot、后端／PG进程、代码、配置、包基线、完整性、健康和资金；旧无进展／坏证据／新journal／漂移／第三次失败原样拒绝。故障前增加原boot后端启动完成及PG无共享只读资格，最多20秒／128读，无服务动作；真实启动失败、共享、漂移、回退时钟、晚成功及原query错误均拒绝。原故障SIGKILL8秒、确认20秒、恢复步骤和八阶段／原PG启动20秒保持。300 planner自然0（79原平台skip，含新增2个真实Linux文件控制待CI）、142完整lab自然0（5原skip），末次新进展／资格／vendor15控制自然0；server类型、安全修复、平台备份及中断守卫自然0。源码冻结logs/e03-authenticated-lookup-20261201-r1/SOURCE_FREEZE.json；新同来源CI／签名候选／ARM实际续接尚待，E03未完成。

6601cf6c的源码CI46626707336已30／30成功、完整预览46626708631已17必需成功／Release跳过。完整内核46634699018同SHA：AMD固定job142598021757已成功完成原启动及两类回滚，ARM142598021241在第二次完整规划末尾HARDENING_REQUEST_EXPIRED失败；payload完整解析17803ms／CPU17797ms，进入前剩35535ms、解析后余17731ms，末两simulate与全核耗尽原59秒。完整日志36612B／SHA9e50e15cb18d228783e84f3505db26195c908b6f093662cf0f94dfee7da5f81c已一次私有保存；不能说ARM或实际55秒网关通过。E04原模板131066B／paired53152B、空许可矩阵保持，继续保留末核并优化重复基线取证。

2026-12-01后续修正E04原生输入：一次性guest仍硬编码6.18.65-r0，但两架构官方v3.24/main当前候选均为6.18.66-r0；TLS读取索引SHA分别1299124e…／a0bd553a…，本机未验APK签名，记录仅用于选择测试输入，实际安装仍必须经过原APK签名／全内容及维护门禁。固定候选更新至66，原58启动／客户身份／磁盘与两类回滚保持；Native plan unavailable另保存实际status、reason、sourceStep和实际／预期候选的有限字段，不输出身份／路径／传输内容，诊断失败仍保原拒绝。257内核控制自然0（100原Windows专用skip）、两sh语法与diff检查通过；两生产模板及131066B／53152B上限字节不改，新同提交完整native待。

E03诊断已保存并推送fdc1989a3e1c2a206f145f343d8e2d57098777a2，源码CI46622667361在途；同原已验签a092候选的AMD46622760020已failure、ARM46622768782在途。AMD这轮已真实通过candidate／installed／reboot，在FAULT_CONFIGURATION_BEFORE以SYSTEM_SECURITY_DATABASE_SHARED_OR_REPLICATED_L4029拒绝，尚未本轮故障注入／backend drain，不与旧a092停止回执失败混合；新日志29740B／SHA007163881a20d4f0096bbf633b0ff2f5eacd7b62d736cb247570c1eb1394c167一次私有保存，安全摘要DEBIAN_FDC_AMD64_FAILURE.json。当前从原PG及后端启动顺序继续定位，本轮旧失败均保持。3116仍未读或恢复。

2026-12-01最新接续：E04受信来源准备批次已保存并原子推送main及工作分支，提交d098efbab68f43780d7e69489e321351fb20edcd；源码CI46615062065已终态30／30成功。完整内核46620951609同SHA，AMD固定job142550240568已failure／HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE，ARM尚在途，不能用旧AMD成功代替本轮结果。AMD完整日志一次私有保存34956B／SHA764439a92e01e2d493f97b9937e48696516d175de417c56da8943142be41a4fd，安全摘要logs/e04-source-prefix-20261201-r1/D098_KERNEL_FAILURE.json，真实plan拒绝原因继续定位。

本次预览误用8位名v1.8.14-test.d098efba（46615063515），现有可信候选收尾仅匹配7位名，因此该分支实际被跳过；ARM rollback／legacy固定job142537023655在旧worker真实回滚成功后因后端启动修正执行证据断言失败。原失败与27463B完整私有日志保持，不将命名问题直接当全部实机失败根因。正确7位同提交预览46621211218／v1.8.14-test.d098efb已派发，必需任务终态尚待；8位预览不作为完整可信候选，不发行／部署。以后先核实际SHA及入口精确版本格式再派发。

E03诊断批次仅观测已认证原函数：网络／gpgv／索引解析各自wall与CPU毫秒，后端失败只发布有界ExecMainCode／Status与固定原生加载／数据库连接原因标签；原完整journal仅root私有一次性guest保存。原八阶段与runtime AST、spend的12请求／20秒、原签名／来源／包校验及GateFalse不变，不新增产品调用或重试。132控制自然0（5原平台skip），最后来源诊断调整另跑31相关控制自然0，仓库来源与security-repair守卫自然0。本机三份完整索引对照的两种解析草案均未改善，未改product b466c6f7…；新实机诊断待原已验签a092候选及本批脚本。S11／E03／E04仍未闭环，3116未读、原72h失败及两个OCIWorker保护目录保持。

2026-12-01 owner要求“看交接本和代码情况，接着做”，已恢复原20项安全整改及S11／E03／E04验收。Gemini保存起点为1f553a7361d78f9c9a9fb4110154e2dd0e892726；三个备份隔离测试修复的源码CI46394939246已30／30成功，独立NS46394942485的AMD64／ARM64通过，完整内核任务预期跳过。本轮接续阶段按下列实际冻结和CI回执继续保存，未新发行或部署；原72小时终点2026-11-30T09:05:07.355Z已过且未完成，不能重置或宣布通过。下文11月30日“停止新增”与327源码状态是转交时历史快照，由本条恢复授权和最新证据取代。

最新已核完整候选为a0925fd8235db04c9fd46759b871f34425016828：源码CI46551027043已30／30成功，完整预览46551028918已17必需成功／Release预期跳过。两包独立RAM审计均自然0，各只下载一次；原签名／全归档／权限链接／321份完整Git来源／8个ELF全核，AMD221420701B／SHA382a250e361b77b1e199430c86224a4dd04542ba87219aa791a00d1e1ecca209，ARM220472406B／SHAefb37fbeb70a91012ee8b38c85b27e382d602f643c7777d18c8c7b5f6e161840。completion1bcb2aae…及双报告独立二次复核成功。第一次late binder误用旧模板摘要被拒绝，已从冻结BINDING_REVIEW核新模板并只绑定三实际摘要，反向字节完全还原，原拒绝保持；未重下包或改验签。错误名称预览46546789345最终cancelled，强制取消查询仅返回已完成409，未改变终态。完整Debian ARM46604152507和AMD46604159486均已终态failure，固定job完整日志各一次私有保存。ARM仍在原spend以REQ6／ELMS27100拒绝；AMD实际BACKEND_DRAIN_UNCONFIRMED，PID0／inactive／Result exit-code／stop issued，不能当成功停止。索引续接未解决本次ARM首调用，AMD具体服务退出原因待取证；原成功与这次失败分别保留。安全摘要logs/e04-source-prefix-20261201-r1/DEBIAN_A092_FAILURES.json。

本批E04实现两次受信inspect的来源续接：kernel131066B／SHA04de90edbc8ee2ad4dbd3b3ad2d06f873d30cc9973afb1e750beb32398ff339b；既有paired host-security53152B／SHA6a26e3cbef9d3b15bd8907145c3e9fdf9505a6da067e74a9ec47fc900ee85a4c。128KiB／64KiB原模块上限、1672／2104锚、55／59／60秒、签名与空许可矩阵保持；新三辅助函数只加在既有签名模块，43个旧shared函数及118个旧kernel函数AST保持。首次只认证原索引／canonical／native来源并私有保存300秒数据证据，零交易planHash／包／boot写；下一新请求全核身份、上下文、包与boot基线、原cache全SHA及三次checked-copy，完整payload／两simulate／最终全核及原planHash保持。源请求ID不续期为完整规划，过期或漂移拒绝／重新走来源准备；后端最多两次，每次重新读当前宿主并原授权，held／权限撤销／boot变化／坏回执阻断第二次。旧prepare无来源证据仍走原完整规划，旧原生回滚路径保持。

本地253内核方法自然0（153执行／100原Linux专用skip）、paired25（1原skip）、网关10、server-plan／安全修复／加固／类型及server build均自然0；真实本机独立PG内核流程含两次新请求、持久来源状态、撤销与两调用上限已自然0，专用PG正常停止。首次PG目录无继承导致initdb权限拒绝；仅新测试目录设置当前用户／SYSTEM私有继承。第二次pg_ctl子进程继承PIPE使communicate超时后仍等EOF，已针对该专用datadir正常stop0，改文件输出并沿已成功初始化的原数据续接，最终全部通过。原生新增检查若错插测试方法曾NameError，已恢复旧循环归属，原断言保留。初版超过128KiB被守卫拒绝，已移入既有paired模块而不增限制。本批新Linux双架构完整启动／回滚／55秒实际通道仍待同提交，E04未闭环。入口logs/e04-source-prefix-20261201-r1/，真实SQL／完整服务日志仅仓库外私有目录保存。

E03 Before索引续接已保存推送 f56e91296842b3c9e4b856c927dcde39e2129d07。源码CI46546788254的固定root job142299523811失败已完整私有保存87102B／SHA7cc48653d45ba4579811a28f34d339e457f37ce09092fad92f91f5e0afa43341：唯一失败为新增原生残留文件测试期待SOURCE_REJECTED，实际原bounded文件守卫先以SYSTEM_SECURITY_RUNTIME_PAYLOAD_UNCONFIRMED拒绝超过期待大小的文件，产品行为正确。仅该方法拆成相同尺寸冲突／超长残留两种输入并各核原准确拒绝码及原字节不覆盖，product b466c6f7…和所有其他方法保持；9项便携/原生入口本地自然0（6执行／3原生Windows skip），新Linux终态待。安全摘要：logs/security-ci-f56e912-20261201-r1/ROOT_FAILURE.json。

执行错误保留：第一次f56预览46546789345误填了不对应HEAD的名称v1.8.14-test.7fd9853，已请求取消，最后观测仍在结束任务；不得作为候选来源。改为提交后实际读取完整Git HEAD再派发，有效预览46548117964固定名v1.8.14-test.f56e912，仍在途。以后不猜提交短号、不手填占位SHA；取消请求与实际cancelled终态分开核。此次没有创建Git tag／Release或操作生产。

最近已核完整阶段为 d12959f0536695a7d0e0dd8594de22a80847277d：[源码CI46539458981](https://github.com/masta-lee/mastaincus/actions/runs/46539458981)已30／30成功；[具名完整预览46539520432](https://github.com/masta-lee/mastaincus/actions/runs/46539520432)17项必需成功／Release预期跳过，双fresh及10旧worker升级均通过。两架构完整fresh日志已一次私有保存并核原job／headSha，均实际报告fullActivation、幂等、自然timer与重复、两份核验dump、配置身份资金保持、恢复hold／坏回执零launch、共享PG零重启。sourceGate仍False，只翻测试编译常量，nativePackageUpdates仍False；这证明运行库自动激活路线，不代表自动包升级或生产已生效。安全摘要：logs/e03-before-index-resume-20261201-r1/D129_NATIVE_PREVIEW.json。

本批E03新增已认证Before索引续接：product429373B／SHAb466c6f72b4fee340fb3b4214aa7633c33d35b920d92e1fad3f0fef277addf54。仅原authenticated_before_snapshot接线及新authenticated_before_index，206个其它原顶层函数、所有非函数AST、原12请求／20秒、gpgv／签名指纹／历史日期、包全SHA／版本架构／控制脚本、原complete包proof及GateFalse保持。完整签名与索引SHA通过后才在root私有目录保存固定archive／snapshot／架构索引证据；每次重用仍重新验原keyring、InRelease与全索引SHA，proof最后发布，缺失／冲突／篡改／链接／属主权限／未知文件／超时仍拒绝，不赋予Expected或安装权限。旧9e记录保留，新worker／adapter完整pin已同步；lab只增加该已审完整sourceSHA，原spend闭包不改。

本批本地planner287方法自然0（210执行／77原平台或新增Linux专用skip），controller lab122自然0（5原平台skip）、28自动控制、server类型、安全修复、平台备份及中断守卫均自然0；新增3个真实Linux/root文件控制将由既有sudo全量CI执行。首次便携测试误用Windows短路径别名，严格目录检查正确拒绝，已让夹具先resolve真实路径，产品检查不放宽。新同提交源码CI、签名候选与ARM完整事务待实际终态；不能把索引续接实现或本地通过当原ARM超时已修复。

B当前只读取证r2已自然0／42.055822秒，原reader及远端collector字节不变；2份数据库完整catalog及2273074B输出私有保存，前／dump／后三个序列同为4349，未写DB／服务、未建accepted checkpoint、未启动VM或读取3116。r1在本机把超过1MiB的结果一次交给原NTFS WriteFile块守卫而拒绝；r2按原1MiB分块且核最终长度／私有身份，4MiB输出／3读／300秒不变，3个写入控制通过。4349超过旧3572接续上限4084，原72h已过且未完成，旧规则继续拒绝，当前七组保护与历史专项仍待审。入口：logs/security-b-current-capture-20261201-r2/。

48a5d58a942a4d36396394559753519a0d6eb984 已推送 main 和 codex/financial-integrity-audit。同提交[源码 CI 46524305789](https://github.com/masta-lee/mastaincus/actions/runs/46524305789)终态为27成功／3失败（30项）；[完整预览 46524307934](https://github.com/masta-lee/mastaincus/actions/runs/46524307934)为15成功／双fresh失败／Release预期跳过。10个原旧worker升级场景全部成功，包含此前失败的ARM rollback/current，新启动回执验证已有实机证据。源码三失败均为原产品远端写入前的POOL_DISK_OPERATIONS_PENDING；双fresh分别为首次timer尚未生成status.json、共享PG测试错误要求databaseActivation字段不存在。原完整失败日志与固定job来源保存在仓库外，安全摘要入口为logs/security-ci-48a-20261201-r1/及logs/e03-preview-48a-20261201-r1/。

本批仅修测试入口：原prepareEmptyPoolDisk每次全门禁调用，最多原90秒单调期限内等待明确忙状态或false，未知错误／非法结果／时钟回退／晚成功仍拒绝；真正缺少status时通过原完整inventory／persist生成并重新核私有文件，现有失败或观测到的链接／竞态不覆盖；共享PG必须准确留下pending／SYSTEM_SECURITY_DATABASE_UNREVIEWED，同时保原PG PID/start、maps、业务数据与备份receipt.database为None。产品库存脚本9e17814c…及自动许可False保持。当前host-pool守卫、server类型、28个自动入口控制均自然0；本轮完整system-update守卫session91334已自然0，193个真实Bash控制通过。注册controller lab122方法自然0（5个原Windows平台skip）的接续证据保持。新提交的同来源源码CI与完整预览仍待，不能把本地修复当完整恢复／ARM系统事务／内核通过。

本次R25具名恢复scope b10b404feb774a818abc7cd909fcd230已实际启动一次，累计28次（原27＋本次1）。prefix及两组件完整签名验证通过，验证23.145403611秒，原25／30／180秒保持；isolate在nft_table_drop_and_definition拒绝B1_EGRESS_FIREWALL_REPLY_INVALID，3116未读取、上传、解密或恢复。guest正常关机、QEMU PID2712自然exit0、端口释放、actor0、无forced清理；最新真实停止盘8335785984B／SHA256 891a1f240607633f201c82ae7d4d7f4f14c6d478b61ebabf265d53aa1ea9eba0，原FileID f02b020000000f000000000000000000保持。R24的8281849856B／8c190025…已是历史启动前锚，不能重跑R25入口。进一步启动先审新的具名接续及原授权，保留已消耗次数，不套用旧额度。

R25停止盘只读取证已完成，原NTFS／QCOW2／ext4读取器字节与守卫保持，25项停止回执／文件名／来源控制通过，实际读取16584760B（上限32MiB）、0.201秒，磁盘前后身份及metadata相同，未开VM或整盘重hash。7组NFT原命令／自然退出／完整输出已私有封存，summary SHA3120688f0695d1df9146f1a676e22cb4a7cdc79f98a8cbb78dcc5435b760fb4f；实际1142B表回复SHAc12da989d28cabebfb35331522eedb9d13b0a480ab317da4cd18a6c437097790确认ct state established的op为in，IP／TCP端口比较为==。原Python及JS验收器均错误要求ct op==；R26未执行候选仅修这一个语义（其余Python函数AST保持），真实回复旧拒绝／新通过及20个恶意规则反例通过。原R25冻结来源、失败与备份未读状态保持；新具名恢复尚未准备或启动，S11未闭环。入口：logs/security-b1-r25-stopped-nft-read-20261201-r1/、logs/security-b1-recovery-20261201-r26/。

本轮E03测试入口及ARM升级回执修复已冻结（logs/e03-resume-failures-20261201-r1/BATCH_FREEZE.json，SHA515d747ba9c8d318f1db837cf3a8ff915d5fc9110aa5164886e569ecc658b4ae）。先停timer，再在原窗口内等活动worker自然退出，保留真实失败Result；library阶段等待persist实际留下的due时间，等待计入原15分钟phase，原45分钟scope、六阶段调用/PG共享零重启及GateFalse保持。新增5个调度守卫、原21方法全部通过；注册lab120方法自然0（5个原Windows平台skip），server类型、安全修复、备份/中断及完整system-update守卫（193真实Bash配置控制）通过。首次新增类插入位置导致7个旧方法AttributeError，已恢复原类归属，原测试方法AST全部保持后复验成功，不把首次失败算通过。ARM rollback/current原25条native观察确认最终同invocation的ExecStartPost开始时间被重载清零、真实PID/成功退出/结束时间仍在；新回执必须有同invocation原始零tuple、顺序一致的重载记录及成功退出三者，单独partial仍拒绝。原回执旧拒绝/新通过与20个恶意反例通过，SHA880b15d2…／验收器f2e0db4b…；旧失败run46341775425保持，新同提交完整preview仍需实机终态。产品库存脚本9e17814c…原字节未改、自动许可仍关闭。

原ARM Debian46349961687完整失败日志已一次私有保存37211B／SHA8477385dd4293eadda5c9f1035c8ae9fc557330f0413f881f30c9c6dae6911a2，实际固定诊断SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE_L535_FROM537_REQ6_ELMS23493，确认6请求后累计23493ms超原20秒；12请求／20秒门槛未改，受信旧包来源获取与ARM完整事务继续修，不把测试入口修复当此项已通过。

2026-12-01 owner授权的本机硬盘清理已完成：逐文件删除47份被后续候选替代的预览包缓存9.594GiB，另用Go官方命令清理约65.7MB编译缓存，合计约9.655GiB；最终C盘可用16.771GiB。211份原签名/校验/验收材料前后SHA256无变化。`C:/ociworker`、`C:/OCIWorker-dist`均无删除或修改；原a241与保留候选包、B1 R24停止盘8281849856B、R25两份草稿、在用QEMU盘、本机PG数据和正式发行包均保留。源码HEAD仍为1f553a7361d78f9c9a9fb4110154e2dd0e892726，安全及恢复验收状态未因清理变更。完整本地明细与报告位于`C:/Users/adminuser/.codex/private/payincus/disk-cleanup-20261201-0018/`。

Owner最新要求停止新增修复、详细交接给Gemini。交接入口：[完整安全／备份恢复交接](GEMINI_SECURITY_HANDOFF.md)。当前HEAD327480962ddfde83ecb2a44d711fe7bc11af8530已推两分支，源码CI46349822895已30／30成功；原f84 ARM事务46349961687已失败，新的预算数字待完整日志补充。独立NS46349847835两架构POSIX控制通过，随后固定/usr/sbin/ip的NOFOLLOW open errno40／ELOOP，未进NS、alias目标和修复未做。4a预览实际14成功／3失败，除双fresh外还有ARM rollback/current失败；完整日志私有保存，未完成分析。B1 3761专项候选没有编写／冻结／独审／运行，3116未读；原R24真停盘与72h终点保持。新产品实现／CI派发停止，本文和详细交接为本地文档改动，未触发新发行或部署。

当前最近已保存实质批次为 `4a3b67a8066152de9c7f43c9647a6634c1671cc2`（受信失败诊断／完整payload耗时／Linux7.0 counter兼容）；同提交源码CI46341774943已30／30成功。完整预览46341775425已失败，双fresh自动6phase正在读真实诊断，Release未执行；内核46341779194的ARM首次simulate前过期，完整payload16917ms／CPU16913ms，cold在此之前已耗55584ms，正审原55／59／60秒内的分阶段准备方案；AMD完整启动／回滚成功范围保留。独立隔离46341783050两架构5个真实POSIX控制均通过，随后parent snapshot前OSError，未进namespace。B1原R24停止盘／SQL3a／旧884／1162保持，第3761真实失败已核START写失败及事务获取超时，之后12轮自然成功；只审显式单条历史接续，不成功化、泛化或改B数据，七组live／3116仍待。生产仍为任务68的ad2ca04安全测试版；全部20项、安全三余项及最终发行尚未整体闭环。

## 仓库与版本

| 内容 | 当前事实 |
| --- | --- |
| 唯一维护仓库 | [masta-lee/mastaincus](https://github.com/masta-lee/mastaincus)，公开；main 与工作分支分批同步 |
| 最新正式版 | [v1.8.15](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.15)，固定7816e839；原v1.8.14资产与tag保持 |
| 配套 Agent | [v1.0.17](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.17)，原f2e0f183来源与已核资产保持 |
| 最近已核产品源码 CI | 7816e839的[CI](https://github.com/masta-lee/mastaincus/actions/runs/47406507440)终态30/30成功；后续台账提交CI单列 |
| 最近完整预览 | 7816e839的[预览](https://github.com/masta-lee/mastaincus/actions/runs/47407143565)17必需成功／Release skipped，终态success |
| 最近正式发行验证 | 7816e839的[正式运行](https://github.com/masta-lee/mastaincus/actions/runs/47431926765)17必需成功，Release已发布且8公开资产独审通过 |
| 最近独立核过的测试包 | v1.8.15-test.7816e83；322固定Git源码、8个ELF、原签名、权限／链接／完整归档通过，合并ARM候选及正式实机结果见本文件顶部 |
| 本批产品修复 | E03 Before索引续接b466c6f7…；完整认证缓存只减少下一次原重试的索引网络读取，不改20秒或原安装权限。E04模板8801fb45…／空许可矩阵保持，完整ARM事务及内核冷准备接续继续；未新发行／部署 |
| 已保存 CI 修复 | 47accbab：原 v1.8.14 两个固定资产下载最多 3 次、每次独立临时目录；原 SHA 保持。真实 Bash 故障控制、同提交 CI／完整预览通过；线上该轮首次下载成功，不冒称发生过真实重试 |
| 当前安装精修 | 31b10f94已推送main和工作分支。installer 3cc6304b…、guard 221a4506…；完整包认证后续接、原配置／证书保持、真实身份残留写前拒绝及失败传播。Windows完整守卫自然0（877.934秒），同提交Linux双架构各69续接／25文件操作／7升级控制通过且无跳过；未正式发布或生产部署 |
| 本批实质修复 | 库存读取 template 87f84759…；测试 8a88d4a6…，Linux 89/89、零跳过、原环境保持；已随当前31b10f94通过源码CI及完整双架构预览 |
| 本批仓库展示 | README 与 10 个文档文件统一 MastaIncus，新仓库入门/更新/发行链接、文档旧 base 路径已修，文档构建及 8 个本地入口通过 |
| 生产版本 | 主控任务 68 更新至 v1.8.14-test.ad2ca04，签名包 25,763 文件、唯一健康后端、原资金／身份／运行实例比对通过。11月29日13:50再次只读核到任务success、同版、唯一active/running后端、health=ok、营业就绪且未处于恢复保护。Agent 最近登记为 security.10 |

安装、更新和匿名下载入口均使用新仓库。当前源码中旧官方地址的匹配用于识别并迁移已有旧安装；旧签名包与历史记录仍保持，不能机械替换匹配值而破坏迁移。

11 月 28 日独立核对预览 46145705340 的两份签名 tar。AMD64 为 221,418,388 字节，SHA256 为 `4667688e343e7f3728e2911b5fdd8e2906898f7505ee350819e1c9f951043801`。ARM64 为 220,465,355 字节，SHA256 为 `8cf2cce2e63dfa76183cea67f342c8d7fc1a611e4cb594ef38f8280fac76729b`。两包内的 Debian 库存脚本均为 `3c76f23b93a44e1531c7068f1093ebb54df7b4714c104b81254d3908ba5ef270`。Debian 运行单独指定这个候选 run 和产品提交，测试入口提交为 ecca19dc。

宿主内核[双架构实机运行](https://github.com/masta-lee/mastaincus/actions/runs/46146936594)中，AMD64 完成依赖、GRUB 配置与第一次正常关机，第二次启动打开 KVM 设备时权限不足。ARM64 在同架构模拟器中经 GRUB 完成新系统启动与 OpenRC 基线检查，随后在回滚前准备阶段退出。此次测试入口修正在每次 KVM 开机前核设备和当前 runner 的实际读写资格，并保留原生检查第一个返回的错误码。两架构的内核激活及回滚继续验收。

## 安全清单：20 项，17 项源码修复与对应验证，3 项未闭环

原清单为 S01–S11、R12–R15、E01–E05，见[审计](docs/security-audit-2026-11-22.md)和[逐项修复](docs/security-repair-2026-11-22.md)。17 项为 S01–S10、R12–R15、E01–E02、E05；这项统计指源码与已有对应验证，全部生产生效及上线验收仍需完成。

| 未闭环项 | 当前剩余 |
| --- | --- |
| S11：低权限数据库与备份恢复 | 独立PG22／客户端／NS控制及Debian13 ARM真实备份恢复、147表与230身份、正式v1.8.15原生安装及保护就绪已有证据。ARM仍原d10d awaiting_review／hold；云OSS、A完全失联、宿主自动接管与解除保护后营业验收未完成。原B1为正常停止／45次、R43未消费，3116旧失败和72h保持 |
| E03：主控/网关系统补丁 | b718调用器／3cec候选的47017448570与47017453325已分别AMD64／ARM64完整演练成功；自然service／timer自动资格及生产生效仍待，不把底层事务或包验收成功当自动许可已开放 |
| E04：宿主补丁及内核 | 47017457874双架构实际内核启动及回滚成功，独立备份ACK清理job skipped；生产自动许可仍关闭，完整生产生效与客户保护分别验收 |

资金链前一批的源码、真实 PG 篡改/回调/余额/购买/续费和加密备份往返证据见[资金报告](docs/financial-audit-2026-11-22.md)。未备份的较新交易不能凭空还原，主机/应用密钥整体失陷的信任边界见[安全事件](docs/security-incident-2026-11-24.md)。

## 本轮实机进展

接续新增仅test-only受限诊断：NS在parent snapshot前的OSError现输出数字errno、固定program及实际code对象／globals绑定的位置，不打印任意filename、异常文本或locals；原NOFOLLOW、全SHA、单链接、root身份、所有命令及deadline保持。native源码5a6f40f6…，14架构控制自然0；注册lab114方法自然0／37.583秒（5原平台skip），server type-check、安全修复、平台备份／中断守卫自然0。ARM snapshot_read.spend仅观测原受信9e闭包的requests／elapsed数字，原12请求／20秒及错误语义不变；新的真实诊断尚待同来源运行。前一轮NS失败及ARM原预算失败保留，诊断不等于修复通过。

本批最小取证与兼容修复：E03四个test-only文件补安全固定诊断，worker98d5319d…／21212B、adapter56b1d1e…／14752B、native849183f8…／15104B、controls17a62ed9…；实际codeID／受信globals／module code绑定、固定字面码与异常类型、原phase和已有unit结果，最大4KiB，不输出参数／路径／环境／locals或未知对象。原9e／GateFalse／所有argv和预算保持，21控制与cleanup2均零skip通过，Root当前注册lab105自然0（29.697秒、5原平台skip）。E04仅复用HELPER_TRACE取得kernel_payload完整span，native8198f5ea…／Lab4cb02f48…／test96f9dac3…，241方法141执行通过／100Linux skip及三独立绑定反控通过；模板8801／guestb9c原样，原59秒／真实网关55秒保持，新span仍待实机。

独立隔离46331875515双架构在准备阶段拒绝：Linux7.0.0-1020-azure没有独立nft_counter模块，实际NS／POSIX未执行。完整日志AMD35922B／SHA4de79ade…、ARM36494B／SHAe035da50…私有保存。已核官方Linux7.0 Makefile（10071B／SHA1918dbd7…）将nft_counter.o编入nf_tables，Kconfig无独立NFT_COUNTER选项；新前置仅接受已加载counter或明确7.0已加载nf_tables核心，旧／未知内核缺模块仍拒绝，实际counter和DROP必须由隔离规则实证、parent模块不漂移。源码afa822eb…重新固定SHA；13控制、Bash／YAML及全lab通过。Windows测试uname／路径分隔构造失败只改fixture后通过，不放宽Linux判断。

ACK/DROP实证另接入一次性无平台数据库的Linux CI环境：复用原受审NS与真实POSIX工具，仅更正文档范围，全部可执行AST原样；源码SHAe01d30e9…／8a565018…固定。parent network／modules／其他6namespace及自己的进程组保护保持，预加载模块仅属于一次性runner准备，不用于原B或生产；原B第3761行失败和全平台审计要求保留，不能由此测试替代3116恢复。已有host-kernel工作流增加显式kernel／backup-isolation／all选择，默认仍kernel，本轮只执行独立backup-isolation两架构，不重复在途的5feef77d内核运行。Bash语法、YAML选择及原110分钟／新独立15分钟预算、12架构控制与注册lab98方法自然0（27.992秒、5原平台skip）已过；真实5个POSIX／ACK-DROP及原B恢复仍待实际终态。

新最小修复批次已本地验证：宿主template130704B／SHA8801fb45…，测试d3c04262…／native0faf46f6…，Lab与guest原字节保持。fresh helper持有已完整读取临时文件的原FD跨两rename，仅复用staged/native两次冗余读取；source-before/temp/source-after及helper source-post、两simulate／最终完整cache_manifest均保持。真实41812652B APK／1279成员／372DTB的三轮轮转对照支持成员read改64KiB、tar stream仍10KiB，完整结果相同；Windows基准不当ARM加速实证。236方法自然0，136执行通过／100Linux专用skip，116其他产品函数及默认路径AST原样，三项有效负对照真实拒绝，1672／2104及128KiB保持。Root类型／安全守卫自然0；新同来源ARM59秒、双启动／回滚及更高patch事务继续待验。

af04的ARM46325365234在97守卫的两条固定AST摘要失败，fetch／VM均未执行；日志24285B／SHA8e142905…私有保留。已证实Python3.14默认省空字段、CI Python3.12保留，原函数／AMD参数并未变。守卫改显式稳定empty-field布局，固定摘要从原f9 Git完整blob重算，args／observe与CI实际旧布局逐字匹配；97方法复验自然0（28.186秒、5原平台skip），不与当前实现自身比较。af04源码CI／预览失败与本批修正分列，后续ARM仍显式原f84签名候选。

本批ARM系统验收入口已集成：controller lab54833B／SHA0f5b63c9…、shell3882B／SHA550a0a70…、workflow2452B／SHA1289b0b1…；仅显式ARM64同架构TCG与固定官方镜像／firmware登记，旧AMD KVM参数、八阶段和原观察／执行预算保持。新增11控制使用仓库相对路径，并以固定原函数／AMD参数AST摘要比对，避免集成后与自身比较；注册lab97自然0（37.961秒、5原平台skip）。新system-update守卫已完整自然0，193组实际Bash配置及下载／回滚／子进程控制通过，Windows链接／进程组专用范围按真实skip另记；server type-check自然0。完整ARM事务需用原已独审f84 ARM包明确传candidate_run／完整SHA／arm64；不采用默认ad2，不重复已成功AMD八阶段。B1单次诊断已实际捕获2086660B／SHA0bb82326…，原审计B_UNREVIEWED_FUTURE_FAILURE保持，捕获成功不等于B保护通过；继续只读精确失败行／七组／SQL分析。

ae8624ed已原子推main／工作分支，内核46321766076终态AMD success／ARM failure。AMD完整日志38867B／SHA053857c0…，实际6端口控制零skip、KVM三次启动、原setup/base/pre-rollback/activated/post-rollback成功及三次正常poweroff自然0；前次errno98没有端口状态，不能认定其真实原因是TIME_WAIT。ARM完整日志34768B／SHA6ddce0f2…，6端口控制零skip，完整副本verify真实成功后首次simulate前过期；profile未丢组，原source-before/temp/source-after和最终全SHA、两simulate不放宽。完整预览AMD build原system-update守卫仍搜索fixture内已迁出的activate函数名而失败，日志271044B／SHA2921f12f…完整私有保留；guard改为原maintain入口／adapter调用并保shared PG PID/start，产品调用链不改。

B1 R3原B只读SSH已到guest adapter，以latest1162误交原884检查点导致B_R30_CHECKPOINT_WITNESS_CHANGED；原884逐行在latest1162保持、七组及SQL3a保持，R4只恢复原adapter输入及新输出leaf，不改512条上限。R4准确拒绝B_UNREVIEWED_FUTURE_FAILURE，现有捕获仅错误码，没有失败行或SQL，不能判断真实原因；单次只读diagnostic旁路捕获原SQL/segment及有余量时的原actual_backend，原异常/300秒/4MiB保持，当前正在执行。R3／R4没有执行native/POSIX/ns，3116未读；没有B业务／服务／NFT写入。原B1历史27份started回执（原working盘25、旧overlay诊断2）与R24正常stop保留，旧窗口余0，不把旧boot当仍活动；后续恢复需按已核8c190…停盘明确额外最多1次，不能套用PG启动预算。

当前批次已独审冻结：E04模板131067B／SHA739498eb…，仅fresh copy持有原临时文件FD并允许rename时ctime变化；原三fullSHA、最终完整cache_manifest、两simulate与119其他产品函数保持，1672／2104及128KiB上限通过。完整228方法自然0，128执行通过／100Linux专用跳过；旧Windows held-fd rename失败及修正证据保留。E03测试专用worker／adapter与原native fixture已集成，原9类／69方法及6个原native函数AST保持；注册lab现86方法自然0（27.909秒、5原平台skip），17新增纯控制零skip通过。自动fixture只在一次性GitHub首装环境翻唯一编译常量，原产品GateFalse及全部源码保持；真实service／自然timer、两端库映射、held／坏回执与共享PG零重启仍待同提交完整预览。Root类型、安全修复、平台备份／中断守卫均自然0，清单235项解析通过；新Linux端口、ARM59秒、原3116恢复及最终交付仍未通过，不作整体完成声明。

E03诊断提交45a784e841d26fd13db9754ac9438c5d6f09e573已推送两分支，CI46304599500已30／30成功；Lint完整185407B／SHA18055eaab0e52a59e383f06cc41d537996dc0cb6fdf1bd35cb4a6607ec680330私有保存，plain lab69方法68通过／1原root专用skip，root inventory278零skip通过。Root显式f84候选的[Debian事务46307797935](https://github.com/masta-lee/mastaincus/actions/runs/46307797935)已成功，工具来源45a／候选46286811745及f84完整SHA固定；真实AMD包SHA2156da9c…匹配独审。root lab69方法零skip／5.103秒，八阶段严格顺序全部pass，原备份／财务／配置／backend身份及libc映射、原单PG native launch和客户端自主恢复均按成功契约核验，QEMU自然0和15秒正常poweroff路径确认。完整日志47843B／SHA15f6fa87965f8fd708253cb3d9c433dab40148281a7f7b1c4b4dfa7b79f3e965仅私有保存一次。旧drain拒绝本次未发生，原因仍未知，不把诊断修改说成产品根因修复。范围为一次性Debian13／glibc2.41事务；自动timer许可、3116／OSS及生产验收仍分别待完成。

B1 R24实际prefix及verifier均success，原两组件完整验证自然0／23.320432491秒、readyWithSchedulingMargin=true，25／30／180原限保持。随后isolate因B1_ESTABLISHED_EGRESS_ACKED拒绝，未读3116；stderr813B／SHA2dc73e6868613c9830edbf320094d6c0738514082cf31dd21d82d6bae215e9ac，actor0／无forced／正常guest关机／logDrain空保持。原ACK谓词只读TCP_INFO offset24的tcpi_unacked，值0不能独立证明远端ACK；原output -150 policy drop仅放lo及sport22的已建立管理回复，测试源端口>=1024不匹配此放行。继续准确核原TCP发送和DROP证据，不放宽egress gate、不猜真泄漏。最新原盘8281849856B／SHA8c19002544ba3702d2818558ab8320fe023a4f3f0a15eec26e0cc00e500a4007，原PID17256／boot1993bc9e…停止锚保持。

本批E04三源冻结：template131021B／SHA1cf5204f07b7eadb7030a73dbf78cafe889f6502c7797798ee83f1467cc69e97、test340652B／SHA96c601dabd52ec8d4eb05ebf5a7cb7bf5122e75ad50741abdf43f2065ac2cb47、guest8437B／SHAb9cfc4878b203d6d9a3e65a769833ee9b9d96bd20d4bd0d78e9dbe0063d3e9a7。仅kernel_payload固定原10KiB块／架构快照／两个纯值提取、source_transaction首次同调用fresh manifest复用并在两simulate后保原完整fullSHA与FD核、guest严格时钟等待先于verify。118其他产品函数和原常量AST保持，原reactivation投影完全相同；模拟metadata不变而内容改变的反控由最终fullSHA拒绝，未封plan／journal。三轮轮转基准显示4096小成员组10KiB1454.1ms、128KiB1562.5ms、1MiB2348.6ms，保10KiB，不以读次数减少冒称加速。完整208方法111执行通过／97Linux专用skip、语法／AST／1672／2104／128KiB检查通过；Root类型、安全／平台备份与中断守卫自然0。新同来源ARM59秒和双实启／回滚仍待，不宣称内核已闭环。

245e44615e71783480caf7deab7392fb3f736b29已原子推送main与工作分支，源码CI46300226560已30／30成功，完整具名预览46300416069已17必需成功／Release预期跳过。内核46300333623实际双失败，完整job日志各仅一次私有保存：AMD47733B／SHA39ba444115db4977661660b20777593392e10bbf4ea74f49901644e45484df4e，ARM32766B／SHAf22fa4479070e4c21f6ab3ac5b4fe1266162854f12f07e595e321827ec748034。新fresh复制和原副本完整验签真实通过；AMD已候选启动，在runtime_services:2202时钟就绪拒绝，测试入口却在verify后才等待原host_ready；ARM副本verify已exit0，后续完整payload／manifest／DTB后首次simulate入口耗尽原59秒。继续最小入口顺序及流式解析效率修正，不扩大期限、不删完整校验，当前实启未闭环。

E03原后端停止门禁诊断已冻结：lab49947B／SHAe7e6bf890ef9516cb16d3fbfb0be7c7f18264f310f2f0f33e70d74a7ba8823ac，test63325B／SHAb3f3abb291added3561871f57f4519f0bec95b4ac45bfde6ecc595a11c24e2dd。Root独审完整差异、实际SHA及原八测试类AST保持；新增13纯内存方法零skip通过，完整69方法64通过／5原平台专用skip，自然0。仅从原产品code／filename／globals及完整末trace帧读取有界PID／ActiveState／Result／current存在／stop_issued／phase／stopRequested；未知或诊断失败保留原拒绝，不扫描其他locals／journal、不执行新服务动作。产品9e／原inventory测试c5e保持，原未确认stop零launch守卫不变。新诊断仍待同提交CI和显式f84候选的真实Debian回执，不当产品根因已修。

E04新建缓存副本精修已冻结：模板131065B／SHAd01d0a67d0532119a60431f3f5576c81637456c9095eeaceb34e712bb6363899，测试325013B／SHA9c38aec13eeb4f7bbe1278788dc3937889ab1fde58d4d5faf8ccaf84368f0318。仅copy_checked／private_cache_permissions／signed_planning_cache／source_transaction四函数和cache_stat辅助；115其他产品函数及原常量AST保持，默认copy移除新增receipts支路后的AST与f84完全相同，原两处copied局部proof与新参数分离。fresh副本完整最终proof、NOFOLLOW FD的九项身份、当前目录身份和精确文件集均须一致；默认复制／权限收紧／已验证prefix续接／reactivation仍完整校验，不复用旧缓存。196方法自然0：100执行通过／96Linux专用跳过，17个新增方法中的16便携通过；1672／2104和128KiB保持，三条易再犯安全原因注释保留。Root server type-check、安全修复、平台备份及中断守卫均自然0；新Linux/root fresh和ARM59秒实启／回滚仍待同提交CI，尚未生产部署或正式发行。

f84完整双包独审已自然0：AMD64 221419043B／SHA2156da9c462cd5aefe51e9038a46275da2c339ca9af85ac0349e89b68ea0b604，ARM64 220471293B／SHAae1465aca97bd75cf60a0051682ec13e04b231cb917027566d944f3a7c0cefda；各321份固定Git源码、8个ELF、原签名和反控、root权限／全部链接／ZIP CRC／完整gzip及tar尾块通过。每架构仅一次RAM下载、自然0／stderr0，缓冲区关闭，归档落盘0。completion SHA dfc9c6dcc467831ec1821ad68c2bee9e45d020e4c8a5c556a3dd8e3fc73380b6，index SHA7743f7c484a789c72d29edb9cbb3a0eef8bf3e0f166c01fef5af77dd40e563d6，两次证据独立复核自然0。已唯一显式启动[完整Debian事务46295517865](https://github.com/masta-lee/mastaincus/actions/runs/46295517865)，candidate_run46286811745／commitf84，不采用旧默认值；八阶段和实际关机仍待终态。

B1 R23 scope4d2ecc07883d4e879e3acdefecb926ca已由Root独审精确diff和26份实际来源SHA；原生stop guard自然0／5.659699秒，453小回执与210来源保持，仅metadata、无原盘重复hash或3116读取。唯一root-loader实际在prefix失败：原existing-operator-probe先要求输出位于本scope的atomic目录，本次合并前缀却使用prefix输出目录，故B1_EXISTING_OPERATOR_OUTPUT_INVALID在身份／密码读取前拒绝；不是原身份或密码已坏的证据。stderr1102B／SHA89a8f4f85b29bcea77c6d05f4988204e3fe2d0b7c59c9ccd6a7ab6aaf7aa0efa，原失败保留。actor自然0、无forced、正常guest关机／logDrain空均确认；未到verifier、隔离或3116。继续只读提取已完成runtime前缀和准确命令回执、修正原输出合同后续接，不放宽25／30／180或重放成功变更。

完整Debian46295517865实际失败，job141448492645完整日志51585B／SHA7ad9ecc383d499878ef32db606a186be5b4f28d6da0d57cebbb26a80b23b4e65已一次私有保存，stderr0。install／candidate／installed／reboot四阶段通过；database原PG已由ACTIVATING到ACTIVE，原journal／dump／资金／配置／native／client-baseline／kill／client-rename均有前后回执，recover在prepare_runtime_boot_recovery:2535由runtime_boot_drain_confirmed拒绝，调用源4313。实际MainPID／ActiveState／Result及stop_issued等字段未输出，不能猜非成功Result或放宽drain；继续原准确失败帧的有界诊断。client／recovery／complete未到，失败host finally的terminate不能当guest正常poweroff。原未确认stop必须拒绝且零PG／backend launch守卫保持。

本次接续已核f84源码CI46286810615的完整SHA及30个job全部成功，完整预览46286811745的17项必需job成功、Release预期跳过。Lint job141421202093完整日志185498B／SHAeae32a9da7de3d2f61caba57aa32691b1ad17c13b9c17cb3e63d0a5575c6e97a已单次私有保存：root完整inventory278方法13.333秒、OK／零skip；非root同278方法5.963秒、63个明确skip。原CI四故障方法随同提交Linux/root完整执行通过，产品9e／测试c5e保持；不再单独重跑该已过方法。完整Debian事务仍待实际候选包独审及显式同来源接续。

f84内核实机46286815739：AMD job141421221238完整成功，日志68835B／SHA44f836cfe4e87fc1a11e851f581666fff5c681efe9445d81aa607e86c24e4d17；ARM job141421221136失败，日志61060B／SHA43d31f0e79cbc0c41f8e5cc25959ddc789f0c7346210cdb67e63175608a4ff4a。原helper已returned但后续副本核验前请求过期，正在精修新建副本的重复权限校验耗时；原59秒、8／10秒、128KiB、完整验签及1672／2104诊断锚保持，AMD成功不代替ARM或生产许可。

B1 scope e6c407055b014e9694d65b550b6befb6停止盘只读提取自然0，reader74757ec6…／51项纯控制；原正常停止盘身份及前后facts保持，物理读取7473032B，未开VM／重hash原盘／读取3116。原两组件完整验证自然0、elapsed25.147590367秒，未达到25秒余量，30／180秒原限不变。child user17.096520／system5.550052秒、caller user0.834247／system0.542352秒，inblock580040；summary SHA c057faee1883100f34a12eac0060efa4dc7d5c1fe7bb1fa30d5e0cbeb8e24e1d私有保存。R21与R22 observer相同，不能把本次回归认定为新增线程；继续准备仅取消高频proc采样的单因素隔离续接，保留原命令与before／after资源证据、R22受审tracking hook和全部恢复保护，不以该诊断称完整恢复已完成。

2026-11-30本批最终源码已冻结：E04仅三个函数最小变化，a5a模板131022B／041a测试；原116其它产品函数AST、1672／2104字面诊断锚、原8／10／59秒及128KiB保持。仅depmod子进程umask022修0644生成；独立planning默认仍完整解析，事务调用固定False且严格bool，只去掉最终副本再次完整验证前被丢弃的第一次payload解析，不复用未知staged。68专项自然0／零skip；Root完整179计划84通过／95Linux专用跳过，type-check和安全守卫自然0。Linux真实depmod权限及两架构59秒实启／回滚仍需新同来源CI和实机。

E03 CI夹具最终489988B／c5e00c52…，产品9e完整不变。补原client16 baseline／vendor AR/control/data／完整proof和真实PGDMP版本头，实际prepare_runtime_psql_authority不Mock，缓存获取只在原backend和PG都live时发生一次；四故障仍在两正常stop后注入，APT不重试、真实finally恢复及client-authority原字节留存不放宽。两新增准备期守卫证明不依赖未来dump，并在缺包／重复arch／错误proof时获取前拒绝；原27方法AST保持。最终Root278规划204执行／74Linux专用跳过自然0，原失败方法的Linux四故障仍待新CI。此前de618中间测试SHA保留，最终以c5e为准；源码与三份修复测试本批保存，stage不等于内核／完整Debian或3116恢复已完成。

2026-11-30接续：9ada5ecb预览46275802209已17／17成功、Release预期跳过；源码CI46275731474终态28成功、Lint & Type Check失败、Build跳过，尚不能放行整批。完整失败日志107594B／SHAb5aa539c…已私有保存；唯一NativeSystemdPolicy预检测试漏登记postgresql-client-16，runtime_psql_package正确拒绝。正在补完整Before包／vendor／client proof夹具及准备期守卫，不Mock掉安全函数。Root先前误把它描述为产品在备份前要求已有备份：实际3670调用validated_runtime_package_plan，不调用legacy dump校验；已逐函数独审纠正，不添加绕过legacy的产品分支。以后报告根因前先读取准确函数和真实调用，不能凭相邻legacy代码推断；Windows跳过的原生旧方法还须同提交LinuxCI全跑。原17预览成功、CI失败及旧27方法通过范围分别保留，最新源码／完整Debian／3116及内核实启仍继续。

E03阶段已保存推送9ada5ecbbc7e4914abc8ed541f2beb31411d6c4b至main和工作分支；[同提交CI](https://github.com/masta-lee/mastaincus/actions/runs/46275731474)已终态28成功／1失败／Build跳过，[具名完整预览](https://github.com/masta-lee/mastaincus/actions/runs/46275802209)已终态17必需任务通过／Release预期跳过。预览名称v1.8.14-test.9ada5ec，未创建Git tag。失败夹具修复及对应源码CI、同来源独立包核验仍需完成后才能执行完整Debian事务，不能沿用ac82旧包或把9ad的17预览成功说成整批已过。

2026-11-29 22:55接续：E03最后单方法实际自然0／21.757988秒，完整result923B／SHA4adde305…，真实目录精确清理。原20方法、原a4及b2通过日志／其它26方法AST均绑定，旧7窗口唯一FAIL保持。最后B after自然0，当前1162新增巡检；1140逐条前缀、七组、72认证和SQL3a均保持，canonical01cc90a5…／raw4ace2e12…／result847088f4…。产品9e／测试0bf冻结，完整规划276（202执行／74 Linux专用跳过）、lab56（51执行／5跳过）、类型／安全修复／平台备份与中断守卫均自然0。独立审查未见权限放宽或重复启动，交易入口只验证产品自主修复；本批保存四份E03源码与实际证据，随后需同提交CI／双包及完整Debian事务，尚未部署或正式发行。

d78f7e9b85d1a670fa25cf51f969ceac88036008已原子推送两分支，CI46272731749已30／30成功；实机46272732929两架构终态失败。Root一次完整取日志：AMD68693B／SHAbc97ac00…，ARM61418B／SHAd5946b80…，仅仓库外保存。新增诊断首次明确AMD模块内容之外的0644→0600模式差异，以及ARM helper进入仅1598ms、实际4278ms／自身CPU4093ms。不以扩大期限或接受不同proof处理，真实根因精修继续；源码CI通过不等于内核实启通过。

2026-11-29新对话继续：R3残留31项材料先经原NTFS私有句柄完整保存（1269146B／SHA16c59247…），独审全部普通文件单链接、无core及范围后精确清理，回执247B／SHAeb16a44e…。随后唯一boot7运行：a组4／4、46.009009秒，log899B／SHA926c9d62…；b组2／3、78.980624秒，log1905B／SHA047dc369…，原FAIL保留。独立代码复审确认末项只是不应禁止正常finance-running与一次尾receipt；新断言保持原事件前缀和原PG／后端各一次，禁止新增stop／start／dump及未知事件，未改产品。原18b完整测试源码另存，单项续接不重跑已过26方法。B独立after及1054逐条前缀比较自然0，当前1140行、七组／72认证／SQL3a保持；canonical94785184…、rawbaed3479…、result2829b38a…。完整Debian事务及部署仍未通过。

本批E04仅三份诊断脚本：native driver da0087e6…、Lab64c7266a…、guardc097df05…；原产品模板d6b0f5ea…保持。30项诊断自然0／零skip，旧解析器两负对照按预期失败，原204方法AST保持、Bash及Python语法／差异检查通过。Root实际172计划78执行／94 Linux专用跳过、server type-check、安全修复及平台备份／中断守卫通过；实际双架构启动和回滚仍需该新提交，不能把新增诊断等同内核问题已修。源码与台账先阶段保存，E03尚未完成的四份改动不混入本批。

2026-11-29最新结果：ac82源码CI30／30、具名预览17／17及双包独审全部通过，尚未部署主控。主控最近只读实证仍为任务68 success、v1.8.14-test.ad2ca04、唯一健康后端；正式版仍为v1.8.14。

R30只启动目标端一次，原22及源端控制不重跑；原native两端6案例全部完成，实际累计source26／target25，目标QEMU自然退出0、句柄／端口／两流收口。完整最终结果67095B／SHAa6819bc3…保持不改。Root随后统一B after自然0：七组稳定字段、72认证行、旧884条及当前1020条新增巡检完整保留，全SQL保护投影仍为3a2f4cfe…。after witness SHAe62cf039…；此为明确的固定caller测试范围，不是整平台灾备或完整Debian事务。

E03 Linux27首轮自然结束：27方法、2条FAIL／10条ERROR／零skip，48.853634秒，完整日志22971B／SHA4c54a531…。原临时目录已精确清理，原服务未操作。实际涉及8个方法：7个恢复方法的固定完整路径未被测试映射，严格产品守卫正确拒绝；另一个不同inode测试未持有旧FD，可能复用原inode。仅修对应测试构造，保留原产品路径／身份／来源／不可覆盖规则；新一轮实际恢复链仍待，不能提前记全部通过。

两处测试修正后的r2已自然结束：27项、11条FAIL／零ERROR／skip，111.922875秒，日志35220B／SHAc0337954…。20个authority／native FS方法通过；7个Boot方法的首因是测试未支持实际只读ActiveState查询，已仅补该fixture。r2 after实际guest自然0，独立存档因265字符路径失败；原401504B捕获SHAcdaf0877…保留，Root用短prefix对同一捕获严格收口自然0，完整1020前缀／七组／72认证／SQL3a保持，私有result SHAfcb75737…，没有重复查询B。

r3修正后的唯一27项执行被测试器CPU软75秒限制终止：runuser exit152／SIGXCPU，119.068563秒，非180秒墙钟超时，stdout0／stderr38，原临时cases保留。transport616B／SHA22a4fa96…；原轻量保护通过。r3短after及Root额外1030逐条前缀核验均自然0，当前1054条新增／canonical SHAd58fd773…，SQL3a和72认证保持；私有e03p3-prefix.json425B／SHAaa99b92c…。准备保全并精确清理本轮材料，再用原每子进程额度分组续接未完成7方法；不重跑已过20或把中断算通过。

B1 R20的47.388857秒失败保持。c只读核到原ed25519公钥匹配／密码认证成功、Ubuntu24.04／KVM API12，但仅约1GB内存，不满足原3GB客机／6GB空闲门槛，未上传备份。Root独审且唯一执行R21 qemu64＋SSSE3单因素方案，原同boot资格217.981秒及repair／atomic／verifier均通过；完整双组件校验24.164557789秒自然0，原25／30／180秒保持。随后isolate在conntrack唯一性前置拒绝，nft未执行、3116未读。QEMU388及actor正常0，端口／日志／句柄收口，无forced；最新原盘8280145920B／SHA761878ac…，原FileID保持。

Root只读停止盘4260984B／196次物理读取，提取原conntrack参数／退出／完整合并输出及failure四文件，未重hash／VM／写盘；summary SHA886c1b34…。原精确四元组查询自然0，68B标准conntrack1.4.8统计明确0 flow，非extended前缀问题，后续nft命令无记录。正在核并修原保护连接建立前的owned tracking hook初始化；唯一连接／隔离／签名不放宽。

E04当前产品只修canonical kmod保原可执行文件并以depmod派发，原生帮助正／负对照通过，8／10／59秒和128KiB边界保持；同提交双架构完整激活／回滚仍待。独审补齐ARM资格非零／超时的既有白名单诊断，原异常及30秒期限保持；两新增便携守卫通过，完整计划163项69执行通过／94 Linux专用跳过，反控两预期失败保持。最终四源冻结SHA814fead3…，本批先阶段保存，E03未通过来源不混入。

该批已推送7fbb728c1c0ec64f0dc3b43edab7b39e9e24e716至两分支，源码CI46246984563已30／30成功；唯一实机46247333039已终态双失败，AMD journal/module比较signed_output_metadata:1672／stage_boot:2104，ARM current_request:215／kernel_cache_replica:1397。ARM资格default42／43ms优于software55／55ms，selected=false；fetch7386ms仍在原10秒内。既有日志未含AMD具体module差异或ARM本次纯Python复制／哈希耗时，不能猜根因／跳签名，准备仅Lab driver的有界诊断后再验。

### 历史阶段记录

89e3b471源码CI46229090042已30/30成功；具名预览46229861225已终态，16项通过，唯一失败为AMD64 current rollback的root-rollback-prepare启动取证。原日志中同一InvocationID／MainPID的第一份原生tuple完整成功，随后daemon-reload把实时tuple置零；原完成记录的严格校验实际为true，但该prepare模式遗漏历史记录入口。本批只让prepare消费其独立且已结束的观察文件，真实rollback另用新文件／reader，原身份、完整tuple、文件与原worker判断不变；相关守卫、JS／Bash语法通过，新同提交完整预览仍待。原失败私有日志SHA d6adc11ee4492a24e997703d8fed0ab584141b41462a276209d27b0d4816185a。

E04 54dbd207双架构实机46225398354均已失败：setup／base通过；AMD原生kmod错误派发depmod，ARM准备段超过原请求期限，具体原生取证和最小修复继续。05945／54dbd207旧预览的固定路径注册失败已在89e3修复，原失败均保留；不重派无变化的失败，也不把源码CI当完整内核实启／回滚通过。

原备份恢复R19已正常关机并收口，repair／atomic完成，3116仍未读取：完整组件验证自然0但实际30.930515573秒，仍超过25秒观察余量及30秒产品限额。CPU/IO原采样显示主要为原enroll Python的文件读取／哈希（子CPU27.602431秒、读296980480B）；不改旧包／签名或放宽限额。当前Windows外层仅4逻辑CPU、无可用WHP接口，继续核执行条件和原验证瓶颈。原三个失败及本轮正常退出证据保留。

E04本批文件与协议修复已完成可执行验证：四来源template ffa697cb…（130838B）、test 6d70310e…、lab cd5fa1ad…、native shell 07feb95f…。Linux/root新六组51/51全部通过，原32项未重跑且继续按其原测试SHA单列；共83个具名case、零错误／失败／跳过。每组完整日志、二次READ、worker／supervisor自然退出、8组保护一致与精确清理均已独审。汇总日志SHA77059f37…。Windows计划／协议守卫自然0，Python150项中57实际通过／93 Linux专用跳过。此次纠正activated归档测试误用status入口，保留原status合同；真实双架构GRUB激活／回滚仍待新提交工作流，不开放生产许可。

已保存并推送的客户端／网关修复为05945ebcdbeacf890ee6f300b9826c7dc85d7d2f，main和工作分支一致；CI46221116745、Alpine SSH46221116747与具名预览46221274875分别跟进，尚未把在途写成通过。生产只读额外发现五个可连接的旧测试数据库和一个禁止连接的回滚数据库，均无连接；数据库共享守卫会影响独占PG维护，来源／测试清理生命周期继续核对，不直接删除或放宽生产守卫。该只读发现与R29固定fixture的已认证空历史库适配分开。

11月29日本批源码已集成：E03 首次新 boot 在当前 PostgreSQL 客户端缺失、不可执行、被替换或为空时，先核原备份／包／配置／客户端权限与身份；属于可恢复依赖拒绝且只有原 owned PG 时，确认真实后端停止并持久保存 drain 后，沿原 native 恢复回执续接。未知原 proof、owner／ACL／I/O／其他工具异常不能据相同错误文字取得新恢复权限。产品70af8489…、守卫ea5546cd…，新增14项零跳过通过；完整249项自然0，Windows实际195通过／54个Linux专用跳过。server type-check、安全修复与平台备份守卫均自然0，原SQL／服务命令及期限保持。完整Debian事务仍待本批同来源候选，不代表生产已部署。

同批网关固定错误码遗漏已修：内核备份、启动文件、复制、包清单等已定义拒绝原因保持原码传递，未知或含原始诊断的内容仍过滤。8项便携守卫自然0；同样四项输入对原代码自然失败，保留该负对照。本项已登记总守卫清单，完整清单校验通过。E04四份未提交源码仍按ffa697cb／6d70310e／cd5fa1ad／07feb95f冻结，51项原生检查待窗口；不将本批错误传递修复算作内核实启验收。

PG R29本轮已正常收口但未全通过：原22场景和源端native三类客户端控制通过，目标端native返回PG_MATRIX_NATIVE_PG_API_FAILED、目标native结果未发布，正在追原0307完整流中的首异常。实际累计source26／target24；两个QEMU正常停止、exit0、句柄和端口释放，caller自然1，冻结来源已释放。B最终保护还在独审；不重跑已完成22场景，后续只修复／续接目标未完成部分。主控10:30的新鲜只读结果仍为ad2ca04、唯一健康进程、恢复保护关闭；任务68是此前成功更新的记录。本次源码尚未再次热更新。

最新只读取证：主控实际仍为 `v1.8.14-test.ad2ca04`，原更新记录68是a241→ad2的成功热更新；业务后端PID3629954，active/running，实际业务进程数1，health=ok／businessStartupReady=true／recoveryHeld=false。本次后续源码尚未再次热更新，正式版仍为v1.8.14。原19组账目／208组身份／5个运行实例与95.00实购回归是上次更新证据，不冒充本次重新跑过；当前只读结果保存于仓库外urgent-owner-ad2ca04/compat-current-controller-status-r2.json。

最新阶段7bf0a005的源码CI30/30成功；[Debian实际运行46210846060](https://github.com/masta-lee/mastaincus/actions/runs/46210846060)仍失败，新诊断已明确到首次客户端拒绝后缺bootRecoveries：journal／dump／财务／配置／原生PG检查、kill确认、client rename和recover拒绝回执均到，最后在recovery-receipt读缺失字段失败。已由源码复审定位到新boot政策／恢复记录建立前的客户端依赖检查。首个新boot的实际文件依赖拒绝须与坏proof／ACL／owner／I/O区分；正在外部草案复现和修正，当前9304966产品仍不变，不在活动PG窗口改其来源。

PG R29唯一窗口已由Root独审后启动（freeze8aa43924…）；原两次审批与consume均真实成功，前1–8未重跑。原9新归档／完整TOC、SQL及旧4文件经Root双重独审后放行；10/11实际成功，原4个OID及新57344、全数据摘要保持。当前真实source25／target23，worker source2／target4；正在原12–22及native API，最终26／24和完整收口仍待，不能把11/22当全部恢复完成。B1 R18原完整验证自然0但46.122秒超25／30，原3116未读取；R19只准备qemu64单因素续接，CPU原生三布尔未确认前不运行。E04新测试方法只修错用status入口，其他252函数／149案例AST保持，原32成功与第三组9/10失败分别保留；新51项原生入口等待PG独立CPU窗口结束。

最新接续：实现与测试继续使用 `C:/payincus`，旧工作树的两份库存修改及其它无关文件保持。原对话最近一轮的消息和本节实际证据已核；不是从旧工作树或旧失败重新开始。新提交作者已在本机按当前已认证 GitHub 账号设为 masta-lee，历史作者及原签名包不重写。

PG R28 caller 16836 已自然失败并完整收口，保留原1–8回执，实际 source24／target21，两端原生baseline通过。Root独审后发布的 `capture-step9`（请求SHA2199f2b6…）在本机consume改名阶段报PG3408_RECEIPT_PUBLISH_FAILED，9未执行。六项独立Windows控制证明直接输出父目录share1可阻断已闭文件的MoveFileExW，share7成功；旧当场未存Win32错误，不倒填控制值32。原请求／40份冻结／失败均保留，新的最小续接修正待独审；不重跑1–8或放宽Linux4次boot／3次attempt／72小时。

E03新[Debian实机运行46206018026](https://github.com/masta-lee/mastaincus/actions/runs/46206018026)已失败，测试入口7e48c132，固定使用已验86719712签名包／预览46191332953。install／candidate／installed／reboot通过，database已从ACTIVATING观察到ACTIVE，随后generic KEYERROR；原日志尚无具体key／guest栈，不能猜已执行哪些故障动作。正在最小补固定阶段与错误字段诊断。B1 R18已由Root独审后启动一次，原QEMU7304／同boot资格277.016秒通过；使用独立CPU窗口复核原成功前缀，3116尚未读取。E04四份修改冻结待原生分组FS核验；原83项单轮SSH桥接超时保留，不直接重跑失败入口，完整双架构激活／回滚及生产许可仍待。

E03诊断已冻结：lab ab581d02…、transaction d37ad75b…、test 4ba39f32…，只导出受审源码的字面字段与固定文件／行／函数，并保留fault各原步骤前后回执。完整异常仅写一次性guest的root私有文件，诊断失败不替换原异常，8／20／0.25秒和原服务动作不变。最终Windows51项自然0，5项Linux/root跳过；235项产品守卫及原9304966源码保持。新工作流另以root运行完整51项，再跑原Debian事务；KeyError实际根因仍待新原生回执，不能将诊断源码说成完整故障已修。

B1 R18已完成原前缀repair／atomic并正常关机：原完整双组件校验自然0，但46.122188341秒仍未过25／30秒，3116未读。固定SHA_NI关闭已实证，不能称性能改善；只读停止盘提取完整资源与计时，原句柄身份／盘元数据保持且未重哈希8GB。当前盘8269856768B／SHAf134ae44…，原QEMU7304／actor均自然0、无forced、端口释放。后续准备固定qemu64模型的单次续接，保留原Root／Caller／包和全部期限。E04前2组32／32通过；第3组10项为9通过／1失败／零error或skip，后5组未启动。42项已执行，不能记42项全部通过。原8组保护及精确清理通过，失败完整证据保留；先定位实际失败，尚未提交这四份源码。

接续已保存86719712e4cfc4c285a036d1903fb247be0778a6，CI30/30、预览17/17及新双包独审完成。AMD64包221417896B／SHA4584215a7da8e3aad9e2a9baf7a60c8befd2a920639bceb40a1cde0aac1dab3d，ARM64包220480786B／SHAe7564ca267aa73eb7d593fca1d83a747882ef956faa0ee1e89682abbca389b9a；completion SHAadd6506d67172ab77a91f767233e89b0c22eb0c701ef99846b4a17866f0a0157。两包库存9304966、内核b04均与Git完整字节一致，RAM缓冲区已释放，归档落盘0；新Debian事务使用此固定run／完整候选SHA。

B1原R17完成repair／atomic，原a241包／环境／身份完全匹配且原task seal自然0。后续完整enrollment两组件核验自然0，但实际30.339511659秒未达到原<25秒余量，因此verifier阶段失败、3116未读。原QEMU2152及actor均正常退出0、无强制清理、端口／日志收口通过；当前停止盘8184266752B／SHA2e010e893a37a3b7489fe5de0e0b555f7028c21c8c752ccf56fc6c81d8076659。原enroll／verify-package与a241字节相同，继续定位完整核验性能，不放宽25／30秒、不改旧包或信任。

PG新e7e7d756续接实际完成原6–8，三个回执完整保存，随后B第3176行新的孤立巡检失败被严格保护拒绝。该行为failed／failureCount4／EXPIRY_OBSOLETE_SUSPENSION_RETRY，整行SHA9da79d4d…，原3123前缀及全SQL投影3a2f4cfe…保持；没有排除auth表或更改B数据。原37来源／七处必要变化／78控制、五旧回执和本次失败保留，两个自有VM与launcher均完整收口，实际启动总数23／20。原1–8不重跑；新的具名9–22／原native API续接正按真实停止锚、原顺序与精确额外启动需求审查，Linux4／3／72h及产品期限保持，尚未重新启动。

Debian867实机完成install／candidate／installed／reboot四阶段，之后在database阶段3567原unit is-active命令exit3／stdout11B拒绝；原字节未导出，不认定一定是activating。新入口只在tx.fault前有界观察当前已提交原PG启动，20秒总窗口、只show／list-jobs、完整unit／boot／PID／Job／Invocation保持，不改产品proof或提交服务动作。14专项及37完整控制自然0（后者4个原Linux专用跳过），原Ubuntu24.04／systemd255 B的15字段／空Job／空job-list真实只读控制自然0；没有宣称B重启或Debian257已通过。新脚本d90b0991…、守卫69a903b2…；复用已核867签名包，以本批新入口再次完成真实事务。

E04同提交双架构均失败：AMD在pre-rollback命令非零；ARM的原10秒fetch自然0／7142ms，之后kernel_payload第996行目录记录拒绝。多调用器depmod／reboot调用及诊断正在源码精修；ARM实际签名包目录取证继续，许可与原期限保持。

当前接续已核两批源码CI终态全成功和70d4完整双包。新PG18 producer回归在真实PG18及PG16服务器上都完整通过归档／可读SQL恢复、全库指纹和真实root客户端凭据隔离，证据为预览46179106501两首装日志的固定PASS；原3116完整平台恢复仍未完成。实际70d4两包为221,417,093B／db7f6d7085257095c2f25f23b5892f9f749b4c2d597fb3627d9c1d19e8106c30，以及220,476,105B／6212347452bfc00fb5a354e00e1dbe3d824d9406c69d6c19f88509c5e0fc4d21。独审仅RAM，两份缓冲区关闭；完整completion SHA c1cb962e90e56d2494fa7a143778d8a8f308ea85cd16cd4250bfc01aaf2d88cc。

E03新修复原生PG集群整数版本误拒：Perl JSON::XS／PP在相同数值路径分别输出str／int，原生B对照与官方实现已核。仅原生CLI解码精确整数／合法旧str，真实SQL、主cluster／端口、固定工具、服务、进程和配置全核不变，旧proof保持原字符串及字节。18项专项和235项Windows守卫自然0，其中54项Linux专用跳过。原失败Debian46179114737仍保留candidate／DATABASE_CLUSTER_UNREVIEWED，源行导出已补；完整新签名包事务待重验。

E04实际70d4：AMD越过缓存后在copy_modules末尾因umask077把0755／0750备份目录变0700而拒绝；该缺口及回滚树的同类缺口都已在原pin B的纯私有FS映射复现。新代码只通过已核FD恢复新目录／严格077中断模式，未知owner／权限／链接／内容／替换仍拒绝，源和journal不变。最终13项Linux控制零跳过全过，八组保护前后相同且临时目录清理；模板119,715B／b04d1688…，私有结果SHA52c1e813bb866061b746d99597e51eff210b7badc03058ee5ad3d938f62a4e73。ARM原fetch的CPU9910ms／10s表明模拟CPU饱和；fixture仅改TCG max,pauth=off，SVE和KVM不改，原10s／59s保持。128项Windows守卫自然0（80项Linux专用跳过），完整四阶段与加速因果待新run，生产许可未开放。

B1 R17已独审16份执行来源、9份控制来源及原8,183,873,536B停止盘完整SHA，原44控制及离线25,744文件／1,180链接匹配保持。首个启动请求在prepare前因C空间跌破原8,643,158,016B门槛拒绝，未开VM。随后沿owner清理授权核原报告、签名、完整SHA和未过期原GitHub资产后删除六份已结束旧preview tar缓存，共1,325,682,633B；原签名／审计／代码／正式包／a241包／备份／盘／seed／key保持，实际C可用从8,568,524,800B升至9,894,211,584B。该条件修正后仅续接原R17一次，当前已prepare并启动原盘，资格／原3116读取与恢复尚待。

PG R27原aecd窗口在B只读日志预检失败、零QEMU、实际boot仍22／19。已实际定位新3051日志为配对3050的expiry scan retry；旧2818／2901失败保持。严格续接副本仅改必要IO保存、短leaf和明确配对桥接，完整SQL投影仍等于原守卫，auth表未排除。原37份冻结及五回执不改，新freeze e7e7d7560ebdc4b4ceb00f16ff4d1878422f72e8a77181171cbac4da479cbdb2、78本地控制全过；新预检／步骤6–22与native API还未运行，继续原25／22有限总数与Linux4／3／72h。

本批内核缓存修复已完成独立复审：保留已认证 canonical APK，并按原签名 APKINDEX 的缓存定位值生成原生 APK 缓存名；两份完整 SHA、原 APK 验证、payload、索引回读和两次离线计划审核继续保留。中断复制仅续接同一完整来源的前缀，损坏 scratch 先留证据，再同源重试一次；未知文件、链接、权限、过期请求均拒绝。模板 117,734 字节。Windows 110 项中 67 项为 Linux 专用而跳过；隔离 B 的新增 14 项全部通过、零跳过，八组原系统／服务／数据库／身份保护前后一致，临时文件已清理。证据为 logs/kernel-cache-native-20261129-r1/completion-summary.json，原始证据 SHA e89c84df322e290e951f60dfe5288ca419a2e86c57cb42eacc6a1183d2db8503。完整双架构内核启动／回滚仍待，自动许可未开放。

本批新增真实 PG18 producer 归档回归：固定同一原生导出快照，比较完整源库存、归档、可读 SQL 和恢复数据库，并沿真实 restoreDatabaseSql 检查 root UID/GID 及普通 incudal 无法读取迁移凭据。语法及平台备份守卫已通过；新增 Linux PG16/18 组合的实际结果待同提交完整预览，不记作原3116已恢复。

Debian 查询诊断现在区分原生命令非零退出、原期限超时和共同输出超限，保留原命令、期限及进程组收口行为。完整参数及有界两流仅存一次性 guest 的 root 私有文件，公开事件仅含固定程序分类、退出、失败类别、字节数和产品行号。20 项本机控制通过，其中 4 项真实 POSIX 进程测试明确跳过；已登记总守卫与 Linux CI。E03 完整事务仍未通过。

随后 E04 验收入口仅增加原 wait 前同 PID 的有界 CPU／读写计数、实际耗时和有效预算。113 项本机守卫通过，其中67项Linux专用跳过；根独立核7项诊断守卫全部通过。原命令／请求／期限／返回／错误与收口保持，包模板仍为2fde203c…；ARM原10秒fetch失败的CPU、网络或模拟器原因尚待原生命令实证。完整计划保存在 logs/e04-next-0618ab1-20261129/completion-plan.json，未开放生产许可。

B1之外的 PG R27 实际唯一入口停在开机前B取证：原b_connection以B_EVIDENCE_COMMAND_REFUSED泛化真实guest返回，尚未启动QEMU、原22/19启动数未增加、步骤6–8未执行。原caller10124、owned job和两流完整收口，旧五次worker保持；正在单次只读捕获原B snapshot真实返回，原冻结与失败不改，不重复开完整入口。

B1 R16 失败已定位到原 atomic 布局缺少两份 seal，原启动来源检查拒绝；原备份3116仍未读取。R17 只在完整逐文件、硬链接和符号链接比对原签名包后补原独立 seal，再续接原 unit／HTTP／probe；尚未执行新窗口。PG R27 仅完成 67 项本地控制，步骤6–8及22场景未执行。原失败、停锚、身份与空间门槛保留。

11 月 29 日客户端依赖精修：原可信安装器增加完整 PostgreSQL16/17/18 客户端准备，三工具按版本化路径核包登记、注册 MD5、权限与真实版本；正常安装用实际服务端 SQL 版本，不再把 psql 客户端版本当服务版本。已有服务器仅补客户端，核服务器身份/启动时间保持；自定义 PGDG 配置保留，旧官方 HTTP 拼写精确迁移。原已验 installer 的新受限模式供安装/原 worker 更新钩子/普通启动共用，恢复导入函数仍保持工具写前门禁。完整 Windows 安装守卫自然 0，新增纯客户端/停止服务/CLI18与server16/不受支持server15/自定义来源/服务身份改变拒绝控制通过；分层部署、安全修复、仓库来源守卫和语法通过。新依赖的双架构真实首装/旧worker、PG16旧18 producer档的真实恢复仍待新包，不宣称已部署。

9289b823 实际双包独审自然 0、仅 RAM 下载，各321份源码及8个ELF检查通过。AMD64为221,407,680字节、SHA256 97b70559f49bade1dcc25d251b06242d296b796be884e7a9afde01d869bf38d8；ARM64为220,468,097字节、SHA256 d28844be331423d2b89764de81cddbe4e0f6276a2d2443b3e4550df8dbe6f952。Debian46171260526使用同一新包已越过conffile拒绝，后续返回SYSTEM_SECURITY_PACKAGE_QUERY_FAILED，正在保留实际命令诊断，未通过完整事务。六种配置迁移的独立Linux原生23.969秒/零跳过通过，原B完整before-after与清理通过。

B1 R16 的原repair、unit启动127.755秒、HTTP业务就绪161.961秒与原运行probe通过，同一PID4009，未重复start。原atomic前六动作通过，第七条start返回1；QEMU5064正常关机、actor0、无forced、日志排空/端口释放，旧失败保留。现盘8,183,873,536字节、SHA7abfcfd613b054b40c170087444003ba1aeb0996d5e1834959055ac45adc3a73；原3116仍未读取。下一步先离线核有效unit/env链接和原boot日志，原空间与身份门槛不降低。

空间清理沿owner原授权完成：Oct22旧installer fixture tar完整解码SHA匹配后无损gzip，净释放128,412,550字节；两份已核65/43个过期Go守卫执行产物的旧压缩缓存退出使用后清理722,489,011字节，原manifest/源码/测试回执保持。当前测试盘、seed/key、原签名包和主控备份未作为这些缓存删除。

11 月 29 日接续：bc07782e 已正常推送 main 与工作分支，同提交 30 项 CI 和完整具名预览成功。复审随后发现新 SQL 恢复管道的 OS 权限回退：迁移凭据不能进入 incudal UID 的客户端。现已恢复所有迁移工具 uid/gid=0，并执行原函数的七种进程身份/输入行为守卫；平台备份全守卫及 server type-check、安全修复守卫通过。下一完整预览将沿真实 restoreDatabaseSql 读取其自有客户端 /proc 的 UID/GID、父进程、启动时间、执行文件与 PID 命名空间，并验证普通 incudal 不能读取其环境；本机控制和语法通过，Linux 结果尚待。此后续代码没有部署生产。

Debian 原生运行 46160731810 已越过 Node 归档解析，随后返回 SYSTEM_SECURITY_RUNTIME_CONFFILE_MIGRATION_UNREVIEWED。已复现根因是 command 的 strip() 删除 dpkg Conffiles 第一行的必要前导空格；仅该查询保留原生空白，行格式、重复、MD5、配置保护及原期限均保持。产品 c8687d04…、守卫 68b6b12b…，234 项 Windows 控制退出 0，其中 54 项 Linux 专用跳过。六种原生配置迁移与完整 Debian 系统事务继续验收，不能据此开放自动系统事务门禁。

E04 的运行 46160736357 两架构均完成 setup/base 和原 GRUB 启动。AMD64 在 pre-rollback 返回包计划逻辑拒绝；ARM64 的 apk fetch 在原产品 10 秒期限被终止。新入口保留产品拒绝行/函数及成功 policy/simulate 的完整有界私有输出，公开仅固定分类、长度与 SHA；内核产品 297c54e4…未改。96 项 Windows 守卫退出 0（60 项 Linux 专用跳过），计划/加固守卫和语法通过；后续计划、下载、激活与回滚仍未通过，生产许可集保持为空。

B1 R15 由根核八份来源和原空间门槛后启动一次，QEMU 16556、创建 FILETIME 134403554049660883。原 SSH/pin、cloud-final 与完整资格通过，实际 256.177 秒；新启动观察随后返回 B1_ORIGINAL_UNIT_FACTS_INVALID。原运行 probe 和 3116 备份读取仍未到。QEMU 正常关机、exit0、无强制清理、端口释放，actor 和日志排空通过，原主异常保留；现盘 7,533,297,664 字节、SHA256 80001f0ef43dca4f548f9b37db1fb5449ecef6c6386da2b2d73f8daecf7f50d7。正在核真实 Linux 的 systemctl 空属性契约，R14/R15 失败和原预算保留，不以重复启动或放宽校验代替修复。

最新接续（2026-11-28）：已读源对话最后的执行与交接。B1 R13 已完成原失败迁移的核验和正常续接，当前失败位于后续原 probe，原备份 3116 仍未读取。Debian 运行 46149051855 的静态网络误拒已定位为 IPv4 地址 JSON 不含 MAC；改用 link JSON 选定 MAC，再核同一网卡索引的 IPv4 和默认路由，5 项回归通过，完整事务重新验收。PG18 归档向 PG16 恢复的会话兼容修复正在补齐全部正常入口，尚未作为完成项登记。

本批源码精修：平台备份按实际 PostgreSQL 主版本选择 dump/psql，按归档格式和原生产者选择读器，覆盖原生归档、可读 SQL、序列与 schema 检查。旧数据库的原生会话中只移除不支持的 transaction_timeout 设置，COPY、UTF-8、函数正文及事务保持完整；72 种组合和异常守卫、server type-check/build、安全修复守卫通过。缺少指纹工具在导入前拒绝。APK3 的禁脚本参数已限定到 upgrade/fix，真实 package_base 回归复现旧错误并通过修复；原内核计划和加固守卫通过。两项完整实机验收仍待本批来源。

本次接手已再核源对话、主树与九个修复文件的完整 SHA；继续在 C:/payincus 保存实现，旧工作树的无关修改保留。加入导入前工具检查后的最终 server build 自然退出 0。备份前缀守卫不代替实际平台服务恢复；PG22 最高仍为 5/22，独立兼容入口需绑定原计划、原 worker 与已审四份归档。缺失 PostgreSQL 生产者工具时的自动补齐尚未实现，不能报告任意缺依赖环境已可恢复。E03 下一轮明确复用已审 6bb3f40 签名包及本批新测试入口，E04 下一轮使用本批 APK3 产品修复。

Debian 运行 46152075037 已完成首装，后续归档误拒已由官方 Node24.22.3 双架构包复现：旧测试调用的完整 data 读取上限不适合该包，产品既有 manifest 解析器完整核验通过。测试入口改用该解析器及普通文件完整记录比对，14 项守卫通过，产品容量限制保持。B1 R14 已按原后停锚启动一次同盘续接，原迁移 rollback/replay 与 pending=0 核验通过；已有启动任务，未重复 start。随后在 wait-existing-backend-health-readiness 返回 B1_EXISTING_BACKEND_NOT_READY，原 probe 未到、3116 未读。QEMU 正常关机并自然退出 0，端口释放；当前盘 7,528,054,784 字节、SHA256 d0cd4540a8c88e27f06e254e479815939b75666c96214309f4a494fd37861bf1。下一步先核实际 unit/Job/日志与原启动预算，不以相同输入直接再开机。

紧急主控安全交付（2026-11-28）：任务 68 已成功。新鲜完整备份在仓库外逐文件校验，19 组账目／客户数据、208 组宿主身份和 5 台运行客户实例均完成更新前后比对。上线维护服务运行新版门禁，PostgreSQL 仍有 8 个被替换的 OpenSSL 映射。指定账户双架构实购、启停重启、Alpine 重装 Debian 13、SSH 和按月续费／重放通过，实扣合计 95.00。详见[主控交付与账户回归](docs/security-urgent-controller-update-2026-11-28.md)。

安装器分项（2026-11-28）：旧安装器为取出三个 root 工具，分别重复解压整包，B1 的 1,800 秒同版续接窗口耗尽。本次统一流式读取三个固定普通文件，分别核唯一性、大小和 shell 语法；整包路径检查仍完整消费 tar，尾部损坏会返回失败。原 a241daf 的 221,264,571 字节 AMD64 包中，三个工具与 Git 原始内容逐字节相同。Windows 完整安装守卫通过（68 个续接场景，本地跳过 1 个 Linux 链接场景；25 个文件操作、7 个升级控制），宿主安装脚本和分层部署守卫通过。实际 278c44f 双包均通过原公钥签名、归档和 321 份源码独核；AMD64 为 221422168 字节、SHA256 34762c14654aaef79ec9a3e563e45127681f11b08814e5bb4f0aee8aefd59da1；ARM64 为 220452060 字节、SHA256 3ec29f257049ec27a9b8c31aeeadb8171fc0333cc63221b8e8a3ed8e7932099f。正式发行仍为 v1.8.14，主控仍为已验证的 ad2ca04 候选。

Windows 规划器测试修正（2026-11-28）：Python 3.14 的路径 stat 和文件描述符 fstat 对同一个文件可返回不同的 ctime_ns。旧用例在 9 次中失败 4 次。修正后分别核两种原生来源前后稳定、包装后的 fd 等于同一原生 fd，继续核路径与句柄属于同一个文件；Linux 保留 ctime 跨接口比对。原单例连续 100 次通过，Windows 完整规划器 228 项退出 0，53 项 Linux 专用跳过。产品代码和线上运行状态保持。

宿主内核维护修复（2026-11-28）：ARM 原盘安装及 GRUB 配置已通过，重启前核服务时发现 Alpine 包安装的是 /etc/init.d/incusd，原维护代码固定查询 incus。现在按受保护的原生 OpenRC 文件选择 incusd 或历史 incus，拒绝不明别名与两份冲突定义。宿主本地 Incus 的实例和任务清单查询同时核对 socket 对端进程与已安装 incusd 的设备和 inode。Windows 守卫 92 项退出 0（60 项为 Linux 专用），维护计划和加固守卫均已通过，两个现有架构 CI job 已加入完整 Linux 守卫。AMD／ARM 真机的补丁激活与回滚仍需单独验收，生产许可集为空。

Debian 13 软件来源校验修复（2026-11-28）：已由旧签名候选实测定位到 snapshot_release_fields 对 Debian 官方归档公钥环的拒绝。原 .gpg 名称是 root 所有的 26 字节相对链接，指向同目录的 debian-archive-keyring.pgp。修复仅接受这个发行别名或旧版普通文件，验证目标文件的属主、权限、文件身份与打开后的内容，再把相同字节交给 gpgv。基础安装与平铺升级显式安装及核查 gpgv。独立 Debian 13 实机用 55,918 字节的正式公钥环验证三签 InRelease，7 项原生守卫无跳过，客机正常退出 0；Windows 230 项规划器退出 0，其中 54 项 Linux 专用跳过。完整安装守卫、宿主安装脚本与分层部署守卫通过。完整系统更新、重启后数据库恢复与客户端故障验收仍待新签名包实测。[旧版拒绝回执](https://github.com/masta-lee/mastaincus/actions/runs/46136722308)

Debian 历史包取证修复：5bafea47 已用原发行身份完成 [30 项源码 CI](https://github.com/masta-lee/mastaincus/actions/runs/46141688892)、[17 项双架构候选验证](https://github.com/masta-lee/mastaincus/actions/runs/46141689465)和实际双包独立核验。新包在 Debian KVM 首装通过；执行 E03 时旧公钥环误拒已消失，随后历史包查询拒绝官方索引重定向。修复仅允许已签 InRelease 所列 Packages.xz 精确 SHA256 的同源单跳形式，并使用本机已安装软件包的 dpkg 文件清单时间定位候选快照。两份真实 Debian 13 u4 包分别在 5.822 秒／5.986 秒内经 8 次请求取得，签名、索引、包版本架构、完整 SHA 与维护脚本均通过。Linux 原生 9 项专项无跳过；本机模拟器在线取包曾超过原 20 秒，新来源完整 KVM 事务继续验证。[原拒绝运行](https://github.com/masta-lee/mastaincus/actions/runs/46143414546)

独立验收还剩 S11／E03／E04。B1 R12 已在原盘核完整 26,085 文件和 1,180 链接，独立与原签名包的 25,744 个文件逐一匹配；额外 341 个均为封存的 Git 文件。原迁移程序随后返回 P3009，指向 20260712220000_drop_flash_sales 的失败记录；QEMU 正常关机、退出 0，原 3116 备份尚未传入。PG R24 的源端 4/22 已通过，含原数据与大对象及四份原生 dump；目标还原的数据库共享注释核验待闭环。见[PG 实机台账](docs/security-pg-native-resume-2026-11-27.md)。AMD 宿主已实测 helper 安装后唯一变化是新建 /etc/machine-id；旧内核、启动文件、模块、fstab 和五项既有管理身份一致。Debian 13 实机已观察到默认 networkd 路径被原保护拦截，静态 IPv4 对照通过原生资格。Debian 独立 KVM 初轮在 90 分钟到期时没有任何通过身份校验的 guest 阶段回执。签名包下载与验签通过，运行时事务未取得验收结果。此次修正明确系统盘启动顺序、网卡 MAC 与 NoCloud 配置，记录固定的 Linux／cloud-init 启动阶段；8 分钟无首个回执即以具体阶段失败。详见[原运行日志](https://github.com/masta-lee/mastaincus/actions/runs/46127289729)。

- 实际双包：同一31b10f94来源，AMD64完整tar为221404915字节／c96a13d95354014562a0ea583b34f04f176cec931c4fe0632ec6c1a0a7fbd21a，ARM64为220452011字节／d5c442f76baeea4e441932dd43ba439d2ee850e87f0b620178e76072ce6e9769。两份API digest／大小、原公钥签名及4反控、321份完整源码、8个ELF及两组件21文件签名、权限／祖先／链接／完整gzip和双零尾均通过；根独立核终态和两报告SHA。仅RAM归档，C盘小证据381113字节。首轮审计器变量覆盖失败已修且保留；这不是正式发行或生产部署。
- PG R15：两原身份和就绪全核通过；首次8秒systemctl start查询超时后，初始循环按实际active状态再次完整核同进程／配置／OID，未重复start，随后执行exact continue和真实source重启。重启后的单次fixture调用再次超时便退出，22次worker与native controls均0、finalPlan未创建。完整私有两流／退出及原B最终保护保留，两原进程句柄和端口收口；实际累计source10／target8。R16仅在原300秒fixture预算内观察已提交的原unit，再全核原native进程／SQL，保留原8秒查询超时事实。
- 内核R3：AMD在实际QEMU265.887秒完成原pin认证，随后原APK helper安装成功但严格boot／modules／identity／fstab比较拒绝。原短路判定未保存after组，当前不能猜哪组变化；原finally也未保留shutdown／waitStopped具体异常，因此没有正常guest关机实证。原进程均停、端口释放，失败盘与所有原日志保留。新R4仅先补具体变化组／完整退出／收口原因及只读postfailure诊断，不放宽保护；ARM尚未执行。

- PG R14：实际读回source的start.conf为空0字节，target为auto、317字节，权限和完整SHA均与原database-proof一致。原冻结Matrix重启后立即查询，缺少对未自动启动原服务的就绪步骤；只启动本次会在下一次重启再次失败，不能用外部并发抢跑补齐。原stop自然0，原B最终保护通过，两原QEMU均exit0、句柄关闭、端口释放，原disk/seed保留；没有SQL、worker、service或配置写入。R15仅补真实重启后核原身份并有界启动原既有unit的隔离fixture步骤，继续保留API内部实际stop／产品恢复startCount=1；不把fixture就绪当完整上游系统补丁激活通过。
- 内核库存误拒：真实 APK exit 0，206 条 stdout 全部有效，两行损坏全局缓存警告被旧 command 拼入包名。新代码只让库存读取消费 stdout，两流仍受共同 4 MiB 上限，非零、无效行、超时和遗留子进程保持拒绝。Linux 89 项自然通过，294.734 秒；原后端 PID93844、PG88982、boot/包库/防火墙与上传输入保持。原始日志 SHA256 为 9b3a6de3a3679e216ef696d90639244b3491eeaaa2d0f4ada7faee8ff6715471。
- PostgreSQL R12：原身份与 intent 通过，缓存修复实际执行后在归档格式审核被拒。真实已缓存 Ubuntu16.15 server/client 为 control.tar.zst/data.tar.zst；client SHA 与原 APT 元数据一致，18/19为xz，19未执行。22 calls 为0；两原测试进程已收口，额外异常被旧工具泛化且未保留详细主因，不能猜测。后续先修产品解析与完整私有错误记录，再绑定实际已耗5次及必需3次的新有限范围；不改旧失败或产品30/8/20秒。
- Debian13 B1：原420/120资格已通过；首次正常安装在创建systemd服务阶段触发1800秒工具超时。普通完整签名包升级续接随后进入备份／提取，但原7200−230工作窗到期，broker及调用器非零，自己的QEMU被强制收口、端口释放；不能记正常关机／首装成功。原disk的FileID、seed/key/prepared保持，当前5512560640B、SHA0887871d…独立留存，原3116从未读取／上传。新入口正修精确超时绕过预留关机路径的问题，并从这份真实stop锚继续；不改历史失败、原包／身份或预算。
- 仓库文档：68d96160 的 CI 检出精简时漏保留更新来源、单后端和 README 部署契约。操作手册已纠错推送；README 已补回必要操作说明，split-deploy-config、security-config、repository-source 与部署文档守卫全部通过。d4119e62 文档站运行 46058208787 的构建/部署均成功；其他源码 CI 与预览按各自实际 headSha 继续跟进。
- LO 恢复：297889f6 的完整预览已成功；e4d75a94 双首装再次实际通过多页／空LO原OID、原生读写／删除、自动恢复续接与损坏内容拒绝，ARM PG16、AMD PG18。原主控3116备份及独立完整拒绝场景仍待，17/20闭环统计保持。
- CI旧包下载：e4d的唯一失败在下载v1.8.14前置步骤，日志为release not found，尚未进入该场景的旧worker。47accbab同提交完整预览已通过，原对应AMD迁移原子布局场景实际下载、SHA和旧worker升级均成功；有限重试的异常分支由实际Bash故障控制验证，坏SHA不重试或放行，耗尽仍失败。
- PG R13：完整20源、两角色包及数据库准备和source真实重启／原身份通过；随后原Matrix在native PG API退出／两流门禁失败，原22调用仍0。原guest两流／退出未落地，不能猜具体根因。原finally正常收口、端口释放，完整B／Windows保护通过；实际source7／target6次boot。新具名诊断先补完整私有回执，明确原8失败范围及后续source10／target9有限总范围，原Matrix4／3次attempt／72小时与产品30／8／20秒保持。
- 内核H/D：AMD原normal入口实际启动后在SSH连接失败，未执行诊断或产品动作；自有QEMU强制收口，原盘及FileID保持，不记正常停机。新r2有界握手观察与严格pre-key判断41项接口控制通过，AMD原生只读plan通过并明确旧forced stop；两架构实际四阶段仍待。程序源码87f8、原3600秒scope及产品8／20秒保持。
- B1后续：上一同盘入口SSH原pin认证成功，原120秒完整资格中的cloud-init等待子命令90秒超时，未进入repair或读取3116；原QEMU正常关机、自然0、无强制清理、端口释放与原FileID保持。已根审R3先在原420秒内核真实cloud-init状态，再执行完整120秒资格，并在动作前复核实际QEMU与540秒界限；24项实际函数控制自然0。原7200／230、worker30、同版签名包及3116隔离门保持，实际恢复结果仍待。
- 本机空间：清理18份与保留tar／sig逐成员相同的ZIP外层（3959432764字节）、4份与原正式包SHA一致的下载副本（856899050字节），以及最后4份逐成员／CRC核对一致的旧ZIP（879892492字节）。合计5696224306字节；第三批通过已核原文件句柄删除，全部原tar／sig／审计／盘／seed／key与当前输入保持。三份清单和实际结果留在logs/security-cache-cleanup-20261128-r1／r2／r3。
- Zstandard：产品680e1bb4…、测试cd192ba2…；Linux10/10、零skip、2.939秒，原client/server两包SHA与已认证Ubuntu归档一致，分别解析266/1476条真实manifest。使用已安装同架构root库的已开FD，保持64MiB窗、8/128/256MiB输出、单frame和原tar/签名审核；原B后端/PG/boot/包库/防火墙与身份前后全同。私有验收JSON SHA256 b3cf5710a45d21f1d0bb7c01316b5a61d5a44b485cef94514361b49eced2137e；这不等于22场景或生产已部署。

详细当前证据见[实机进度](docs/security-validation-progress-2026-11-27.md)、[PG接续](docs/security-pg-native-resume-2026-11-27.md)及[内核检查](docs/security-host-kernel-validation-2026-11-27.md)。原始日志、密文备份和凭据留在仓库外私有目录，不上传源码仓库。

## 接下来的顺序

1. 本批v1.8.15发行及ARM正式安装已完成。继续首要网关／恢复目标时先读OWNER_REQUIREMENTS及最新证据，原B1正常停止盘／45次、R43未消费和原失败保留；核唯一执行人及有效新入口，不重放已消费的restore／旧升级任务。
2. 云OSS、A整机完全失联、公网DNS及原宿主自动重连仍未实证，保持owner既定边界及恢复保护；隔离模拟或本版发行不代表这些场景完成。
3. E03已过双架构完整演练，继续验原systemd service／自然timer自动资格、幂等及held／坏回执拒绝；E04双架构实启／回滚已过，生产自动许可仍须实际范围验收，不重复已过不变分项。
4. 原生产主控任务68及指定账户95.00回归沿用历史证据；本批没有生产OTA。生产生效、失陷系统可信重建及身份轮换继续与源码、发行及测试机证据分开记录。

本阶段 owner 已明确采用真实主控备份保存本机后的隔离模拟。真实阿里OSS传输、A整机失联后公网原宿主重连、独立备用/切回、千台/72小时与外部生产存储等未做范围继续单列，不冒充本轮模拟通过。

历史台账原文 SHA256：7c44ef5710320559ce4139e104c528f87fafd5d15148c404339ef9fdb261da67。Git历史、原稳定tag与资产均保持。
