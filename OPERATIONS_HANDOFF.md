# MastaIncus 操作与发行手册

2026-12-19 v1.8.29完整发行完成：产品121c997937108bd9904bf65700212299c922b1a1，PR6/7/8安全快进main；分支50385104346/main50390504591各30/30，原生SSH50385104299为11/11，候选50385192000/正式50398106262各141成功+1预期skip，92原面板/42原Agent/双首装含隔离备份恢复全部通过。annotated tag2d0629e819769a4b39d5736b961a58f063294ed1固定同源，Release488576928于2026-12-18T23:04:18Z（北京时间12-19 07:04:18）公开。两包各327源码/29编译/8ELF/3183有界链接/root权限/完整gzip-tar及原签名/负控独核，匿名八资产/API digest-size/两OTA/latest和公开包与审计原件相同全部通过。Agent26/source36703efd/11输入与原四ELF保持，原v28标签及正式来源拒绝不覆盖。单图2MiB、#254 peer原端口/相同候选失败退避/安全续接、安全审计12项、Host原密钥密文/HMAC/seal与旧读取/OSS staging已交付；原客户账务、可售/维护/租约和单后端保持。未生产OTA/SSH-DNS改写/恢复/宿主客户操作，owner自行正常成套更新；真实云OSS/A整机失联/公网及B1/ARM/hold/72h/OCIWorker边界保留。收尾只脱敏文档，不改变产品/tag/CI/资产来源。详见docs/release-v1.8.29-validation.md和docs/security-audit-remediation-2026-12-18.md，专用PG55454/PID16216已核原数据目录/端口并正常停止，原数据与日志保留。

2026-12-19正式v28来源检查拒绝，转正式v29：f77f6fb0分支与main CI各30/30、完整候选50366019746 attempt2为141成功/1预期skip，92原面板/42原Agent/双首装全部通过；原两个候选及一个main检出网络失败日志/状态保留，原同SHA重试成功。v1.8.28 annotated tag297cd08efe97d0d7814792f2f2f8ec39b39e483e固定f77，不移动。正式50381137518在Agent正式目标verify被拒：prepare-formal-agent-preview的retainedSources只列24/25，漏原Agent26/source36703efd；本轮只发面板，Agent26和11输入不变。原Agent17失败完整日志及全job快照已保全，取消旧正式余量，v28未创建Release/未生产应用。只补26固定来源，保持远端tag/原publisher/11构建输入/签名/普通文件及原ELF验证，增加26正负控，实际Git原tag与11输入已通过；面板源版本升29，原v28标签/资产不覆盖，v29双端/后端构建、两端类型、路由/三语/dist边界、来源名册及负控均0；实际原26四ELF/publisher/签名完整准备流程通过，11构建输入不变。完整新SHA CI/main/候选与正式v29随后核。

2026-12-19 441源码已交付main，分支CI50355229012为30/30、Alpine SSH成功，PR6于18:26:33Z合并，main完整SHA44128886618ac0a343f69691681edf39fa07a231，mainCI50360448575仍核。两实际候选包各327源码/29编译/8ELF/3183链接/root权限/完整gzip-tar/原签名及负控通过。候选50355280521已有107成功，仅2首装在显式旧格式的独立PG归档校验失败：verifyDatabaseBackup把现场新Host marker套给不含hosts表的旧归档。正常备份仍按现场marker强制；只为内部显式allowLegacy旧格式使用归档本身版本/已有seal，不继承现场新字段要求，所有已有Host及非空Auth seal仍核。当前/旧格式8组合的真实函数路径/顺序守卫与原备份/客户保护、server类型/构建通过；两首装之前的真实自然runtime/保持原PG/后端/身份/财务实证已过，不将整个首装改记成功。后续新SHA/CI/main/完整候选与正式28继续，原失败保留、生产操作0。

2026-12-19 9ad完整终态与最小修复：源码CI50340234224在北京跨日后security-audit-http按UTC日期查业务Asia/Shanghai日导出失败；已改按真实请求记录createdAt的业务日选择，真实PG/HTTP完整安全流程通过。候选50340602075为109成功/32失败/1skip，原完整ZIP4171846B已保存并逐job分类30基线权限/2恢复名单，未分类0。首装/恢复单独白名单漏zzzz配置导致PG停止后续接受阻，检查和恢复现共享原精确五文件名册，内容/哈希及原单后端/DB保护保持。旧凭据验证root重复初始化将baseline写成root600导致重启EACCES；现重复有效基线只核所有seal、不替换文件，首次写入按原财务目录属主保持0600；旧SDK验证以实际incudal身份/原应用目录和受限环境运行，保留root状态文件私有。310系统/163控制器与原来源守卫、实际CSV、1000凭据/inode-owner-mode-time、鉴权/OAuth/安装会话、server类型/构建全过，79/9 Windows原生skip及root权限恢复由新Linux候选验证。原三指纹同步精确334e.../False ac37...438067B/worker0030...，全部旧budget绑定及未知代码拒绝不变。新SHA全CI/main/完整候选/正式28继续，生产操作0。

2026-12-19固定诊断来源指纹续修：87044f01503d7479b8e7dced3541e833c15c49c9的原生SSH50331615638成功，源码CI50331615743为28成功/1诊断来源守卫失败/1构建skip；完整候选50332366452在AMD全套270的controller-runtime-lab同因失败，原日志保留。精确后端策略改变了库存源码指纹，诊断budget名册和test-only native worker的固定来源/长度及adapter worker指纹未同步。现仅补已审CBC203...源码及False规范化300df.../438193B，worker caeebbd...；原五份来源、模块/函数/闭包/时钟绑定、12请求预算及单布尔AST变化/未知源码拒绝保持。完整controller/原生163项通过，9 Windows原生skip，来源/原Agent输入守卫通过；无产品服务/维护许可放宽、生产操作或正式tag。新SHA CI/完整候选/main及v1.8.28继续收口。

2026-12-18 e353完整终态与续修：分支CI50316059199为30/30成功，原生SSH50316059188为11/11。完整候选50316361513为103成功/38失败/1预期skip，所有失败日志已保全并逐job分类：2首装的E03 backend_service_policy不识别新zzzz-host-credentials配置；28原worker后半程回退后第二次before重复插入同名凭据宿主；8个v27起点缺独立原包摘要名册。仅登记精确root受保护配置，内容/哈希及原后端角色/入口/35min排空保持；重准备复用原ID/密文/票据/期限/seal，拒绝未知记录或归属变化；加原v27双包固定摘要、sig复制及真实CLI，旧名册不放宽。完整系统守卫309通过/79 Windows原生skip及6实际安装器配置负控、真实PG加密fixture二次复用/1000宿主、来源/签名/CLI守卫通过。e353双实际包各327源码/29编译输出/8ELF、root权限/3183链接/完整gzip-tar/原签名及负控独核通过；不把资产合格或103项成功当完整发行，新SHA完整CI/候选/main/正式v28随后核，生产操作0。

2026-12-18发行输入续修：原c182候选50307255713最终47成功/8失败/86取消，两个首装及六个原旧worker失败均为GATEWAY_CONTROLLER_PROVISIONING_REJECTED/server-version；原server/package.json65550B超过受信65536B。2b64候选50310101952为41成功/2首装同因失败/98取消，全部日志保留；原普通取消未终止always矩阵，已定向force-cancel旧来源。本批只缩短两条新增静态tsx守卫命令，元数据65522B，新增发行前预算检查，原JSON/签名/权限/身份边界保持。2b64源码CI50309960543的已付到期续接失败是未登记临时TLS路径；补续费/IPv4代理夹具PANEL路径，实际PG/TLS两流程、来源/元数据/静态守卫全过，原客机/付款/重放/换址保护保持。新SHA CI/双架构完整候选及正式发行随后核，未生产操作。

2026-12-18第二轮CI续修：c1820f142d9c69c4bff3df750bd80c0dc3e4e05c的原生Alpine SSH50307221644为11/11成功；CI50307221624仅机器池0分片在模拟默认恢复连接时因旧fixture.crt/key路径被白名单拒绝，原日志保留。只将该非TLS模拟夹具改用panelCertificatePaths，原产品/身份/客户/权限与设备路径拒绝不动；本地8槽及1槽恢复、后续管理修复/原安装会话/两换机恢复/销毁验证码全部通过。c182完整候选50307255713的双包和Incus构建已成功，因已修夹具导致来源更新请求取消原在途矩阵，保留已完成结果及取消状态，以后续新SHA重新完整跑92旧面板/42原Agent/双首装；不以旧半轮充当新来源资格。main/正式v1.8.28仍待最终CI/候选/实际资产，本批生产操作为0。

2026-12-18首轮CI修正：工作分支70f669618b3fd101dca003c9cf0c861e8ba1b457已推送，Draft PR #6；CI50294986633、SSH50294987036和候选50295160085均失败，原日志保留。证书白名单按原门槛保留，临时mTLS夹具明确服务端PANEL路径；安全Host bulk只给实际插入行加密/签名，skipDuplicates不采用旧行，返回已有鉴权关联仍核seal。固定TLS身份的已登记私网literal保留，普通用户入口和域名连接期公网检查继续强制。补v27原CLI固定来源36703efd、保留92旧面板场景，恢复各数据库finance状态隔离。修正后server类型/构建、来源守卫、Host bulk/篡改及1000宿主、时钟/磁盘真实PG-TLS、快照/单连接batch/赠送和五终端流程通过；网络三入口50模式通过，Windows首次冷启动CLI30秒超时保留，同代码六backfill及参数负控补验通过，不混成一次全绿。恢复state完整流程也已通过，新SHA CI/完整候选/main/正式发行待终态；没有生产OTA或helper热改。详见docs/security-audit-remediation-2026-12-18.md。

2026-12-18本批面板候选v1.8.28/原Agent26：修复#254换IPv4后peer端口回执遗漏、重复候选清失败/退避、旧升级失败安全续接，同时完成原安全审计12项核对及修复/误判整理。图片单张2MiB；Host凭据使用原密钥密文/HMAC与独立seal，保留原认证/金额v1、原票据/身份和旧回退读取/OSS staging保护。270原全量267通过/3失败，四项补验全部通过；类型/双端后端构建/lint0 errors原664 warnings、实际HTTP/PG/1000宿主/混合3.24/3.25加密恢复/Chrome通过。源Git/同SHA CI/main、92原面板双架构候选/正式资产尚待，生产未应用。owner明确要求一并正式发行，自己更新主控，不单独热改helper或代执行生产OTA/SSH-DNS改写/恢复/客户操作。详见docs/security-audit-remediation-2026-12-18.md，私有PG55454收尾核目录/PID后停止，原长期与真实云灾备缺口保留。

2026-12-18 v1.8.27 / Agent v1.0.26交付与正式发行完成：源码36703efd2be965226f2045c159ff614a8a434880，PR #5/main安全快进同源，分支/main CI各30/30成功，完整候选与正式attempt2各133成功+1预期skip，Agent正式9/9。Release487358415于03:39:16Z公开，原tag与资产不覆盖。两正式包各323原源码/8ELF/权限链接/完整tar-gzip/原签名及拒绝控制独核通过，匿名8资产/两OTA清单/latest通过。3.25双架构真启动/两回退再更新/最终IPv4WG同源资格通过，内存10/10/SSH11/11/Incus14/14/网络2/2通过；混合3.24/Agent25与3.25/Agent26的加密PG恢复/原身份/客户账务/换址保护通过。3.24同生产字节独立双架构资格通过，原367两次ARM仿真失败及正式attempt1回退观察失败保留，不改绿；正式单项补验和发布成功。未生产OTA/SSH-DNS改写/恢复/宿主重装或客户操作，真实OSS/A整机失联/公网/B1/ARM/hold/72h/OCIWorker边界保持。自建PG55453/5732已核身份正常停止。详见[发行验收](docs/release-v1.8.27-validation.md)，下方为此前时点事实。

2026-12-17 v1.8.26交付与正式发行完成：工作分支`codex/onboarding-queue-isolation`修复来源`7b945549`（基础提交`e5efea71`），PR #3。修复接入队列为最多3台并发、每台独立进度/租约/退避，恢复与退役后台去重；原onboarding lease的空宿主使用独立维护lane，有客户宿主保持全局串行维护；管理网络检查优先真实新明文UDP往返，端点相关NAT阻止新元组时要求两端新鲜WireGuard握手、DNS解析一致和固定监听端口。现场已证实#265宿主探针从eth0发出但主控/外部新UDP不可见，而WireGuard握手新鲜、`gate.mv.ci`解析`130.61.72.222`、`ListenPort=58555`一致；09:03 UTC实际阻塞为#95 frankfurt-amd-9的prepared维护。本地server类型/双端构建、接入队列、维护lane、接入续接、管理网络51项及DNS探针26项通过；工作分支CI 50031677638为30/30、main CI 50051606796为30/30、完整候选50041866271为113成功+1预期跳过、正式发行50057631984为113成功+1预期跳过；Release ID 486438123，正式tag v1.8.26指向merge commit c8e15eca。生产仍v1.8.25，唯一127.0.0.1:3001后端健康；本次不代执行生产OTA。详情见[发行验收](docs/release-v1.8.26-validation.md)。

2026-12-17 v1.8.25交付与正式发行完成：修复来源254f5d8c950c9f6cf13313d53c7025aa23c3afdc已通过工作分支CI30/30、原生SSH/真实PG9/9、双架构管理网络2/2；完整候选49909268380 attempt2为113成功+1预期发布跳过；PR #2已合并，main CI49931108576 30/30成功。正式tag固定同来源，发行49935718783为113成功+1预期候选Agent跳过，70旧面板/36原Agent/双首装与Linux265项通过。两实际包各329来源文件、8网关ELF、完整tar/gzip、权限/属主/链接、原签名及负控独核通过；匿名八资产、双OTA清单和latest一致，正式发行时间2026-12-17T08:56:16+08:00。Agent25复用原公开tag/source 34d55aee，11项构建输入不变，不覆盖原资产。候选原单项超时取消、日志无法取得与同来源复验保留；v24正式attempt2及匿名八资产/重发时序也已收口，原失败与tag保持。2026-12-17 08:59:42北京时间只读核验：生产v1.8.23/source 3e2d714108b6，唯一127.0.0.1:3001后端健康；244宿主online，poolFaulted=0、publicIpSyncBlocked=0；春川#251 online、客户102 running，当前IPv4 168.107.24.22。#264 failed/hardening GATEWAY_RECOVERY_BUSY；#265 failed/hardening GATEWAY_DNS_HOST_IDENTITY_CHANGED。本次不代执行生产OTA；正常成套更新主控与网关后另核原接入任务。原身份、客户/账务、租约、维护、可售与单后端保持，独立OSS/A失联/B1/ARM/hold/72h/OCIWorker范围继续单列。详情见[发行验收](docs/release-v1.8.25-validation.md)。以下保留此前时点事实。

2026-12-17 最新续接：现场原v1.8.23把#265旧任务记为GATEWAY_DNS_HOST_IDENTITY_CHANGED，但候选沿原pin的一次root SSH只读加固实际通过，网关原keys/routes/listen保持。新发现是旧失败码会被自动恢复跳过。v1.8.25只给该旧raw码既有原身份只读复核入口；当前确认身份变化继续使用HARDENING_IDENTITY_CHANGED阻断，不接纳新pin、不改宿主安全回执或客户。真实本地PG旧任务/原凭据/attempt/只读续接与明确身份拒绝、两端类型、5项接入守卫、完整源码/原签名守卫和双端/后端构建已通过；新来源CI及完整候选待提交后核验，尚未main合并或正式发行v25。v24标签与已独核的两个包保持不动，原正式轮105项成功、ARM镜像仓库鉴权/AMD限流2失败均冻结，失败项已同tag/source补验，不把资产或局部成功当整轮通过。Agent25沿原公开tag/source复用，仍核全部原构建输入不变，不重新发行同版本Agent。生产04:57只读核验：唯一健康后端、244宿主online、poolFaulted/IP保护均0，春川客户102运行及168.107.24.22保持；#264/#265旧任务仍未完成。详情见[最新验收记录](docs/release-v1.8.25-validation.md)。本次不代执行生产OTA、不单独热改helper；下面保留此前时点事实。

2026-12-17 续接发行检查：198b07b9 同源主CI仍在运行，Agent PR与原生SSH/管理网络已分别通过；原生内存49873736390的2项构建成功、4项压力场景失败，完整日志已私有保全。四项均在真实Agent就绪回执前失败，LXCFS安装但未启动、挂载meminfo不存在，失败后的真实OpenRC启动成功。仅补隔离setup在压力脚本前启动LXCFS、核服务状态与真实可读挂载；原966MiB总预算、768MiB客户限制、期限、原Agent就绪/签名及维护授权判定不变。相关内存守卫与shell语法通过；新来源原生压力与完整发行候选待核。本地265项仍运行，不提前记全量成功；此前无语义化版号的预览49873799773已保留失败原因并取消，正确候选为v1.8.24-test.198b07b/49876332371。main/正式发版继续按owner最新授权收口，生产仍v23，本次不代执行OTA或单独热改helper。

2026-12-17 最新授权：本轮换IP和新增宿主接入修复审视、验证通过后，继续同来源CI→合并main→正式发版；此前main/面板/Agent发行暂停已由owner新要求取代。正式包需覆盖Linux原生、64旧面板/36旧Agent/双首装与实际完整资产，保留原身份/维护/客户/可售保护及升级回滚门槛。生产仍v23；新源码cb884458的Linux网络2/2、相关本地回归/构建及#265单次原pin只读加固通过，不代表现场完成。目标主控通过正常成套更新获得修复，本次不代执行生产OTA，不能单独替换网关helper。下面为此前时点事实。

2026-12-17 当前续接：#265 的默认 SSH 等待已按原身份、空宿主、无占用/租约/维护冲突完成一次 120→30 秒修复；真实 HUP 新监听 root PID/二进制/命名空间核验及原凭据/keys/WG/boot 保持。不要再运行要求原120秒的同一现场脚本。首轮旧 PID 跟进失败、回写原配置、cba7 修复、14 项本地和原生 SSH/SFTP 9/9、第二次现场成功均保留。随后仍有间歇 SSH 关闭及公网未认证连接占位，这不等于接入稳定完成。

只读加固首次登录取得完整 runtime 后，额外登录被关闭使旧程序误记检查失败并再退避30分钟。新加固路径同次核原 SSH pin+认证，非默认原 pin 有界回退；只读保持该次新 root 登录与不变 baseline，更新授权仍做独立后验登录。断连/超时自动先只读续接，不消耗补丁预算；真实密钥拒绝明确阻断/失败。#265 候选只读加固已实际通过，但 AppArmor 仍未启用，维护与接入完成仍需完整新源流程。09caa6b8 Linux 两架构新UDP/丢弃负例/监听恢复/换址全部通过，真实 PG 断连续接与拒绝控制通过；最新全量/CI和64/36旧包矩阵继续。Windows扩展全Python目录能力失败保留，以Linux核验，不去掉目录安全。

生产仍 v23/原唯一后端，#264 failed、#265 queued；不单独热改网关 helper，原面板和网关 source hash 必须配对。保留原任务、SSH/WG/Incus 身份、客户与库存保护；不能循环手点retry或清安全/维护/可售门禁。main、正式tag/Release/Agent25和生产OTA继续暂停。完整当前证据见docs/release-v1.8.24-validation.md。下方为前述时点事实。

2026-12-17补充：#265在后续同来源只读复核中又出现一次GATEWAY_DNS_HOST_UNREACHABLE；首次通过不能证明SSH拥塞已经稳定消除。该次失败保留，继续核未认证连接压力与安全修复，现场接入仍未完成。

2026-12-17本轮接入修复：已实证新UDP需网关先发才能进入同一新tuple，候选沿原SSH pin协调socket就绪后发独立启动token，仍严格验真正入站挑战/响应nonce、原固定监听与最终同端口回执；不是放行旧WG或只凭预热成功。#265原SSH同次指纹核验+认证能成功，日志89次MaxStartups/88次drop；正常probe移除前置未认证扫描，非默认原pin才沿有界扫描回退。两台候选只读SSH/UDP检查通过，原身份/routes/key/listen保持；生产还未替换代码或完成加固。不能单独替换生产网关helper：现有维护协调还核它与原面板来源hash相等，必须保留同来源和原身份门槛。

完整本地265项已全绿，最新PG续接/维护/Bootstrap、UDP/pin/有界进程、类型/双端build及前端/源码守卫另通过；旧失败保留。先推已验证工作分支并核同SHA CI/Linux原生/完整旧包矩阵；main、正式tag/Release/Agent25与生产OTA继续暂停。不要因候选只读检查通过、排队或成功文案宣称现场完成，不循环人工retry，不手清可售/维护保护。详情见docs/release-v1.8.24-validation.md，下面为此前事实。

2026-12-16本轮接入修复继续，正式发行/main/生产OTA保持暂停：已实证#265原加固失败与PG `55P03`/4128维护锁等待同刻，#264旧临时检查失败曾退避30分钟；同生产后端UID的原Incus mTLS与原网关只读检查可取得有效回执。#265原SSH指纹可匹配，但公网未认证连接触发宿主`MaxStartups`，多算法扫描曾仅返回其他算法而被旧代码误认身份变化。源码补结构化争用/连接分类、逐算法有界核原pin、旧失败空宿主只读续接、旧长退避一分钟复核和公平分页；维护忙不覆盖健康回执或延迟其可售。独立PG维护与原接入续接/客户占用/原租约/一次重启保护通过，完整最终测试/构建/同SHA CI仍待。现场仅沿已安装v23原后台重试处理器续接#265原任务（200），启用并通过原财务/认证baseline，原身份/凭据保持，唯一后端PID3944825及版本保持；尚未声明两台完成。证据与范围见docs/release-v1.8.24-validation.md。

2026-12-16 owner最新安排：先暂停正式发版，完成换IP修复后登录主控查因，再修madrid-amd-1持续排队与madrid-amd-2安全加固失败。换IP72c5400c已提交推送并通过本地类型/双端build/真实HTTP-HMAC-PG/Go与三语浏览器；同SHA Agent非发布预览通过，CI与候选被未同步的当前旧包验证清单守卫拦住，原日志保留，尚不称全门槛通过。当前未正式tag/Release/Agent25或生产OTA；会自动发Agent的main推送暂缓，原身份/客户/可售/维护与恢复规则保持。后续只读取证再定最小对接修复。

2026-12-16本轮当前：按owner最终确认，v1.8.24/Agent25沿原Agent和本机IMDS监测双栈地址，不接入或配置甲骨文云账号API；额外云账号范围已撤下。春川客户新IPv4已沿原peer/原同步恢复且真实客户SSH通过，原身份/实例/账务保持，生产仍v23。新代码已通过独立HTTP/HMAC/PG换址/删除/身份锁、Agent双栈及三语言手机/桌面空当前IP浏览器验证；购买结果复用地址显示，不公开旧地址。最终全量/构建、同SHA CI/双架构候选/main/正式资产继续，尚未提交或发行，不自动生产OTA。本机QEMU原生probe超时保留；IPv4双通道失联无法无证据确认云端删除，原不可售/维护/身份及灾备长期边界不放宽。详见[v24验证](docs/release-v1.8.24-validation.md)。

2026-12-16当前：v1.8.23正式/公开8资产/原签名/latest和完整双包通过，产品Source3e2d7141；分支/main30/30，候选/正式各95成功/1预期skip，58旧面板/30旧Agent/双首装通过。主控原正常任务78完成v22→v23，实际完整Source、唯一健康后端PID3944825/127.0.0.1:3001和原seal通过，DB迁移前备份/迁移/DB支付就绪未跳过，仍flat部署。已补齐的242保护不全池重新排队；原唯一后端、原队列和恢复/维护门禁保持。原端口/配置hash/boot/控制及宿主身份、root-only状态绑定、helper/服务/握手全242更新前后实核保持；27客户运行、UUID/PID/host boot/MAC/IPv4和账务保持，ULA/显示变化与实际原NAT目标另审。当前215可售/27已分配/不可售0/open告警0；一次独立网关读取失败导致IP保护短时变化及自然恢复如实保留，不手清门禁。完整证据见[v23验证](docs/release-v1.8.23-validation.md)，下方为此前事实。

2026-12-16最新：v1.8.22正式/公开8资产/原签名与完整归档通过，产品Source81d8b275，主控原正常任务77成功、实际v22/Source、单后端health/seal及DB/支付就绪通过。242原身份/配置与27客户运行/UUID/PID/boot/MAC/IPv4和已核账务保持，动态ULA变化另审；更新窗口短时库存就绪变化不能隐去。存量原队列补保护在做最后实机核验，首轮179成功/63临时网关锁失败由原后端串行重试；对应自动退避修正版v1.8.23在准备，不移动v22或Agent24原tag。详见HANDOFF顶部及[v22](docs/release-v1.8.22-validation.md)/[v23](docs/release-v1.8.23-validation.md)记录，下方为原时点事实。

**独立Node运维写入前先启用原保护**：导入prisma后须确认现存财务/认证baseline，并调用initializeFinancialDatabaseIntegrity()完整验证，才可调用原写入函数。仅导入prisma时保护尚未启用。此次工具遗漏造成已知队列回执缺失，已依据原备份/原签名和严格已知写入限定补齐，其他数据/保护保持；不要重置baseline或重签未知内容。凭据、原始日志和备份只留仓库外。批量网关临时锁不得删除或绕过；沿原唯一后端/原队列退避，不另起dispatcher。

2026-12-16本批最新授权仍为完成宿主修复后正式v22及正常主控更新。9c937aa0分支/main各30、完整候选52原面板/30原Agent/双首装通过，首轮ARM首装30分钟取消与单项补验保留；两包独审通过，但未正式发行/部署。当前再补正式Agent24来源复用校验：旧tag固定272580cb，11项Agent/Incus构建输入一致才复用原签名ELF，publisher与原生目标来源保留原SHA，候选仍绑定当前SHA。首装CI整体40分钟承载真实两轮10分钟定时器/恢复/排空，不改变任何产品/原worker期限；新收尾SHA须完整再验。旧v21额外#56/#51/#171/#172只恢复原运行端口、原维护自然验收；242在线、27客户原pin实际Running，原告警自然0。revision0旧域名actor缺失，正式正常OTA后用完成更新的当前admin通过原批量队列补齐，不直接写库存/告警/身份；4并发与任务忙暂缓保持。详细证据见HANDOFF顶部及[本批验证](docs/host-udp-alert-recovery-2026-12-15.md)，原长期/OSS/整机/hold等未验范围不变。

2026-12-15宿主UDP/告警本批当前授权与事实：owner已允许主控/指定宿主最小修复及代码交付；#109/#50/#263只恢复原WG运行端口，原维护自然通过且精确库存available，客户/预占/在途0、原身份/配置/维护材料保持。旧部署未恢复告警23:53为3，新告警修复尚未部署。源码v22/Agent24已补端口持久化、有界恢复、初握手及内核/AppArmor新维护预检、扫描每条时间和capability升级；对应最终本地/PG/浏览器/Linux私有样本通过，263全量Windows矩阵仍在跑，Git/CI/正式资产与生产代码生效另核。当前v21真实签名原包双架构三场景进入候选验证，仍未自动新tag/Release；不得现场复制源码、重新seal或跳过DB/支付就绪，原唯一后端和客户/身份/维护保护保持。见[本批验证](docs/host-udp-alert-recovery-2026-12-15.md)及HANDOFF顶部；下方未授权/未实施为旧时点，不覆盖本段。

2026-12-15「未恢复7」只读诊断：页面与TG使用相同未结束离线告警台账，不是库存或修复任务计数。实际7台当前Host/Agent均在线、心跳约31秒前，6台心跳晚于扫描整轮开始时刻158–733ms，源码及实际部署用该旧时刻作fresh上界，错误清空恢复观察，另一台仅本轮进入候选；因此七条一直未关闭。应修每条检查时间基准并保留原严格连续/未来样本拒绝和事件历史，不通过重启正常宿主或改可售/清表处理。当前未修源码/生产、未发送消息，原件只在仓库外host-alerts-readonly-20261215，详细事实见HANDOFF顶部。

2026-12-15 #109 `saopaulo-amd-7` 新增只读现场检查：owner提供现有密码后沿原SSH pin从公网读取宿主，6.18.68新内核/Agent/WireGuard/Incus均运行，实例0。重启后WG监听由40774变为57841，域名及两端登记身份正确；双端抓包与两个最小UDP对照证实旧源端口可到网关、新UDP源端口无法到达，原维护仍waiting-boot。具体云安全规则/连接跟踪原因未读取，保持此未确定范围；先核UDP51820新连接与源端口规则，不通过强改可售/身份/原维护材料替代修复。本轮未执行修复、重启、配置/云规则/数据库或产品源码变更；临时公网SSH公钥pin文件已移除，现有密码与原始证据只留仓库外 #109 专用受保护目录。完整结果见HANDOFF顶部；本轮三份台账仅本地，不延用源码Git交付授权。

2026-12-15本站安全输入修复已交付 main，产品 `de68f0a5a7d8b6edd32d1f190546c7fd12338c07` 远端已核，分支/main CI 各 30/30、失败步骤 0。登录 TOTP 持久防重放、邮箱反馈与发码保护、充值正文/金额边界及必要脱敏审计的 PG/HTTP、原支付/认证、最终双端后端/类型守卫和 60 组 Chrome 均通过；Windows installer 超时保留，同 SHA Linux 原 66 控制通过。新 MFA 表随既有迁移链部署，本次未执行生产迁移/OTA；专用测试 PG 正常停止、浏览器关闭、证据保留。收尾仅脱敏文档，产品成绩仍归 de68；版本仍 v1.8.21，正式资产与生产保持原证据。详情见[本批验证](docs/auth-mail-recharge-hardening-2026-12-15.md)；宿主可售、库存、身份/签名、心跳/维护、客户和历史余额保持。

2026-12-15本批正式发行完成：面板v1.8.21于北京时间04:30:07公开，配套Agent v1.0.24，固定产品来源`272580cb85ee18bad8dec424eb56adf5322d6023`。分支/main CI各30/30，正式49376879870为83成功/候选准备skip，46原面板/30原Agent/双首装及Linux262/262通过；正式双包/八面板六Agent匿名资产/原签名/完整归档/双OTA与四份正式最新原生回执已独审。GitHub latest及tag完整来源已核；收尾只追加脱敏文档，产品证据仍归272，不归文档提交。未执行生产OTA/SSH/DNS/数据库/宿主客户操作或历史补款，原长期/失败/灾备与清理边界保持。最终来源与状态见[本版验证](docs/release-v1.8.21-validation.md)，下方为此前时点记录。

本轮新增正式发行授权：owner要求本批全部修复完成后发布新版，候选为面板v1.8.21 / Agent v1.0.24。手机宿主菜单、工单钱包退款、原生夹具修正及最新20/23旧包升级矩阵继续在独立工作区验证；源码Git/CI/main、候选双架构包、正式发行与公开资产分别核证，未达门槛不报告发布完成。该授权不包含生产OTA、SSH/DNS、数据库、宿主/客户操作或历史补款。最新进度见[本版发行验证](docs/release-v1.8.21-validation.md)。

2026-12-15工单退款收尾：真实完成后刷新当前工单客户余额、显示已删除；退款时间固定受理时刻，重试不扣等待时间。当前恢复校验支持明确的日折v2但仍核钱包账本，原v1/回滚读取和宿主核验保护保留。冻结源码类型/守卫/双端后端构建、PG/mTLS及Chrome/实际工单HTTP均已通过，Git/CI/main与新增原生样本终态另核；不扩大为正式发行、生产补款或OSS实机恢复。详见[本批验证](docs/ticket-delete-wallet-refund-2026-12-14.md)。

2026-12-14工单钱包退款本地修复：工单只保留单一删除入口及仅删除/删除并退款弹窗，初装费不退，30天日折用实际小数天并截取两位；全部入用户钱包，包括原第三方付款。本地原删除/新增钱包、类型/相关守卫、真实浏览器及构建按独立证据验证，继续既有源码Git/CI/main；不连接或改动生产、不补历史客户钱、不正式发行。新日折任务版本2由旧v20读取器拒绝，原库存/身份/可售/维护规则保持。全项目UI禁止不必要的辅助标签/流程介绍，统一规则见AGENTS/OWNER/HANDOFF。详见[本批验证](docs/ticket-delete-wallet-refund-2026-12-14.md)，源码终态随后另记。

2026-12-14机器池UI交付终态：debc0fade4d636a6d85d5b698aeddd9c1fa5b958已安全快进main并核远端SHA；分支/main CI各30/30、失败步骤0，新增地区菜单滚轮/原轮询及状态行距真实浏览器回归通过。只收尾脱敏文档，CI成绩仍归debc；正式v20/Agent23与生产保持原事实，原长期/OSS/整机可信边界不变。后续工单删除弹窗与小数天日折退款已获owner明确实现要求，尚未包含在debc，不做旧客户现场补款。见[机器池验证](docs/host-pool-region-filter-2026-12-14.md)及OWNER_REQUIREMENTS。

2026-12-14机器池UI本地验收：顶部地区改为一个可搜索、按机型分组且限高滚动的菜单，原15秒/3秒刷新保持交互；管理按钮左侧状态统一20px文字行高/4px间距，手机加固入口保留44px。完整真实浏览器/三语尺寸主题、相关类型守卫/双端构建与人工复核通过；本轮只继续源码Git/CI/main，未改可售/隔离/维护规则，不连接或操作生产，不正式发行。原失败及所有未验边界保留，终态另核。见[机器池验证](docs/host-pool-region-filter-2026-12-14.md)。

2026-12-14本批源码已完成：最终产品5002dba087bb1a389976a08f8aa428b5833fd34c包含正文入场/断连清退与换机先地区后宿主，安全快进main且远端SHA已核。分支/main CI各30/30，main Agent8成功/发布skip；前序外部APT源失败重试成功，原失败与验证日志保留。专用PG/浏览器均正常关闭，生产未连接或修改，正式资产仍原v20/Agent23；源码/CI与生产分开，系统级菜单内滚轮未单独实证及原长期/OSS/整机可信边界保持。收尾仅脱敏文档，CI成绩归产品5002。详见[正文证据](docs/agent-request-admission-2026-12-14.md)与[换机证据](docs/host-replacement-region-selection-2026-12-14.md)。

2026-12-14管理员换机：先选具体地区再选该地区宿主，4秒刷新不禁用正在操作的菜单，最新失效资格仍阻止提交；真实浏览器/三语三尺寸双主题及隔离PG原换机/恢复、类型/守卫/最终build通过。仅源码Git/CI/main交付，正式/生产仍保持原部署；前序CI的Runner软件源403保留，CI临时夹具按既有模式只使用签名官方Ubuntu源。详见[换机验证](docs/host-replacement-region-selection-2026-12-14.md)，同SHA CI/main终态成功见上方。

2026-12-14当前批次：Agent/Public API正文入场保护、流式摘要与正常心跳预算在独立源码/本地PG和HTTP完成，千台重连及原维护/机器池/公开写入通过且0新增不可售。只继续既有源码Git/CI/main交付，本轮不正式发行或连接/修改生产；完整结果和保留失败见[正文入场验证](docs/agent-request-admission-2026-12-14.md)。后续源码/CI终态成功见上方，原正式v20/Agent23及既有长期未验范围保持。

2026-12-14源码交付：本批OAuth当前授权与Go1.27.5修复在security-scope-go-update工作区完成，产品2780411f已安全快进main；分支/main CI各30/30，Agent两条各8成功/发布skip，完整预览73成功/发布skip与40旧worker/26旧Agent/双首装及实际包独审通过。详细见[修复验证](docs/security-scope-go-update-2026-12-14.md)。收尾只提交脱敏文档[skip ci]，产品CI与包仍归278；正式版本仍v20/Agent23，生产主控未连接或修改，后续正式版须补v20/Agent23原包起点。

先读 [OWNER_REQUIREMENTS.md](OWNER_REQUIREMENTS.md)，再读 [AGENTS.md](AGENTS.md) 与 [HANDOFF.md](HANDOFF.md)。当前状态集中在HANDOFF；本文件只保留操作入口、边界和流程。原完整阶段记录保存于[历史操作台账](docs/archive/handoffs/OPERATIONS-through-2a0309c0.md)。

## 维护来源与正式资产

唯一仓库：[masta-lee/mastaincus](https://github.com/masta-lee/mastaincus)，PUBLIC，默认main。最新正式[面板v1.8.21](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.21)与[Agent v1.0.24](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.24)固定产品来源`272580cb85ee18bad8dec424eb56adf5322d6023`，正式面板49376879870为83成功/候选准备预期skip；分支/main各30/30、46旧面板与CLI/30原Agent/双首装、双包与八面板六Agent公开资产/原签名/归档及双OTA独审通过。包含工单删除与钱包退款、换机与地区筛选、手机宿主菜单、状态行距及已并入main的安全/通知修复；原可售/隔离/身份/维护规则保持。仅源码与发行，生产未更新；见[v21发行验证](docs/release-v1.8.21-validation.md)。

2026-12-13历史正式[面板v1.8.20](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.20)与[Agent v1.0.23](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.23)固定产品来源`771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4`。分支/main源码CI各30/30，正式面板49012176327为73成功/候选Agent准备预期skip，双首装/40旧worker与CLI/26原Agent、8面板/6Agent公开资产/原签名负控/完整归档及双OTA清单独审通过。包含管理员刷新误退出、登录按钮对比度及正常身份保护下的反爬防护，新抓取额度默认observe；见[v20发行验证](docs/release-v1.8.20-validation.md)。该轮只修源码并发行，没有生产更新或现场操作；CI、公开资产与生产生效分开记录，旧tag/资产/失败保持。

2026-12-11历史发行/生产实证：[面板v1.8.19](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.19)与[Agent v1.0.22](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.22)来源`3e1f45f9644e0850b347bb7539e4791575304043`。六条分支、三条main验证全成功；面板正式48730203719为63成功/候选准备预期skip，双首装、34旧worker/真实CLI、22原Agent首升及双包/8公开资产/OTA独审通过，Agent正式9/9及6公开资产通过。生产#74正常从18升19成功，DB/支付门禁实际执行、唯一后端健康及运行封存通过；全208 Agent22运行源/SSH pin/受信兼容监督器再核通过，10客户实际Running且宿主配置/boot/Incus进程/客户身份状态保持。原23旧维护不可售已自动恢复，08:55:51Z样本198可售/10已分配/0不可售、208在线；后续真实新内核维护仍按原规则短时不可售，不能承诺永不出现任何隔离或以数字结案。原#93自然完成、原prepareHash/身份/boot保持；监督器实际为兼容19。详见[v19验证](docs/release-v1.8.19-validation.md)及[完整修复/原失败记录](docs/host-pool-kernel-finalization-repair-2026-12-10.md)。这些为原台账事实，本轮不据此推断当前现场；全池48h、真实OSS/公网整机失联、B1/ARM旧灾备/hold/72h/OCIWorker及历史秘密/整机可信未验范围保持。

匿名首装：

```bash
curl -fsSL https://raw.githubusercontent.com/masta-lee/mastaincus/main/scripts/install-panel.sh -o install-panel.sh
sudo bash install-panel.sh
```

新脚本支持精确识别并迁移已安装旧官方仓库值，保留自定义仓库与原凭据。用于匹配退役值的历史代码不是当前下载入口；禁止机械替换匹配值、重打旧包或重新seal使不可信内容通过。

原官方安装的更新来源配置：

```dotenv
SYSTEM_UPDATE_RELEASE_REPOSITORY=masta-lee/mastaincus
INCUDAL_AGENT_RELEASE_REPOSITORY=masta-lee/mastaincus
```

## 部署与更新

- 私有业务后端只能有一个Node进程，监听127.0.0.1:3001；用户端与管理端独立源和cookie域。
- 安装根为/opt/incudal，原子OTA使用releases与current软链。原程序/服务/平台/WireGuard/SSH身份保持。
- 已有原子布局使用管理员“版本更新”及原OTA worker；install-panel.sh --upgrade仅供旧式非原子布局。
- Node24 LTS / pnpm9.14.2 / PostgreSQL16；运行版本与已加载库须实证，不按安装版本推断全部生效。
- 安装/OTA/签名组件或发行前必读[v1.8.7事故复盘](docs/postmortem-v1.8.7-upgrade-2026-11-12.md)，保留双架构原旧worker正常升级、已迁移状态、后半程故障回退再升级和实际tar完整核验。

Owner本轮授权本地源码修复、Git/CI/main及完成验证后的正式发行，明确不修改主控。本次v20/Agent23发行不扩大为生产OTA、SSH/DNS、数据库、宿主或客户操作；生产更新须另有明确指示。既有原子部署沿管理员“版本更新”和原worker执行完整签名、DB/支付就绪及身份/客户保护门禁；RUN_DB_CHECKS=0只能在owner明确批准时使用。

上一轮v19/Agent22已完成源码/CI/发行/正常生产应用及原23维护接续，长期及完整灾备仍未验收。v19默认CLI与网页进入同一固定root单元，真实旧flat/atomic CLI已验证；生产首次从18接续只在正式包与原v18完整签名程序通过后使用其原root helper纠正已证实的deployedAt封存差异，原manifest保全，随后正常任务#74成功，原v19运行封存已通过。不得照此对未知内容重新seal，主控现场源码补丁、手改维护hash/journal/期限/重启屏障、清门禁标绿、生产还原或客户操作不在范围。

## Private Backend Must Run As A Single Instance

The private backend at `127.0.0.1:3001` must run as exactly one Node.js process. Treat a second backend replica as an unsupported deployment. Before enabling multiple processes, move the process-local locks, nonce replay protection, delivery finalization and configuration cache to shared storage with coordinated invalidation.

## 测试与发行顺序

1. 先读受影响代码与守卫，只改必要问题；同批源码冻结后运行对应类型/守卫和可执行实机验证。
2. 源码Git/CI交付按[AGENTS §7.1](AGENTS.md)：已验证实质批次先提交推送工作分支，核完整远端SHA，不反复要求owner重复每步授权；新的暂停/只读限制优先。
3. 跟进同SHA必要CI，保全失败日志并最小修正复验；必要CI全绿后再安全同步main、推送并核main远端/CI，不覆盖别人提交。
4. 正式发版/OTA仍需专项授权与对应门槛：完整双架构预览必需job成功后独立核实际包签名、SHA、来源、权限、链接与完整尾块；全部本轮相关项通过后才沿授权原worker热更新、验证原钱/权限/身份/客户与指定账户流程。
5. 最后沿正式发行授权tag/Release并核公开资产。固定源码交付授权不包括正式发行/生产，Release预期skipped、台账提交、静态测试或候选包不代表正式发行或生产生效。

测试窗口须先备好可执行修复/继续入口，再启动。原失败/旧窗口保留；不要因观察超时就重复启动或用新测试预算放宽产品限制。

签名面板候选的旧worker验收须明确传入与该提交绑定的semver版本：`gh workflow run release.yml --ref <已验证源码分支> -f tag=v<package.json版本>-test.<完整SHA前7位>`。源码分支的该输入不会发布Release，正式发行仍要求真实`refs/tags/v*`及全部必需门槛成功。留空生成的`preview-<SHA7>`不能被旧worker夹具重新标为稳定版本；签名绑定的版本与OTA清单目标必须相同。2026-12-10首轮漏传标签造成12项正确验签拒绝及独立读取版本门禁拒绝，原日志保留，随后在同一SHA用明确semver输入重新构建验证；不得改包、重seal或放宽校验。

## 连接、备份与资料

- 主控/测试机的完整资料保存在 C:/Users/adminuser/.codex/private/payincus/TEST_MACHINES.md 和 ssh-connections.private.json；先复用原身份，不打印/提交密码、token、cookie、私钥或原始数据库。
- Owner已自行轮换主控SSH密码；不使用旧聊天密码或添加新公钥。此前DD机器的IP/密码已按要求删除，不复用。
- 本阶段恢复验收使用真实主控备份保存本机后的隔离模拟，生产未配置阿里OSS；网络隔离先于解密和恢复，保留recoveryHeld。
- 原3116备份应用版本为1.8.14-test.a241daf，先用完全同版原签名包首装/恢复/核账目身份，再另验原worker升新候选；不得改旧manifest/version/tag、重seal或先生产热更绕版本门禁。
- 平台备份不含客户VPS磁盘；恢复面板不能重建客户磁盘、重置密码、账期或网络。

## 当前未闭环

原安全20项中17项已有源码及对应验证，S11/E03/E04仍有完整恢复、系统自动生效与内核实启回滚缺口。具体结果、CI运行和下一步以[HANDOFF](HANDOFF.md)及[当前实机进度](docs/security-validation-progress-2026-11-27.md)为准；不从旧历史“在途/待审”字样推断现在状态。

历史操作台账原文SHA256：82aabc8ca80d73a372275c2f48b34122d2b25fac8d40e1f8197b5a5c597180a0。
