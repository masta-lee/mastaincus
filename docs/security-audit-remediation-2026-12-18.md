# 2026-12-18 安全审计与换址修复

本批在独立分支 codex/security-audit-20261218 完成源码修改，面板目标 v1.8.29，Agent维持原v1.0.26。起点为main 1c0514852e66f7b20e35e13340dcec8e3b01baeb / 正式v1.8.27。Owner明确要求修好换IP问题、检查安全修复后一起发行，由owner自行在主控更新。本地验证已完成；源码Git/同SHA CI/main、双架构完整候选、正式发行及公开资产尚待，后续在本文件追加真实终态。

原报告 C:/payincus/SECURITY-AUDIT-2026-12-18.md 审计的是旧v1.8.17财务工作区。原材料、旧工作区修改及历史发行证据保留，本批逐项对照最新main。

## 换IP现场与根因

05:43 UTC只读核验主控server v1.8.27，唯一业务后端PID841282/active，Agent26在线；另有独立网关控制台，属于独立角色。chuncheon-amd-8（#254）的受信新IPv4为152.69.239.172，数据库用于确认转发的地址仍为152.67.202.192。客户#111数据库状态running，本次没有通过失联WG取得远端实例实时状态，不能替代客户连接验收。

05:51 UTC原peer仍为152.67.202.192:37574，原AllowedIPs 10.253.240.242/32保持。37574是WG已认证运行端点中的原公网UDP端口，本次未声称已读到宿主本地ListenPort。安装网关文件120744字节/SHA256 7d63680e3c8e097c05f7a79e3c39f17314ba5dfda6291f0227d95095384ab069，与v1.8.27源码完全一致；实际255条peer_status回执全部漏listenPort，却宣告支持端点恢复。主控换址无法取得端口，误报IP_GATEWAY_UPGRADE_REQUIRED。同一新IP周期上报还反复清除失败/退避，使页面在等待与失败间切换。

修复实际返回原端点端口，区分缺字段与暂时无端点；相同候选保留失败与退避。收到合法端口后，对旧升级失败做一次完整安全复核，及时续接，不清门禁。原节点/密钥/管理地址、握手与客户公网SSH身份和转发确认继续强制。真实PG/HMAC/HTTP的重复上报、旧失败立即续接、原peer重连、IPv4冲突/退避和IPv6增删回归通过；生产尚未应用本批源码。

## 原审计逐项处理

| 编号 | 修复及证据 |
| --- | --- |
| H-01 | 单图按owner要求2MiB，6张/12MiB，13MiB真实multipart wire、256KiB文本、全局/用户名额；逐块检查，不再toBuffer聚合300MiB。历史图片保留50MiB上限，8全局/6每用户的流式代理及15秒期限，Lsky响应限1MiB。满额/超量/未知字段/声明和chunked字节/后续正常上传、四个工单写入口、真实历史代理及取消通过。 |
| M-01 | API仅允许服务端面板证书路径；受信历史release路径回退保留，读取禁止设备/链接/异常权限，64KiB上限。普通宿主连接期复核公网地址，已登记管理私网保留。真实schema拒绝、路径/大小/设备/链接守卫、原安装会话/维护/客户保护通过；POSIX权限在Linux CI另核。 |
| M-02 | 保存、公开返回和前端共享配置同时限制HTTP(S)、无凭据/控制字符；覆盖首页、侧栏和Dashboard的既有消费者。真实配置批次原子拒绝、正常保存、旧恶意值隐藏及前端边界通过。 |
| M-03 | 日志/财务共享CSV编码，中和公式及控制/空白前缀，保持正常负金额、数字、日期和CSV结构。真实审计和财务CSV导出按独立CSV解析核字面值/负金额，权限负控通过。 |
| M-04 | 补IPv4-compatible、NAT64、6to4、site-local和保留网段，保留公网IPv6及mapped公网IPv4。预解析/所有DNS记录/连接期复核、真实SDK与DNS rebinding零私网请求通过；不作用于已登记私有Incus/WG管理通道。 |
| M-05 | Caddy密码和原安装UUID以同ENCRYPTION_KEY AES-GCM保存，安装票据HMAC查找；独立Host v1 seal覆盖凭据、所有者、期限、安装状态和证书下载门禁。Prisma向原消费者投影原值，原grant摘要/票据/身份不换。一次受控迁移/防篡改/错key/缺seal/重启/原安装会话/一千宿主/受保护staging及混合加密恢复通过。旧原worker/实际回退读取另由同来源双架构候选核。 |
| L-01 | 真实魔数/格式与8192边长、16Mi像素检查，PNG/GIF/WebP、伪造内容/类型错配/尺寸负控通过，不作全图解码。 |
| L-02 | Origin仅接受HTTP(S)、无凭据、非null源；无有效生产源继续关闭。原及新增CORS守卫通过。 |
| L-03 | 未购浏览者限制未发布方案与私密托管资料；所有者/管理员方案管理、已购客户的原详情及封禁规则保持。真实公开/私有/未购/已购/owner/admin HTTP与前端类型/路由通过。 |
| L-04 | install.sh/cert/install-config路径票据统一脱敏，原引导协议保留；默认双端Nginx已有access_log off。原及新增日志守卫通过。 |
| L-05 | semver 5/6/7各自主版本补丁更新，ali-oss保留。生产audit为0告警（538依赖）；实际S3/WebDAV/连接期DNS传输通过。 |
| L-06 | 当前script CSP已无unsafe-inline，双端Nginx有HSTS；style inline为Vue/Tailwind正常兼容。短access token/HttpOnly refresh保持，localStorage为剩余纵深限制，不冒充独立确认漏洞，不扩大鉴权重构。三语/深浅/两宽度Chrome与inline script拒绝通过。 |

## 凭据格式与旧版兼容

新250迁移仅添加可空install_token_hash、credential_seal及唯一索引；原认证/金额v1字段集和authentication_integrity_seals格式不改。Host凭据签名在原事务守卫内，保持Host FOR NO KEY UPDATE，客户FK key-share不会阻塞普通Host更新。原Caddy值、原安装UUID和到期在解密投影中保持；数据库只保留密文/查找摘要。

首次迁移需要受信发行安装证明或专用隔离测试授权；先保存HMAC原字段inventory，再事务迁移、写仓库外finance marker。之后未知/缺失seal、损坏密文、错key和安装门禁篡改均拒绝，不重新签未知记录。首次保护不能追溯证明升级前未受保护字段从未被改动。

包内root安装独立完整文件清单/权限保护的兼容runtime，避免旧安装器覆盖原database-compat-runtime影响回退。窄范围只别名数据库客户端、原认证/财务v1库与Prisma类，保留原入口、worker、业务路由和单Node；Node同步/异步hook兼容边界均受约束。真实原旧包worker在两个架构测试正常升级、已迁移状态及后半程故障回退再升级；增v1.8.27八场景，总92面板场景。每阶段保存原Caddy/安装票据fixture，通过实际旧SDK读取及backend unit保护核对原值/密文。候选原worker流程尚未终态，不提前称此项通过。

OSS先认证完整原档、旧seal与原密钥，再在一次性staging迁移凭据/核host seal/补baseline。live DB不能借用staging授权；原管理、Agent、客户和账目不变，未来备份到旧面板仍按manifest版本门槛拒绝。真实云OSS/A整机失联/公网DNS/72小时及原B1/ARM/hold/OCIWorker缺口继续单列。

## 本地结果与失败保留

- 全量270逐项执行，原267通过/3失败，65分44秒。原Windows临时文件原子替换失败未改产品代码，后续同代码补验通过；两个旧结构守卫分别补新可选Host模块的无Host v1夹具和新的2MiB限制来源。四项补验全部通过，原日志不改绿。最后类型、双端/后端构建、三语/路由/边界及lint通过：0 errors/原664 warnings。
- 独立PG16.14/127.0.0.1:55454/security_audit_pool_test已实际应用250迁移。真实配置/导出/四工单/原安装/鉴权/2FA/OAuth、S3/WebDAV/DNS与客户保护通过。
- Host加密全流程和一千宿主真实PG：8并发创建14,651ms、更新16,042ms；全部有效sealed/online，客户FK key-share不阻塞，钱包保持。原无字段版本的首次数据门槛与缺seal拒绝不放宽。
- 混合3.24/Agent25与3.25/Agent26真实pg_dump、GCM档、解密、pg_restore、原密钥、两Agent新进程签名及原客户UUID/网络/配额/价格/期限/余额/WG/SSH记录通过；新增Caddy/安装票据密文与原值核验通过，传输为本地档，不是云OSS。
- Chrome实际2MiB含/不含边界、12组三语主题/宽度Uploader、禁用/增删/对象URL清理，24组双端CSP/登录/加载/失败恢复通过。
- 保留开发错误及纠正：multipart替换payload会被插件raw读取绕过，现观察原流、不分流；超大声明正文允许TCP在读到413前关闭，但必须服务端真实拒绝，正常请求不能reset。流式超量在已发送头后取消，测试核真实producer停止/reader释放，不伪造502。内部清理abort与真实超时已区分。新增混合夹具创建finance baseline后未清理导致后续异key被正确拒绝，已收紧空数据门槛并清理夹具baseline。原测试失败与本地日志留在仓库外私密目录/被忽略logs，不提交。

## 首轮CI失败与修正

工作分支首提交70f669618b3fd101dca003c9cf0c861e8ba1b457已推送，Draft PR #6。CI50294986633、Alpine SSH50294987036和完整候选50295160085终态均failure；没有合main或创建正式v1.8.28，原失败与原日志保留。

- 实际Linux临时证书没有登记为服务端PANEL路径，被新白名单正确拒绝；首装、原生客机、清理、时钟、到期及mTLS夹具明确设置各自真实证书/私钥，普通API路径、链接/设备/大小/权限拒绝不变。
- 原Host bulk因原鉴权模块的统一createMany禁令被拒绝。仅Host在原受保护事务内加密并签实际插入行，skipDuplicates不读取/采用/重签旧行；返回关联中的已有账户仍须验证原鉴权seal，失败整批回滚。原其他鉴权model bulk拒绝、Host无键行锁与客户FK保持。
- 普通用户create/update继续拒绝私网，域名连接期DNS继续逐记录公网核验；已登记并固定TLS身份的私网literal及安装器原管理地址保留，避免断掉管理员已有私网Incus宿主。未使用任意环境旁路或放宽证书守卫。
- 各恢复数据库独立finance目录，避免不同测试密钥污染标记；候选来源守卫同步保留全部旧场景并加入原v27八场景，总92。实际已装CLI固定v27公开tag来源36703efd2be965226f2045c159ff614a8a434880，旧tag不移动。

修正后的server类型/后端构建、仓库来源守卫、Host bulk/关联篡改/skipDuplicate负控及一千宿主、真实PG-TLS时钟与磁盘、单连接batch/快照授权/赠送、五个终端实际流程通过。1000宿主8并发创建24,702ms/更新23,632ms，原密码/安装票据、客户FK及钱包保持。网络single/repair/baseline共50模式通过，首次Windows冷启动的实际CLI30秒期限无输出超时保留；未改产品/期限，同代码六backfill模式与CLI参数负控补验通过，不称一次完整本地全绿。恢复state完整终态0，实际1001宿主批量保护/入队、持久分页、原身份/旧密码拒绝、客户账务/原购买记录与退款重放及零远端写入全部通过；新SHA CI/main和双架构候选随后追加。

第二轮c1820f142d9c69c4bff3df750bd80c0dc3e4e05c的原生Alpine SSH50307221644为11/11成功。CI50307221624在机器池0分片的模拟默认恢复连接269行失败：夹具仍使用fixture.crt/key虚拟路径，被白名单拒绝后report.canRecover为false；此前磁盘/双栈换址/实际删除和清理等已通过，原完整job日志保留。只将这一非TLS模拟夹具改用panelCertificatePaths，实际产品、设备/链接/权限拒绝和恢复门槛未改。本地8槽与1槽恢复、管理修复、原安装会话、两换机恢复及销毁验证码全部自然0，客户/原账目/库存及零远端写入负控保持。

c182完整候选50307255713的两个实际包、两个Incus原生构建和Agent准备均成功；已修夹具导致来源更新，因此请求取消剩余在途矩阵，保留已完成结果/取消记录，以新SHA重新完整核92旧面板、42原Agent及双首装，不把半轮当完整资格。旧正式tag/资产未动，最终main/CI/完整候选和正式v1.8.28另核。

## 实际发行输入超限与原worker拒绝

c182候选50307255713最终47成功/8失败/86取消；两个首装及v14 ARM clean、v15 ARM rollback、v18 ARM clean、v20/v21 AMD migrated-atomic、v22 AMD clean六个原worker均在server-version拒绝，原自动回退完成及相关观察失败保留。2b64候选50310101952最终41成功/2失败/98取消，两个首装同因；原包server/package.json为65550B，超过provision-gateway-controller.py原protected_read的65536B限制。并非身份损坏，不重新生成身份或扩大读取上限。

仅将两条新增静态守卫改为相同tsx入口的较短命令，当前完整源JSON65522B；新增发行前元数据预算断言，保持原安全读取、签名、权限、旧清单与全部脚本入口。两静态守卫及完整仓库来源守卫均通过。该问题由真实包首装和原旧worker发现，源码类型/构建不能替代；普通cancel请求仍执行always矩阵，已保存各job原日志和状态后定向force-cancel旧来源，未将任何失败或半轮改记成功。

2b64源码CI50309960543在已付到期续接失败，原临时TLS路径未登记；补续费及IPv4代理两个实际夹具PANEL路径。真实PG/TLS下原worker启动/自动重试/失回执与零重复扣款、IPv4地址与意图原子回退/同IP重试/ABA及客户暂停保持均自然0。2b64原生SSH50309960437为11/11成功。修正只涉及脚本元数据、发行守卫和夹具，新SHA CI/完整候选/main/正式v1.8.28随后核。

## e353完整候选的三类失败与修正

分支CI50316059199为30/30成功，原生Alpine SSH50316059188为11/11成功。完整候选50316361513最终103成功/38失败/1预期发布skip，整份失败日志及代表job均已保全；逐job分类恰为以下三类，未分类0。

- 2个首装已通过正常安装与真实PG启动准入，但额外E03运行库激活的backend_service_policy尚不认识新zzzz-host-credentials配置。现在仅登记精确root路径，先核原权限/属主/单链接，再核安装器实际生成的两条固定preload内容及同一文件哈希。额外/重排/缺失preload、未知配置、文件变化/权限失败和原角色/入口/环境/35min排空拒绝保持。完整系统安全守卫309通过，79项Windows原生条件skip；追加6项实际安装器配置及负控通过。
- 28个真实原worker已完成后半程故障回退及原凭据读取，第二次before再次插入同名legacy-credential-fixture，触发23505。现复用已记录的原ID/所有者/密文/票据/期限/seal，并保持原管理身份hash和组件锚点；不插新宿主或重新签旧行。真实PG按实际脚本函数完成第一次旧格式写入→受控加密→两次准备复用，原密文、seal及期限逐字段不变，未知/缺记录/归属变化拒绝，1000宿主8并发创建17592ms/更新18589ms与客户FK/钱包通过。
- 8个v1.8.27起点在真实旧worker前被尚未扩展的独立摘要名册拒绝。已按公开API及原正式资产独核的两个SHA补精确原包绑定，同时复制原sig并纳入实际已安装CLI往返；原v14–v26名册、签名及未知输入拒绝保留。CLI原来源仍固定36703efd，92面板/42Agent/双首装不减少。

e353两个实际包已独立核每份327仓库原源码、29受影响TypeScript输出、8双架构ELF、root属主/权限、3183实际包内链接及间接解析、完整gzip CRC/tar尾块和原面板/网关签名；错hash/版本/架构/签名负控通过。AMD64为221925726B/dd6013feb1c95de85c43d3d340080548d3d91cdb6b53aa3822114722b403c8fd，ARM64为221320945B/038bef631d60ff0bd56f1e055005fd904cf81530832b280bf34d1372d9211630。资产本身合格不等于38失败已通过，新SHA完整CI/候选/main及正式发行继续核验，旧失败不改绿。

2026-12-19续修：87044f01503d7479b8e7dced3541e833c15c49c9的源码CI50331615743为28成功/1固定诊断来源失败/1构建skip；完整候选50332366452为3成功/1 AMD全套守卫失败/5skip。270原全量仅controller-runtime-lab失败，全部原日志保留。库存源码的精确后端策略更新后，诊断budget名册及test-only native worker/adapter仍固定旧来源。

已补已审完整源码SHA cbc20386cf04e17a2655281ca213b11016ca2af4031b731d75e44668d1c4e9d8，原五份诊断来源保持；native worker固定False规范化438193B/300df5abeebd600fe7b926b7cb373ae6028131cb8ecc1d586532bf2c776147a7，当前True438192B，adapter固定worker caeebbd2dbf4b04ce70d7bfe9020ce47dd35cbd5cb868060084a0ed2ec92d695。仅同一已审源码的单布尔编译变化可用，原模块/函数/闭包/时钟绑定、12请求预算、其余代码/非布尔/未知来源与原始错误保护保持。完整controller/原生163项自然0，9 Windows原生条件skip，完整仓库来源/原Agent输入守卫0。此前本地159项还剩1失败/1错误的日志保留，补齐精确来源后才全过，不隐藏旧失败。

## 9ad完整演练与基线权限修复

源码CI50340234224在北京跨日后真实CSV测试失败：按UTC today选择固定Asia/Shanghai业务日，创建的调整记录被正常日筛选排除。现按记录本身createdAt的业务日查询，原业务日期/金额/导出权限不变；真实PG/HTTP安全、四工单及原客户/钱包完整流程通过。

候选50340602075最终109成功/32失败/1预期发布skip。整份原日志ZIP4171846B保存在仓库外；逐job恰为30基线权限、2恢复名单，未分类0。首次检查已登记zzzz-host-credentials，恢复路径仍用独立旧白名单，PG停止后恢复被拒；现检查和恢复共享原五个精确受保护文件名册，未知文件仍拒，实际配置内容/哈希、原角色/排空/单进程及原DB身份保护保留。310系统守卫通过/79 Windows原生skip、163控制器守卫通过/9skip；加原激活后恢复用新配置的root回归，由新Linux候选核验。

旧SDK的root读取夹具重复初始化将财务baseline替换为root独有0600，原后端incudal重启EACCES。已修新Host初始化：已存在有效Host基线仍核全部seal，保持原文件字节、inode/UID/GID/权限/时间；首次原子写入跟随原财务目录属主并保持0600。未知/缺seal/错key继续拒绝。原安装SDK按实际incudal身份、原应用目录及受限环境验证，从环境仅接收合成Host夹具而不读取root私有状态文件。新增Linux hosted root恢复缺标记的属主/权限/原字节控制，未代执行生产文件修复。

实际PG一千宿主8并发创建20886ms/更新26358ms、客户FK/钱包、重复基线metadata及原鉴权/OAuth/安装会话通过，server类型/构建与原来源守卫通过。原v1认证/财务格式、原密钥/票据/期限/管理身份均不改。精确库存SHA334e654bb4d95db6814db7af64db3d987a64989b5ee4699a7b41bab071c6cf8c；False规范化ac37b6930fe5059d866cce0b657ce467992ea9b5c29bbe3bc14fee24f0008a74/438067B；native worker0030c40b6ab9e57585aebe458dbf04e4d4e9fdd3b3285f4d65d9a64057213087。指纹仅随已审内容同步，预算、闭包/函数/模块/时钟及单布尔AST变化和未知代码拒绝保留。

## 441源码交付与显式旧归档验证边界

44128886618ac0a343f69691681edf39fa07a231工作分支CI50355229012为30/30成功，原生SSH成功，PR #6于2026-12-18T18:26:33Z合并；main安全非强制快进同SHA，远端完整来源一致，main CI50360448575进行中。两实际候选包各327原源码、29受影响运行文件、8双架构ELF、3183有界包内链接、root属主权限及完整gzip/tar、原面板和网关签名及负控独核通过。AMD64222146703B/b23fd0fe9bdd2994d0f15e853731d70f04a8ece8e1e19433245eb5419fc2216e，ARM64221320005B/d082209096c3d740049d6dbf00dcf8b765970933a6b8b59772941685066cdd8f。

候选50355280521现107成功/2首装失败/其余在途；两首装正常安装、数据库准入、真实runtime自然定时/完整激活、shared PG不重启、持有恢复不启动、坏完成回执拒绝及配置/身份/财务保持均通过。之后旧格式完整数据库/可读SQL/大对象归档演练在verifyDatabaseBackup失败：显式allowLegacy的独立旧归档没有hosts表，却继承了现场新主控Host marker要求。源码原调用者仅内部旧格式演练使用true，正常备份默认false，恢复原档由已认证manifest/finance marker决定。

仅对显式旧格式验证不读取/套用现场新Host marker；归档内已有Host seal仍逐行验证，非空Auth seal不能当作未认证旧档，完整原表/行/金额/大对象指纹先比较，正常当前版本备份继续按现场marker强制Host seal。新增执行真实verifyDatabaseBackup函数的8组合守卫，核当前/旧格式、非空Auth保护、create→restore→compare→seals→drop顺序与完整清理；原备份守卫、server类型/构建通过。原两首装失败及在途旧worker结果继续保留，以后续新SHA重新完整核，不把runtime成功或资产通过当作首装/正式发行通过。

## 正式v28来源拒绝与v29顺延

f77f6fb0的分支CI50366042483与mainCI50373716481最终各30/30成功，原生SSH50366042349为11/11。完整候选50366019746 attempt2为141成功/1预期skip，独立30条分页核142唯一job终态，92原面板/42原Agent/双首装全部通过；原两个候选和一个main检出github.com:443三次失败的完整job日志及首轮全部状态保留，同SHA仅重跑失败项后成功。整体ZIP读取的HTTP2 stream CANCEL单列，不影响已保全的失败job与终态。

正式v1.8.28标签297cd08efe97d0d7814792f2f2f8ec39b39e483e固定f77f6fb0，源main与实际候选已核。正式50381137518在正式Agent目标校验阶段拒绝：本轮只更新面板、原Agent26来源为36703efd2be965226f2045c159ff614a8a434880，但retainedSources仅登记24/25；同来源初次发行26未经过此复用分支，普通候选也没有调用正式目标分支。原Agent17正式失败完整日志及全部job快照保留，取消旧来源余量。v28没有创建公开Release、没有生产OTA，原tag保持，不移动或覆盖。

仅补原Agent26的精确公开来源，继续强制真实远端不可变tag、publisher source、11个Go/兼容构建输入逐项相同、签名/大小/普通文件和实际ELF/监督器校验。增加26的正常/annotated/原对象缺失回读及11输入变化、错tag/移动tag负控，未知将来producer的原分支保留。实际Git原26标签/11输入复用核验通过。面板版本顺延v1.8.29，Agent仍v1.0.26；原28失败与原正式资产不覆盖。v29双端/后端构建、两端类型、路由/三语/dist边界、来源名册及正负控全部通过。用原公开26四ELF和publisher完整运行prepareFormalAgentPreview，原远端tag/原签名、真实11构建输入及监督器校验通过。新SHA CI/main、完整候选、正式v29和公开资产继续核验。

本机数据和原日志：C:/Users/adminuser/.codex/private/payincus/security-audit-20261218。该独立PG收尾必须核PID/目录/端口后正常停止。没有生产OTA、DNS、数据库迁移/恢复、客户/宿主写操作，也没有单独热改网关。正式发行和生产实际生效分别记录。
