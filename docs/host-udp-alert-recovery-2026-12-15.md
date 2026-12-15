# 宿主管理端口与恢复告警修复

记录日期：2026-12-15，北京时间。分支 `codex/host-udp-alert-recovery`，起点 `09aeebcb670234f785e93c5bba9c14dc89a0da00`，源码候选 v1.8.22，Agent 保持 v1.0.24。以下为提交前证据；Git/CI、发行和生产代码生效分别记录。

## 现场结果

| 宿主 | 根因与最小处理 | 验证 |
|---|---|---|
| saopaulo-amd-7 / #109 | 内核维护重启后 WG 40774 → 57841；新源端口包在主控网卡前消失。仅恢复运行时原端口 40774 | 原握手、维护自然恢复，精确生产库存 available，原身份匹配 |
| sanjose-amd-3 / #50 | 已运行 6.18.68-0-virt，WG 53316 → 57228，原维护 waiting-boot。仅恢复原端口 53316，22:44:35 握手成功 | 原维护 verified，精确生产库存 available，原身份匹配 |
| marseille-amd-6 / #263 | 初接入沿原 reservation/peer 由网关发起握手，正常重试第284次；AppArmor重启使50877 → 51076，23:40:26恢复原端口 | 23:53接入succeeded/done、加固verified、精确库存available，接入凭据自动清除 |

三台客户实例、预占与在途均为0。没有改原维护journal/hash/deadline/reboot barrier、旧WG配置、密钥/身份、账目或客户实例；没有直接改库存或清门禁。UDP路径丢包已实证，但具体云规则、连接跟踪或中间网络原因尚未确定。Owner确认云面板入/出站均0.0.0.0/0全协议，不断言缺端口规则。

“未恢复7”是未结束告警计数，原七台当前在线，不能等同于七台不可售。旧扫描用整轮开始时刻拒绝扫描期间新到的正常心跳、清空恢复候选。23:53旧部署已自然降到3条；告警修复尚未部署。没有清告警表、伪造恢复时刻、发送测试TG或操作这些正常宿主。

## 实现规则

- 新宿主首次建立WG后，把实际listener保存到仅新建的配置，再进入安装/维护；已有配置逐字保持。
- 存量宿主以root-only独立状态 `/var/lib/incudal-gateway-dns/listen-port.json` 保存已证明的现用端口，绑定原node/公钥/管理地址/网关端口，不动旧配置的维护哈希。新boot失联最多恢复一次原端口，尝试先持久化；当前新端口健康就采用它，同次boot不反复切换。
- 旧DNS成功记录缺端口持久化证明时重新排队，最多4并发。维护/客户任务忙时暂缓；仅真实 `listenPortPersisted: true` 回执记成功，不改库存/身份。
- 初接入严格验证原reservation/peer/管理地址、公网endpoint和短期限，由网关辅助发起握手；健康连接不切换，不新增接口/peer/客户路由。
- 新内核和grub/extlinux AppArmor重启维护，在创建intent、认领库存及重启前核固定端口，并从不同UDP源端口做真实双向nonce往返。网关raw UDP接收经过INPUT、回包经过OUTPUT，宿主普通UDP socket必须收到正确响应。失败只暂停新维护，原非终态维护沿原证明恢复。
- 三个新增capability完整进入旧网关升级判断，已有maintenance hashes不等于具备新功能；保留旧请求精确旧回执，原签名、SSH/WG身份与字段检查不放宽。
- 告警以每条事务读取Agent后的真实检查时刻判新鲜/恢复。保持3分钟离线、90秒新鲜、两个不同且间隔不超过90秒的心跳、真正未来/同样本/长间隔拒绝及原事件/TG规则。
- UI只补三语必要错误，不加辅助标签、计算/流程介绍。

## 本地与原生验证

- 最终server类型、双端/后端build和dist边界通过；capability追加后server再次build通过。
- 最终相关5组守卫全部通过：onboarding bootstrap、告警61控制、管理网络47控制、frontend-route、i18n；清单263条全部可解析和归类。
- 独立PG/Fastify告警64检查/1000 Agents：扫描期间心跳、真正未来/同样本/长间隔、一次recovered、库存/客户保持、提醒与失败回执通过，Telegram截获。
- 内核/AppArmor独立PG新预检失败不认领库存，原HMAC心跳/boot保护、双架构接入continuation、客户boot回归及真实库存分配器通过。
- DNS独立PG1001宿主：四并发、重启、域名CAS、失回执、原身份/hold/任务互斥通过。Gateway-channel独立PG账号角色、sid/iat及两种锁序、零未授权操作和本地/外部密码边界通过。
- 18组真实Chrome：三语×1440/768/390×亮暗，焦点/键盘、失败保留与重试通过。使用隔离API，不操作生产客户。
- Linux私有namespace真实WG/pinned SSH/新UDP往返、INPUT和OUTPUT分别阻断新连接负控通过，原WG保持。接口重建及模拟旧boot记录能恢复原端口、旧配置保持；`actualOsReboot: false`，不能宣称真实整机重启通过。生产网关原公钥前后匹配。
- Linux root DNS文件/端口/锁24项、gateway45项和upgrade13项全部通过。Windows完整gateway45项曾13项失败，因无`os.O_DIRECTORY`/目录fsync；原失败保留，转Linux私有目录原测试通过，不放宽产品权限。
- 本地初次全量263条实际执行完毕：261通过、2失败，耗时68分钟。失败为admin-alert旧守卫仍要求整轮now、DNS convergence夹具未载入新增维护门禁及端口回执；已保持原CAS/未来保护并补实际门禁和同revision旧成功补齐回归，两组复验通过。初次全量开始后源码变更，成绩不能归最终冻结SHA；最终同SHA Linux CI另核。

## 升级与未完成边界

当前生产v1.8.21/Agent24。补当前v21双架构clean/migrated-atomic/rollback原worker及正常CLI回归；原正式SHA sidecar、asset metadata、publisher signature已重核，固定AMD64 `7936e1f2bc7c486a922b9d24d174663220f7fd14e7d99787eea3a5b6d94388b0`、ARM64 `9c6ec2a4fd6a5f62752af05e123a643cd5bd4a48458f1084ffb9112f8be5ded1`，不重打或移动旧tag。

固定源码授权继续commit/push/同SHA必需CI/main。非tag分支semver预览核完整签名候选和真实旧worker，不发布Release。正式tag/Release未执行；生产代码须走原签名资产、DB/支付就绪、唯一后端路径，不现场复制源码或伪造封存。

首轮产品提交4d74caaa8dc1c80c4eb1f29be89dc5377afa3e3b已推送并核远端完整SHA；源码CI49584156925及候选49584062635的repository守卫失败：新增当前v21六场景后实际52项，旧守卫仍断言46、只解析到v20。已保留旧46并扩展为52、逐架构/场景核v21，正常CLI回归加原v21来源272580cb85ee18bad8dec424eb56adf5322d6023，公开v21清单gitCommit前12位又核匹配；原失败日志保留，后续新SHA CI与候选另核，不重跑同输入凑绿。

2026-12-16修正后的完整repository守卫又在Linux私有源码目录通过，覆盖八个原版本双架构下载、有限重试、校验拒绝、原签名缺失与交接、52项矩阵、原CLI来源及其余既有门槛；主控原唯一业务后端PID保持。私有验证第一次未压缩源码传输终止、紧凑副本缺server/scripts及README的.env.example/LICENSE，均为执行测试前的本地副本准备缺口；保留原记录，补实际Git源码后原测试通过，不修改生产文件或放宽守卫。

da607612源码CI49588810330已通过原repository/66installer/Python/DNS守卫，随后私有网络用例在临时SSHD尚未取得扫描结果时StopIteration，尚未执行UDP产品预检。仅修测试环境：使用固定系统SSH二进制，15秒有限启动等待与明确失败日志，扫描必须匹配原生成公钥；产品SSH/UDP期限与原身份保护不变。新原生WG/pinned SSH/UDP/双向防火墙负控/接口重建又通过，实际OS reboot仍未验。该来源候选49588820115的ARM构建成功、AMD全263守卫成功后进入前端构建；旧来源结果与最终新SHA分开，不据部分通过发行。

8c6bbdea的CI49592080008通过原repository/installer/DNS门槛后，新诊断明确临时SSHD缺/run/sshd。CI补root0755运行目录，私有SSHD按标准PAM检查系统账户、仍禁密码及交互登录，不改变任何账户凭据。原生成公钥和所有产品SSH/UDP期限保持；新Linux原生全部四场景又通过、网关原公钥保持。旧来源的已完成部分、失败日志与取消记录均保留，最终新SHA另验，不混为发行或生产通过。

ee36967e最终分支CI49594593934为30/30，Ubuntu真实镜像测试在完整Running/原密码SSH/清理通过后触发15分钟取消，原日志已保留，仅重跑该项后同SHA全绿。已安全快进main并核远端，main CI49603743548另核。候选49594605382双构建、AMD263、两包独立原公钥签名/拒绝负控、各328源码/8ELF、完整gzip/tar/路径/权限/链接通过；AMD64包221787744B/SHA25669a354d4d29b48ebd376532c3f205d399482dc2968ba0911f6b706b4ef774119，ARM64包221094971B/SHA2566f692e611a6285ae4afc3928aff18c918cb84fee70201a2449cff34f4b8b2346。该候选为88成功、v14 ARM current-installer根回滚启动读者1失败、正式Release预期skip；不能宣称完整候选通过。

该失败的原始12份快照中，第11份已实际记录同一后端invocation的启动脚本PID33732、native CLD_EXITED/0、完整单调开始/结束时间；当时状态仍start-post。第12份是同一MainPID33731/启动时间的active/running，后续daemon-reload清空了执行tuple。只修测试证据关联：完整成功退出须与后续同一invocation/MainPID/启动时间/重启计数、受保护unit与参数哈希的active快照匹配，并有两读之间的真实reload记录；仅有启动中成功退出、清零tuple或其他进程均不能通过。新增17组拒绝控制、原始未改ARM失败回执验证以及Linux完整repository守卫通过；产品协议、权限、签名、Root命令/单位、数据库与期限不变。修正后新SHA的源码/候选/正式与生产仍分别核，不以修复读者冒充旧运行成功。

2026-12-16 owner明确完成后发布新版本、保障主控和其他宿主，继续完整门槛后正式v22及原授权正常主控更新、全池现用端口补齐/告警核验。专用本地PG55481在核真实data目录和端口后正常停止，原始证据保留；不删除缓存/备份或影响其他测试库。

长期可售观察、实际OS重启、真实OSS/公网DNS/A整机完全失联、B1/ARM旧灾备、hold/72h/OCIWorker与整机可信边界保持，不由本批私有namespace或三台恢复代替。原始日志/密码/连接仅仓库外私有保存，禁止Git/CI/Release上传。

## 2026-12-16发行收尾复审

产品9c937aa0bd78987a122a46023155ecad2df74922分支CI49607235283/main49614618360各30/30。候选49607245307最终completed/success，52原面板、30原Agent及双首装通过；首轮ARM首装30分钟取消发生于真实安装、PG与两轮自然定时器已通过、恢复保护正在执行时，保留20607B原日志/SHA256 `71b2f388af85ce31093954cb65f3c6b81e9916180fed35a728b44380f2978b74`。仅请求该job重跑后原检查与期限全部通过，未改包/worker或略过断言；GitHub复用的成功job有新metadata ID，原88项时间保持，不能当作再次执行88项。API latest大页偶发502用小页all/明确attempt和job读取，不当成CI失败重跑。

9c候选双包独审各328固定Git运行源码/8ELF、原公钥签名/拒绝控制、权限/链接/完整gzip/tar与尾块通过，AMD64 221788830B/SHA256 `eb79fe25e09f2aa0eb96f2213c7bb1c74d6b7f75b3fae02ac917aa9ce72d4551`，ARM64 221088865B/SHA256 `84dd28c4d1009fb4ce20a5b54470233d961ef3ee5a61b93af446d4554fb32b95`。实际Linux263项唯一顺序全部通过，原日志334005B/SHA256 `8580334c3391f56fd20acc63b4454b10530171ec3f77374809ae433d7c3c5813`。v14 ARM current-installer真实根回滚/内部后端重启/重复worker门禁通过，原日志SHA256 `997d12c424e00c4134988dbd237d333ee28f9a672ade1ba1c1048e646de31520`。

正式路径复审发现配套Agent仍v1.0.24，原publisher/tag来源272580cb85ee18bad8dec424eb56adf5322d6023与新面板不同；原准备器将当前面板HEAD传给严格同源检查会拒绝。只修正式验证准备：核唯一官方origin、原tag与固定24来源、原Agent目录及10项签名/Incus构建输入的Git tree/blob逐字一致，然后保留publisher来源272、由正式原生worker读取已验证目标来源。普通候选仍使用当前提交，四用途签名/原始ELF与原七版来源/每项原生检查不放宽；旧tag、publisher原件与包不改。Windows与Linux完整repository守卫、真实正式四ELF正向及伪造publisher来源/改变ELF并改无签名hash的拒绝通过；新收尾SHA的CI/main/候选/正式仍须另核。首装外层CI预算40分钟承载两轮实际10分钟自然定时器、准备/恢复及95秒原启动/31秒排空，原产品、系统服务、维护与worker内部期限保持，不能用预算代替其中任何成功证据。

旧v21期间额外四台内核重启端口变化：#56 57310→原56727（北京时间02:08新握手），#51 48489→原38735（02:19），#171 46582→原52710（02:31），#172 47698→原46021（02:47）。每台先核原SSH/WG/节点身份、当前boot及实际全project空实例/预占/在途0，只改一次运行时监听；原配置/密钥/boot及维护journal/hash/期限不变，新握手成功后沿原维护自然验收，不清门禁。全池242在线，27实际客户原管理pin及节点均Running；价格/账期/余额/角色保持。旧同步中的部分ULA显示项在实际已有地址之间变化，不能把所有数据库列说成逐字不变。全池配置/身份基线首次241匹配，#172当时通道未通，恢复后单台补核成功，观察不是同一原子时刻。

原离线告警已自然为0，未清表、伪造事件或发测试TG。当前旧revision0固定域名没有actor，正式正常OTA后按本轮root运维授权，用该成功更新的当前admin调用原全池队列补齐；逐台安装仍重核当前role、原pin/peer/管理地址、客户/维护互斥，唯一业务后端最多4并发。不给旧域名伪造发起者，也不绕过原队列手写可售或回执。正式tag/公开包、主控OTA及保护文件实际落地另核，原长期与整机/灾备边界保持。
