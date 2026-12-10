# 机器池兼容组件升级接续修复

记录日期：2026-12-10（北京时间）。目标源码版本为面板 v1.8.18、Agent v1.0.20；本文当前记录本地及只读取证，尚未宣称正式发行或生产生效。工作分支 `codex/incus-compat-upgrade-recovery`，基线 `ca212afc8d4da2a4adddaa2a7aa13f45eb7b4f55`。Owner要求正式更新主控及Agent后解决兼容维护造成的不可售，保留真实故障、原身份、客户与维护保护。

## 原因与项目修复

2026-12-10 17:47:35库存为208在线、106可售、10已分配、92不可售。其中55台候选摘要与原维护目标不同，36台摘要匹配且已有许可但未执行完成；另有#93原内核 `restoring`。这是已保存的离散样本，不声明此后库存持续不变。

20:03的原生Go只读检查在#85、#92取得有效旧Incus运行回执，发现 `HOST_MAINTENANCE_LEGACY_TERMINAL_UNCONFIRMED`：数据库原内核为 `verified`，宿主缺少持久所有权完成确认，新的维护写入因此拒绝。#93仍为真实在途，报告 `HOST_MAINTENANCE_COORDINATION_PENDING`。三台原配置、维护文件与Incus PID均保持；SSH逐台核原登记pin。20:09主控只读复核#93为 `restoring/HARDENING_KERNEL_PREPARE_FAILED`，没有完成确认，不清其保护。

随后只读复核#93：原journal仍为reboot-intent，实际已经启动原候选 `6.18.66-0-virt`，与原boot不同；Incus/LXCFS运行、chrony正常，原内核APK验签通过。四项已审阅的同大版本包变化为libseccomp、sqlite-libs、xz及xz-libs。补验器使用非递归 `apk fetch 包名=版本`，真实APK拒绝该表达式。在复制签名索引的独立root scratch中，旧表达式exit 1、裸包名exit 0，libseccomp归档51085字节与签名索引相同，原生APK验签、包内版本/架构及当前文件全部通过；只下载，没有安装包、修改原内核/owner记录或重启。源码改用裸包名后，仍要求确切目标文件名、索引大小、签名、manifest和当前文件一致。

修复内容：

- Agent将当前签名候选与已安装组件回执分开；回执严格绑定原request/宿主身份、实际磁盘与运行程序、Unix peer、当前全项目客户清单和终态journal。只读观察按全局锁→工具锁顺序，缺失、忙、链接、权限或内容异常拒绝。
- 主控使用原内核身份和完整bootProof补齐完成确认。先登记pending finalization，再调用受信root `complete`，确认后才允许另一个维护写者；确认丢失由原恢复流程续接。不重复prepare/reboot，不重置原hash、期限或重启屏障。
- 旧prepared目标已经实际完成时，把原prepared及其已完成回执保留到历史，在同一事务发布新prepared目标及明确许可，不先将机器标为可售再撤回。旧目标尚未激活或已回滚时，须有新鲜、已认证、无在途操作的运行回执和当前客户/远程API核验，将原prepared fence完整保留到历史，再规划明确的新目标；不能把未完成候选标为verified。
- 许可加入明确binaryHash；队列读取再次核对原fence、当前报告、凭据、协议能力、客户及恢复hold。Agent对旧控制器无hash的许可只从同一nonce认证心跳的报告补绑定；未认证或目标不符的回复不给许可。坏响应MAC/解码即使仍为旧兼容HTTP 2xx也撤销缓存维护许可。
- 主控在认证回复中声明baseline协议；Agent先于主控升级时继续报告已验证的旧组件，避免将新构建目标套给旧控制器。三语诊断保留具体固定原因，历史最多8条完整fence。
- 库更新后尚未加载时仍能证明已安装的旧组件代际，正常就绪核验继续要求实际加载；原服务writer未完成时报告其旧Incus目标。服务已完成而候选已经改变时，原applied observation及旧运行回执核验后，原完成记录与新prepared目标原子发布。
- Agent若在原服务内Incus重载期间退出，当前观察与原服务许可关联分别报告。主控仅在同request/身份/hash、原服务prepared和新鲜认证关联下续发原许可；原daemon暂时退出不使续接永久依赖其API可达。Agent严格核原持久writer、dns/packages原计划、同boot/节点/架构、空客户及reloading原Incus目标后，复用原执行锁继续同一重载，不重做未知服务步骤、不规划新目标。未知/冲突journal、新hash/身份、占用与恢复hold仍拒绝。

相关源码：`agent/internal/provisioning/{tools.go,incus_compat_linux.go}`、`agent/cmd/incudal-agent/main.go`、主控 `host-provisioning-tools`、`incus-compatibility`、`host-kernel-maintenance`、`host-maintenance-instruction-queue`、`host-service-security`及三语维护诊断。没有生产补丁、数据库手改、凭据轮换或客户操作。

## 当前验证证据

| 验证 | 当前结果与范围 |
|---|---|
| 严格协议、回执、时钟与队列工作身份 | 45项Incus代际/回执/时钟/队列守卫及最后维护协议回归通过；包含无错误的坏MAC回复撤权入口、原服务关联与当前观察分开 |
| 真实PostgreSQL/mTLS/队列/relay | 最终57项通过；A→B→C、未启动候选、回滚、坏/缺失hash、原服务中断/跨代、真实认证心跳保存原关联、身份/能力/占用/hold/取消、重复nonce及失败暂停 |
| 1000台实际HMAC心跳 | 最终24并发，P95=1250.0ms、P99=1667.6ms；首轮964.6/1184.7ms保留；只在本机隔离fixture，不代替公网实效 |
| 原内核完成确认与恢复 | 真实PG回归通过；原字段/期限/重启屏障保持、确认丢失及客户占用拒绝 |
| 类型与双端/后端构建 | 最终server类型/构建通过；首轮完整 `pnpm build`及双端dist边界通过 |
| 诊断与三语 | 77项纯守卫通过，66原固定硬化错误与新维护原因完整翻译；Chrome18组三语/明暗/三宽、历史/失败保留/单次重试/焦点/44px通过 |
| Agent | 最终Windows `go test -work ./...` 全包自然0，保留自己的临时测试目录；前一次全包断言通过但临时panel.test.exe清理被Windows拒绝、整体exit1保留。最终双Linux测试包编译自然0，运行需同源CI；Linux只读诊断已在三台执行 |
| 全量守卫 | 首轮258项四分片全部自然0；最终改动后四维护守卫与45项Incus代际守卫已复验自然0，平台专用skip保留 |
| APK补验回归 | Windows直接执行生产prove_package_drift/manifest的10组控制通过；新增双架构native APK门槛待CI，不把synthetic kernel context说成真实内核恢复 |
| 发行来源守卫 | 双架构原包下载、有限重试、实际checksum拒绝及私有清理通过；原v17 pin与已发行验证文档一致 |
| 同源CI、完整双架构旧包/原生、正式资产、生产OTA | 尚待，不能从本地通过推断完成 |

本轮私有证据在仓库外 `C:/Users/adminuser/.codex/private/payincus/controller-compat-upgrade-repair-20261210-r1`，不进入Git、Release或CI artifact。第一次来源守卫漏识别v17、PowerShell的pnpm分片参数被拒绝而未启动测试，均保留日志；已修正测试入口，直接执行原 `scripts/run-tests.mjs`，没有删/跳过产品守卫。

## 正式交付门槛

发行矩阵保留全部原场景，新增当前v1.8.17双架构原worker clean/migrated-atomic/late rollback共6场景，合计28；旧Agent监督升级加入原正式19，原17空锁迁移保持，19使用原公开来源 `a34594709d38a5f7d24f10c462bd4ac2d3bd06ef`。先核同完整SHA的源码CI、具名semver发行预览、双架构实际组件/旧Agent/原worker及原生启动回退，再安全同步main并跟完其CI、正式发行和匿名资产/签名/来源核验，最后正常更新主控与Agent并观察逐台库存、客户和原身份。

不通过清故障标绿、替换原journal/hash/期限、跳过DB/支付校验或重建客户达成验收。#93原恢复单独处理；全池48h、B1/ARM历史失败、hold/72h/OCIWorker、真实OSS与公网整机灾备、历史秘密撤销及整机可信重建的未验范围保持。软件发行与短时库存改善不能替代这些独立证据。

## cd6daf17首轮CI与实际四包补验

源码`cd6daf17343ee2b3269b534c65967dc158d7f0e1`已提交推送并核远端，五条同源流水线为CI48563141050、Agent预览48563148216、组件原生48563155447、原内核维护48563162584、具名v1.8.18-test.cd6daf1预览48563169802。没有合入main、正式tag/Release或生产OTA。

Agent预览终态6成功/2失败/发行skip：两个新增native APK容器缺`/boot`，在原资源检查中退出，尚未进入取包/验签。仅补齐一次性容器目录，真实资源/签名/精确版本检查保持。组件原生终态2构建成功/12运行失败：原legacy-world夹具完成迁移后移除临时节点身份却留着自己的finished tools writer，后续Incus维护正确报`HOST_MAINTENANCE_JOURNAL_CONFLICT`。仅在明确disposable、原writer不存在的夹具里，核自己的完整finished legacy-world记录后移除该测试记录，再移除临时身份；原生产身份与journal守卫不改。首轮完整失败日志和终态保留，其他原CI/预览/内核仍跟进，不把这些失败抹除或标绿。

同时经原SSH pin在#93实际执行生产`prove_package_drift`，所有下载/证明只放独立`/root` scratch，原内核/owner/Incus记录只读。libseccomp2.6.2-r0、sqlite-libs3.54.1-r0、xz及xz-libs5.8.5-r0四项原生签名、精确归档和当前文件全部通过，原文件和完整已安装清单保持；原kernel仍reboot-intent且当前boot不同，未宣称原内核恢复已完成。首个缺stderr的诊断返回READ_ONLY_RESULT_INVALID，保留；补有限私密stderr的第二个诊断自然0，proof SHA为e5496e502dd1970a8c3f4709fc892688ece943235042e4c796afd2813e49d069。准备最小夹具修正后，继续核新完整来源的必要CI/发行门槛。

## a3f852ba与原生边界收口

cd6daf17源码CI最终30/30成功、具名预览49成功/发行skip；原ARM内核在pre-rollback的59秒请求末尾过期，原AMD成功、ARM失败及日志保持。最小夹具修正来源a3f852baf1cc46c7a815e6f753c49636c637cd2d已推送：Agent48568018373仍6成功/2资源目录漏项失败/发行skip；资源检查读取模块全局ROOT，不能只改run_directory，本次将整个synthetic kernel namespace固定到自己的scratch，真实根/boot/scratch资源检查保留。组件48568026214的10成功/4失败已核：空机主测试及原服务Incus中断接续均实际通过，后续musl测试缺自己的临时登记；上一代恢复测试把已规范化PID文件与带换行旧内容作字节比较，原journal实际保持。空机夹具在已核无身份/原writer后提供固定临时登记贯穿后续测试；PID比较规范数字并再核原process start，客户/原目标/身份检查不放宽。

a3f原ARM在prepare-activation的stage_boot末尾再次HARDENING_REQUEST_EXPIRED，59秒、20分钟原准备预算及重启屏障不改。核出目录FD缓存满256后对后续所有路径永久回退；本次关闭不再使用的目录FD、保留当前完整祖先链再继续有界缓存，不缓存内容或省略逐次hash/前后身份/权限检查。新增300目录、FD上限/关闭、内容变化/恢复mtime及不可信祖先回归；Windows340控制自然0（135条件skip保留）。在#93独立scratch的真实320目录对比：旧67回退、新0回退，CPU112.13→79.83ms；wall149.89→182.30ms，两方FD与原文件保持，不能把该AMD短样本说成ARM TCG或完整准备已通过。host-security模板65516B、kernel130926B仍在64/128KiB原上限内；原生双架构与新完整来源CI/预览继续。

## 907378d1原生终态与统一空机测试身份

完整来源`907378d10b21c9c731f1faeb20da96183d2190c3`的Agent48574321679终态8成功/发行skip，两架构精确四包APK、旧仓库和客户网络保护通过。Incus48574338144终态12成功/2失败：空机Incus升级、实际旧进程退出恢复、原服务writer中断接续、musl离线补验、LXCFS、管理DNS及chrony均通过，最后网关DNS Python场景因测试写入另一节点身份而被原持久writer身份检查正确拒绝。两架构完整失败日志保留。

最小修正只统一一次性空机序列的节点身份，并使网关DNS测试先读取并核验原身份，不再覆盖身份文件；不删除完成记录或修改生产所有权保护。源码CI48574345629、具名预览48574351851和原内核48574330429仍按原来源跟终态，不提前记通过，后续最小修正重新核完整来源门槛。

该最小修正的来源/原包下载守卫、shell语法与双Linux测试包编译自然0；首个shell检查从agent目录使用了错误相对路径、未进入编译，已保留并纠正为`../scripts/`。来源守卫后独立查询不存在的PATH中bash命令的错误与已成功守卫分开；验证使用现有Git Bash绝对路径，不安装或改变工具链。真实双架构新测试结果继续由新来源原生流水线确认。

23:08主控只读全池样本仍为208在线、106可售、10已分配、92不可售（55摘要不同、36同摘要原维护未完成、1原内核在途）；全部208 Agent19及独立监督器认证回执新鲜，10客户实例running，唯一后端17健康、无恢复hold。原证据时间为15:08Z，此前文字21:08的时区换算错误已纠正；该新样本与17:47样本分别保留，尚未正常生产更新或宣称库存问题已解决。

## fec21753原生收尾与测试监督器回收

907378d1的原内核48574330429最终两架构均成功，每架构五次真实启动、重启前/后两回退及后续6.18.67事务成功、原身份保持；原59秒请求与20分钟准备期限未放宽，两个完整日志及qualified tuple保留。其旧源码CI/预览在新来源启动后被替代取消，最终分项24/25成功、整条cancelled，不算通过或搬到新来源。

fec2175379258d1a72011a84a7789f136e11dce5的Agent48578461139终态8成功/发行skip，Incus48578460893为13成功/1 ARM空机失败：前述全部升级/中断/包补验及当前网关DNS均通过，第二个历史DNS服务因上一测试忽略10秒stop超时、supervisor仍存在而拒启动，完整日志保留。最小修正仅让独立测试进程作为child-subreaper，并用Wait4回收其已核的原supervisor，原stop命令/10秒清理及40/60秒测试期限保持；清理错误现在使本测试失败，不靠下一测试才发现，也不杀未知PID或改生产服务/身份。后续新来源继续核实际结果；原fec CI/预览/ARM其他在途结果保持其来源。

## 795c2be2主线与Alpine SSH修订回归

来源`795c2be2452ee9fe83c1d1ad10c0990ecd428ebd`已安全同步main，分支CI48582741636为30/30成功，具名面板预览48582741945为49成功/发行skip，Incus原生48582742105为14/14成功，原内核48582741935双架构成功、独立备份隔离预期skip。main新CI48592756304仍在运行，不借分支结果宣称其已完成。正式Agent20的48592756281为9/9；原tag/发布者sourceCommit均固定该SHA，六公开资产匿名下载、API大小/hash、四用途签名/架构与原公钥负控均通过，未执行下载程序。

main Alpine SSH48592756176终态6成功/3失败，完整日志保存在仓库外。3.22双架构实际取得官方`10.0_p1-r12`，3.23 AMD取得`10.2_p1-r2`，而测试`test-alpine-ssh-native.mjs:157`仍将最低安全修订`r11`/`r1`当唯一输出。产品的原同分支/同系列/官方签名和不低于安全最低版本判断已经接受这些合法后续修订；失败发生于测试等号，不能据此解释成现场摘要不匹配或入侵。两架构维护、账户保护、客户恢复任务均通过，其他原测试门槛保持。

本次只修测试的输出判定：原漏洞APK仍按档案精确版本、hash、大小和Alpine签名安装；更新后必须由实际`apk version -t`证实同系列且不低于原安全最低修订。新增低于最低版本、不同系列、无效比较和畸形版本负控，保留原密码、新连接/错误认证、持续SSH/SFTP字节、主机身份、锁、中断重载恢复和原期限检查。新增候选分支执行入口，使完整原SSH矩阵可在main发布前验证。

Agent20已公开，不能把新验证提交重新套到原20标签；新来源使用Agent21配套面板18，保留20原SHA，并增加原正式20的双架构正常升级及坏响应MAC真实回退，空锁迁移仍仅17。相关server类型、SSH/来源/包签名守卫和语法/差异检查均自然0。后续须核新来源CI、完整预览/原生/main、正式资产和正常生产更新后的逐台库存；795c成绩保留其原来源，不提前记新来源通过。

## ff5ba899与原生DNS清理续查

`ff5ba899899673ff26e7a8832dd6c94790539aaf`的SSH48597146771为9/9成功，Agent预览48597383921为8成功/发行skip，修订号断言已经在原矩阵通过；795c的main CI48592756304现已终态30/30。ff5的源码CI、具名面板预览和ARM内核仍在运行，不能提前搬成绩。Incus48597393188终态13成功/1 AMD空机失败：升级、实际服务中断、musl/LXCFS/管理DNS/clock与当前Python重新加载、身份和负控都已通过，失败在原测试服务最后的10秒stop，完整日志103611B保存在仓库外。

原Go测试只回收受信supervisor；它作为child-subreaper也会在该父进程退出后接管Python子进程。本次仅补测试清理，对已核PID/start的两个原进程分别执行有界WNOHANG/Wait4，原父进程尚存的ECHILD继续等待实际接管，不回收未知PID、不修改生产服务、原身份/记录/stop命令和10秒期限。新增真实ForkExec子进程的正常回收、身份变化拒绝及取消保留活进程控制，stop失败另带有限进程诊断。新原生结果仍须确认，原失败保留。

`2026-12-10T16:57:24.833Z`只读全池样本现为154可售/10已分配/44不可售、208在线，全部208已自然自动更新正式Agent20；已分配宿主集合仍为16/23/29/48/53/63/64/65/66/97，10客户running。不可售36项仍旧prepared摘要不同、7项兼容verified但数据库就绪尚未一致、1为#93原内核restoring；不据这个离散样本声称稳定或已部署面板18。原主控/Agent/客户条款完整只读基线126540B、SHA147a5c7c79b381861562912043f38deb0d567eff989e9850cd8614b9a74adf36已保存在仓库外。基线首次psql会话未指定UTC被原检查拒绝，后续仅给该只读子会话显式UTC，不改生产时区或DB；本地私密ACL工具适配独立DACL和已存在的PowerShell7，原失败留存、秘密未打印或入Git。
