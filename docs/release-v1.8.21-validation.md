# v1.8.21 / Agent v1.0.24 发行验证

记录日期：2026-12-15（北京时间）。Owner明确要求本批全部修完后发新版本；Git/CI/main与正式发行已授权，不覆盖生产OTA、SSH/DNS、生产数据库/宿主/客户操作或历史退款补款。

## 正式发行结果（冻结来源）

面板[v1.8.21](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.21)于北京时间2026-12-15 04:30:07正式公开，配套[Agent v1.0.24](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.24)。正式面板83项成功/仅候选Agent准备预期跳过，全部46原面板、30原Agent和双首装通过；八个面板及六个Agent公开资产、原签名、SHA与来源均已实际核验。GitHub latest已指向v1.8.21，正式发行说明已整理。

产品来源固定为`272580cb85ee18bad8dec424eb56adf5322d6023`，源码交付时分支与main已核远端完整SHA一致；收尾只追加脱敏文档，产品CI/tag/资产仍归此SHA。分支CI49352432405和main CI49370196469各30/30成功；Agent候选49352441904为8成功/发布预期跳过，面板预览49361336699为83成功/发布预期跳过，完整46原面板、30原Agent及双首装全部通过。本地原清单262项唯一覆盖完整，两条环境/并发观察失败按原守卫独立复验自然0；Go全包、类型/双端后端build/dist边界及lint0 errors/原664 warnings通过，原失败不删除。

| 同产品来源流水线 | Run | 终态 |
| --- | --- | --- |
| 工作分支源码CI | [49352432405](https://github.com/masta-lee/mastaincus/actions/runs/49352432405) | 30/30成功 |
| Agent候选 | [49352441904](https://github.com/masta-lee/mastaincus/actions/runs/49352441904) | 8成功/发布预期跳过 |
| 完整面板预览 | [49361336699](https://github.com/masta-lee/mastaincus/actions/runs/49361336699) | 83成功/发布预期跳过 |
| main源码CI | [49370196469](https://github.com/masta-lee/mastaincus/actions/runs/49370196469) | 30/30成功 |
| Agent正式 | [49370196473](https://github.com/masta-lee/mastaincus/actions/runs/49370196473) | 9/9成功 |
| 面板正式 | [49376879870](https://github.com/masta-lee/mastaincus/actions/runs/49376879870) | 83成功/候选准备预期跳过 |

预览实际双包各331固定Git源码、12关键编译文件、8ELF、三原公钥签名/九负控、权限/链接/完整gzip/tar独审通过。AMD64包221743900B/SHA256`79217ca652a01c5a658db1e5c8deb99d7c7e6086fd61f222728ed4a2a6628654`；ARM64包221050964B/SHA256`2b0425b90b9d533678015e34912636c0f824a595861a910dce56e1542721eb70`。它们是test版本，不能替代正式v1.8.21包核验。

Agent正式49370196473已9/9成功，[v1.0.24](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.24)公开tag指向同产品SHA。六公开资产匿名HTTPS/API大小与摘要、四用途签名/十二负控通过，实际字节与候选和四条最新23原生目标一致；Go1.27.5/双架构核验通过。正式面板run的四份23→24原生回执也已实际下载并核ZIP/API摘要大小，正常升级和坏响应MAC后回到原23运行、原配置/unit保持、当前Agent/监督器SHA与公开包一致。当前构建使用`-buildvcs=false`，来源按同run、publisher完整sourceCommit及资产绑定，不声称存在vcs.revision。

main CI成功后才创建并推送annotated面板v1.8.21；tag对象`924418b67547c3ab2afb4f6d1f16c1cf6bedc1c9`、peeled产品SHA已核。正式[49376879870](https://github.com/masta-lee/mastaincus/actions/runs/49376879870)由该tag自动触发，event=push/headBranch=v1.8.21/headSha同产品，已completed/success。正式双构建、Linux AMD64原清单262/262自然0、双包独审、46原面板/30原Agent/双首装及实际发布全部成功，无隐藏失败step；旧tag/失败/所有长期灾备边界保持。已完成job的日志通过官方jobs/logs API获取；`gh run view --job --log`仍要求整run结束，读取拒绝不算CI失败、不重跑流水线。

正式AMD64包221742412B/SHA256`7936e1f2bc7c486a922b9d24d174663220f7fd14e7d99787eea3a5b6d94388b0`，ARM64包221050908B/SHA256`9c6ec2a4fd6a5f62752af05e123a643cd5bd4a48458f1084ffb9112f8be5ded1`。两artifact ZIP的API大小/摘要、实际tar各331源码/12关键编译文件/8ELF、三原公钥签名/九负控、31548/31545成员及3176链接、权限与完整gzip/tar全部通过；未执行下载的组件，不复用test版摘要。对应私有回执为`formal-artifact-audit.json`、`audit-amd64-v1.8.21.json`、`audit-arm64-v1.8.21.json`与`formal-linux-full-suite-audit.json`，原日志只留本地。

八个正式公开资产已通过无认证HTTPS逐个实际下载，API大小与摘要匹配；两tar逐字节摘要与上述正式artifact一致。SHA sidecar文件名/内容正确、原签名与OTA每架构signature一致；`incudal-v1.8.21-ota-manifest.json`和`ota-manifest.json`原字节相同，SHA256为`bc7b182f682b78141433e561a36b4e9cc18f6b6bdc16aec8920c061d34ee741d`，gitTag/version/gitCommit、Linux架构、大小/摘要及正式下载URL全部一致。公开清单changelog沿现有流水线为该产品最后提交标题，正式修复说明已写入Release正文；未替换已公开包、签名或清单。

最终小证据`logs/release-v21/release-completed.json`的SHA256为`b82f249f6ebb3be61554f98801d060bb3f35865fed370267e73c35c6db5fe0ff`，绑定六条同SHA运行终态、正式tag对象、正式/公开双包与四份正式Agent原生回执。原日志、截图、临时签名材料与原始库仅留本地、不提交。以下在途/失败文字是各前轮时点记录，不能覆盖本节终态。

本轮不连接或操作生产主控、SSH/DNS、OTA、数据库、宿主/客户，不补历史退款。原48h/72h、真实OSS/公网整机失联、B1/ARM/hold/OCIWorker及历史秘密/整机可信未验范围保持；原换机系统级菜单内滚轮未单独实证的边界见[换机验证](host-replacement-region-selection-2026-12-14.md)。源码、CI、公开资产、浏览器操作和生产生效分别记录，本次发行不代表完整灾备验收完成。

## 本次范围

- 工单实例卡统一删除按钮与仅删除/删除并退款弹窗。月费÷30×实际小数剩余天数，初装费不退，最终截断两位；全部入钱包，包括第三方付款购买的实例。时间固定在持久受理时间，远端/入账故障重试不扣客户等待时间。
- 保留真实删除/磁盘/快照/转发核验、当前身份/实例版本、原钱包事务、返利/托管结算及重复退款防护。日折v2任务不被旧v20当成旧规则执行；当前恢复识别仍要求真实钱包账目，外部退款回执不能冒充钱包。
- 完成后刷新当前工单客户余额，旧上下文/其他目标/处理中回执不冒充到账；已删除状态不落入已停止默认文案。全项目简洁UI规则保持在AGENTS/OWNER/HANDOFF，公式和流程留在内部文档。
- 手机宿主更多操作菜单移至独立浮层、屏幕内定位、向上展开/限高内滚；保留原按钮/宿主目标及可售规则。详见[手机菜单验证](host-pool-mobile-actions-2026-12-15.md)与[工单钱包验证](ticket-delete-wallet-refund-2026-12-14.md)。
- 包含main中v20后的已验证地区筛选/换机下拉、付款通知分行、Agent/Public API入场保护及Go1.27.5补丁修复；不混入主工作区未提交内容。

## 主要实现文件

| 范围 | 文件与目的 |
| --- | --- |
| 机器池与换机 | `HostInventoryPanel.vue`修复手机菜单、统一状态行距；`HostPoolRegionFilter.vue`集中可搜索地区；`HostReplacementModal.vue`先地区后宿主并保留正在操作的下拉。三语名称与原地区编号保持。 |
| 工单界面 | `TicketInstanceDeleteModal.vue`、`TicketInstanceOwnerCard.vue`、`TicketsView.vue`统一删除选择和当前客户余额反馈；`client/src/api/admin.ts`、`ticket-delete-receipt.ts`及对应类型核真实完成/处理中回执。 |
| 钱包与恢复 | `ticket-refund-calc.ts`、`ticket-instance-refund.ts`、`admin-ticket-refund.ts`实现实际时间日折与钱包入账；`instance-deletion.ts`、`admin-billing.ts`及两个`platform-recovery-lifecycle`模块保留持久任务、实际删除确认、账目与回滚读取保护。 |
| 鉴权、通知与发行 | `public-api-auth.ts`、`agent-request-body.ts`、`agent-request-budget.ts`和Agent/Public API路由处理当前身份与正文入场；`admin-alerts.ts`、`checkout-orders.ts`按配置分行通知；`agent/go.mod`、版本文件和CI/原生/发行workflow更新补丁工具链、测试夹具与20/23旧包矩阵。 |

源码差异以固定产品SHA对原v1.8.20为准；新增守卫/浏览器/原生夹具随产品提交入库。本轮收尾仅追加脱敏文档，不修改这些已验证实现或重新计算产品来源。

## 原失败与修正

工单首批来源4be06ce76cb73fd3ac91b51cace6f3909c6d6c2a已推工作分支；CI49330740068出现3项失败，原运行及下载日志保留，不能计为通过。两条Alpine原生样本已通过真实客机删除及0.16单次入钱包，失败在原宿主健康回收断言；原生夹具未登记resourcePreset，AMD64 CPU预算也低于E2要求，原可售检查正确拒绝。补齐实际架构对应机型与足够CPU预算，保持真实4GiB客机/12GiB池不变；正常清理按原退避跟进、打印原状态，不清门禁、不放宽可售检查。新增夹具仍待新SHA CI实跑。

另一失败为配额浏览器夹具仍引用已更名的`ticket-instance-card/api.js`。改为正确`deferred-api.js`、覆盖相同管理员别名并分离每轮Vite缓存；原两种配额/网络浏览器回归本地通过，产品配额与权限未改。

## 最新真实升级起点

已读[v1.8.7事故复盘](postmortem-v1.8.7-upgrade-2026-11-12.md)。原公开面板20与Agent23来源均为771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4，旧tag/字节/签名保留。

| 原包 | SHA256 |
| --- | --- |
| 面板20 AMD64 | 1ee11bc284c36e722efa955e3293af939c0477daf2f9965dc60746071fe70702 |
| 面板20 ARM64 | 33da3e1c09fa428470c66b33a1c175960d0e9cfe23980a0c61efc2a935cbb6ef |
| Agent23 AMD64 ELF | 38a3ae0889afd174b03fa588163dd7939c8b85c1c826a9117e092d9276f22e54 |
| Agent23 ARM64 ELF | 503129ad4bd4a0f9ed6925aaffc7c3e40557d3c2d1ec6cb8266cde5e5a85dac2 |

面板保留原40场景，加20双架构clean/迁移留库/后半程失败回滚再升级，共46；真实已装CLI保留18/19并补20原包往返。Agent保留原26，加23双架构normal/坏响应MAC回滚，共30；空锁迁移仍只允许原17。显式固定版本/原来源/摘要与原公钥，不接受未知未来版本或重seal旧包。YAML实际解析、版本21/24、46/30与发布依赖检查本地通过；真实执行归新同SHA发行预览。

## 当前证据

- 工单对应类型/相关守卫、PG/mTLS含入账中断后推进24h、实际管理员HTTP/完整TicketsView余额70.00→70.16、生产管理员探针与双端后端构建已按独立证据通过；当前金额核心相对4be不再修改。
- 手机菜单完整24组三语/尺寸/主题、真实点击/内滚/自然轮询/焦点/尺寸与缓存生命周期通过；配额原双视图回归通过。
- 新版完整262项守卫、Go全测试、最终类型/双端后端构建/lint、同SHA CI/main/Agent/发行预览、实际包/公开资产验证均随后记录，尚未声称完成或正式公开。

原日志、原始库、截图及临时签名数据只留本地logs，不提交凭据。正式v20/Agent23与原生产事实保持；原48h/72h、真实OSS/公网整机失联、B1/ARM/hold/OCIWorker及整机可信未验范围仍未被本批替代。

## 收尾复核

再次读过工单日折计算、当前管理员权限/预览版本、持久删除受理/远端确认/钱包事务、恢复账目识别及弹窗生命周期；整数分截断、原初装费和已退款本金保护、旧v20拒绝新v2任务均保持。手机菜单的body浮层、可见视口定位、内滚/焦点/缓存生命周期及实际深色手机截图再次复核，完整操作可见；没有修改宿主可售、身份、心跳、维护或资源规则。

最终双端和后端build成功，dist边界通过，lint为0 errors/原有664 warnings。全量262项以原清单分四片进行；第3片64/65、第4片65/65，唯一已见失败为本机PATH缺OpenSSL。补入已安装Git OpenSSL路径后，原`test:project-security-fixes`自然退出0、58行为检查全部通过，原失败日志保留；其余两片与全量最终结论仍在途。首次pnpm分片参数未被转发，直接原node入口才开始实际分片，错误日志不计为执行证据。

完整Go首轮遇80ms读超时用例与Windows测试exe清理拒绝。相同用例在独立受控并发下连续10次全部通过，原Go命令仍因exe清理返回非零，未计为整体成功。现使用Go官方`-work`在专用私有目录保留测试产物，并限制包并发复验同一完整`pnpm test:agent`；不改用例、产品期限、HMAC或心跳门禁，整体终态另核。所有失败和复验日志保存在本地`logs/release-v21/`。

完整Go复验已自然退出0，全部包通过；最终来源守卫也自然0，原七个面板/Agent起点、签名交接与缺签拒绝保持。候选ad049c8b已推，源码CI49345761028、Agent预览49345771835与面板预览49345782200均核同完整SHA。

新源码CI的七条ARM原生任务在新增的容量预检一致失败，尚未进入客机交付：夹具仍把内存写死为1024MiB，而原`presetQuota('ARM1C')`要求4096MiB。实际job151853011327的原日志保留在`ci-ad049c8-arm-alpine.log`，不能计为成功。只改原生夹具直接取现有机型CPU/内存配额，保留AMD64原1024MiB、客机4GiB/池12GiB和原容量预检；产品配额/可售/隔离逻辑未改。旧来源的排队预览可因新源码替代而取消并保留记录，新来源需重新核全部CI与双架构预览终态。

修正后server类型/seed类型与原机器池守卫3/3自然0，日志为`local-arm-quota-recheck-valid.log`；客户端及所有产品业务代码相对ad049c8b未变。旧Agent/面板预览均已确认`completed/cancelled`，记录保留，不作为通过证据。随后仅提交已验证的原生夹具修正和本脱敏记录，新完整来源重新派发源码CI与双架构/Agent预览。

旧ad049c8b的Build另在手机宿主菜单首个指针点击后未取得菜单而失败，job151858325006原日志保留。Windows同一完整浏览器回归此前通过；现核点击前布局时机，程序定位等待本地字体和两帧布局、显式即时滚动后获取真实坐标，并新增`elementFromPoint`命中与实际菜单`aria-controls`目标一致检查。真实指针点击、15秒读取/菜单等待、所有几何/内滚/轮询/分组与24组布局断言均保持，不直接调用组件开菜单或放宽产品规则；新的本地及Linux同SHA终态随后核。

全量本地收齐：第1片66/66、第2片65/66、第3片64/65、第4片65/65，原清单共262项且无遗漏。两条首轮失败保留：OpenSSL路径缺失的安全守卫已按原58行为检查复验0；中继测试在并行重载时33条握手未达到32槽位满载的观察点，相同维护/中继守卫独立运行自然0（50维护、13配置与7中继检查），原2秒满载/4秒连接时限及产品代码均未改变。对应单项日志为`local-security-openssl-recheck.log`与`local-relay-isolated-recheck.log`。Go完整0、双端后端build/类型/dist/lint与完整24组手机/地区浏览器0保持。

cdb37f21候选源码CI49347686563的两条Alpine3.24原生样本已实际通过钱包0.16单次入账、客机消失、无外部退款及原宿主恢复健康；原日志分别为`ci-cdb37f2-amd64-wallet.log`与`ci-cdb37f2-arm-wallet.log`。该来源Agent预览49347696624为8成功/发布skip；源码Build仍失败于旧驱动的手机菜单首个点击，job151865666043原日志保留，整体CI不能记为成功。新版点击驱动完整本地浏览器复验0；CI新增只保留隔离失败PNG/错误文本的artifact，不上传浏览器profile、认证数据或真实客户资料。随后新源码先核同SHA CI，再完成同SHA双架构发行预览，旧来源部分成功不代替新提交门槛。
