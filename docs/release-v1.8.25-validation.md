# v1.8.25 原接入任务恢复兼容与发行验收

2026-12-17。正式版本已发行；源码、CI、正式资产和生产生效分别记录。

## 修复范围与代码审视

- 包含v24的IPv4/IPv6地址监测、原WireGuard endpoint恢复、临时管理读取失败时保留客机真实运行态及接入续接修复。不接入或要求配置甲骨文云账号API。IPv4无云API时保留三次失败/60秒/180秒的当前显示待确认边界；双公网均失联时不以超时宣称已确认云删除。详见[双栈与接入修复](release-v1.8.24-validation.md)。
- 本轮只将旧raw错误GATEWAY_DNS_HOST_IDENTITY_CHANGED加入既有原接入自动恢复名单。旧扫描部分回复可能误记身份变化；重新排队使用HARDENING_READ_ONLY_RECOVERY，沿原pin先只读核验，保留task、凭据、attempt、宿主安全回执及补丁预算。
- 当前确认身份变化仍为HARDENING_IDENTITY_CHANGED并阻断；真实认证拒绝仍为SSH_AUTH_FAILED。不采纳新pin、不重装宿主、不手清维护或可售保护。
- 原已安装空宿主、管理员授权、Agent新鲜度、原管理地址/端口/身份、客户及预留占用、在途任务、维护、未知或有效租约检查保持；PG锁争用、公平分页和有界只读续接保持。

## 同来源验证与源码交付

发行来源：`254f5d8c950c9f6cf13313d53c7025aa23c3afdc`。Agent v1.0.25原发行来源：`34d55aee1485eb8506df378fa32c1f5d33b430d4`；11项Go/兼容组件构建输入逐项不变，原Agent tag、签名和资产保持，两个来源分别记录。

| 证据 | 运行 | 结果 |
|---|---|---|
| 工作分支CI | [49908848210](https://github.com/masta-lee/mastaincus/actions/runs/49908848210) | 30/30成功 |
| 原生SSH与真实PG续接 | [49908848175](https://github.com/masta-lee/mastaincus/actions/runs/49908848175) | 9/9成功 |
| 双架构管理网络 | [49909273409](https://github.com/masta-lee/mastaincus/actions/runs/49909273409) | 2/2成功 |
| 完整候选 | [49909268380](https://github.com/masta-lee/mastaincus/actions/runs/49909268380) | attempt2，113成功+1预期Release跳过 |
| main CI | [49931108576](https://github.com/masta-lee/mastaincus/actions/runs/49931108576) | 30/30成功 |
| 正式发行 | [49935718783](https://github.com/masta-lee/mastaincus/actions/runs/49935718783) | attempt2，113成功+1预期候选Agent准备跳过；发布成功 |

- 本地两端类型、5项接入守卫、完整源码/原签名守卫、双端及后端构建，以及真实独立PG旧任务续接和身份/认证/租约/客户保护负控通过；新来源Linux全量265项通过。无源码变化后不重复已通过检查。
- 候选及正式版均含70旧面板场景：原64项加v1.8.24原公开包/原worker的双架构正常升级、已迁移回滚状态和后半程失败回滚再升级。原Agent17–24的36项及双首装保持，不用首装或新worker替代原旧包升级。
- [PR #2](https://github.com/masta-lee/mastaincus/pull/2)已合并，mergeCommit为发行来源；main同来源及对应CI终态已核对。最终文档补交为docs-only提交，main文档提交与固定tag/source分别记录，不移动tag。

## 原失败与诊断复验

- 候选attempt1为112成功/1取消/1预期跳过。v1.8.17 AMD64 rollback/legacy原job153827797474超过30分钟上限后取消；原终态及GitHub注解保留。单任务和整轮日志接口无法取得原日志，不能从原轮确定内部停住的具体原因。
- 仅请求该项同提交诊断复验。新job153886021049于2026-12-17 07:10:18至07:18:24北京时间成功；成功日志证明原worker后半程失败、组件/身份回退、再次升级、迁移/helper/校时安装及唯一健康后端。原112项完成时间与步骤结论保持；GitHub克隆后job ID变化，不声称ID不变。
- 正式attempt1为109成功/3失败/2预期跳过。v1.8.14 ARM64 clean在原APT安装时出现Ubuntu ports域名解析/路由错误；v1.8.16 ARM64 rollback在官方Release索引准备时退出100；v1.8.22 ARM64 migrated-atomic在准备HTTPS测试源、安装nginx时退出100，原命令输出被隐藏，具体原因未能从原轮确定。三项均在候选worker升级前失败，原完整任务/日志冻结。后续同轮多个ARM64实际旧worker成功与本机官方HTTP/HTTPS签名索引200分别记录，不以本机探测替代原runner恢复证明。
- 仅请求原失败项及其依赖发布任务的诊断复验；正式最新attempt2全部必需成功。原109成功任务的开始/完成时间和步骤结论逐项保持，两个原artifact ID/大小/digest保持；新任务ID变化。原失败及nginx原因未明事实保留，没有修改来源、包、签名、权限或产品门槛。
- 正式tag首次本地后验比较因PowerShell数组拼接产生单个expected元素而误报；保留失败记录，随后按结构化两行独立读取远端核验annotated object和完整source一致。标签没有重建或移动，正式发行来源保持。
- GitHub jobs元数据100条分页连续502，30条分页正常。监测/严格验收/独立包绑定仅调整分页与总页数计算，来源、唯一ID、总数、70/36/2、签名与完整来源字节、预期skip等门槛不变；原工具及失败记录保留。
- 本地早期PG角色、夹具持久化调度时间、全局计数包含另一合格节点的失败保留。复验用原隔离角色/库并核目标负控，不修改产品期限或安全条件。v24原Windows全量262成功/3临时目录与文件占用失败、三项短目录成功复验及Linux全量分别记录，不当v25本地全量证据。

## 正式包与公开下载

正式标签`v1.8.25`固定指向上述来源，发布时间`2026-12-17T08:56:16+08:00`，Release ID `485671524`。

| 架构 | 字节数 | SHA256 |
|---|---:|---|
| amd64 | 221815155 | 5169386fd6cf3c97b38d284c9d991cdea21259c5a461247128555649ccb83577 |
| arm64 | 221190433 | ec9364038b90c7acb2235bf74f4bfa2c46d6131842d0a560baf95a002efeaff7 |

- 两正式artifact独核：各329来源文件完整字节对应、8网关ELF、gzip/tar尾块、权限/属主、零不安全路径或链接、零私有配置或镜像缓存；原公钥/签名和负控通过。实际归档读取保留在RAM，不覆盖原冻结证据。
- 匿名逐项下载核八公开资产，实际字节/API digest/size与独核包一致；双OTA manifest字节相同，版本、来源、双架构hash/大小/签名及latest正确，不只用API元数据代替实际下载。
- v24固定tag/source保持；正式49897951351 attempt2为107成功+1预期候选Agent准备跳过。原ARM镜像仓库鉴权、AMD限流及额外组件轮限流失败保留。重跑上传新资产ID与manifest时间，Release保留首次发布时间；严格重发验收绑定固定tag/source/run/attempt2/Release ID、六签名资产字节和八新资产同发布job时间窗，实际正例与9项负控通过。原公开验收脚本不改。

## 生产事实与交付边界

2026-12-17 08:59:42北京时间只读核验：生产v1.8.23/source 3e2d714108b6，唯一127.0.0.1:3001后端健康；244宿主online，poolFaulted=0、publicIpSyncBlocked=0；春川#251 online、客户102 running，当前IPv4 168.107.24.22。#264 failed/hardening GATEWAY_RECOVERY_BUSY；#265 failed/hardening GATEWAY_DNS_HOST_IDENTITY_CHANGED。

此前04:57生产v1.8.23、244宿主online、poolFaulted/IP保护均0，春川客户102运行及168.107.24.22保持，#264/#265未完成。#265候选沿原pin一次root SSH只读加固通过，原网关keys/routes/listen保持，但AppArmor当时未启用；不代表完整接入或生产新版验收。

本次没有代执行生产OTA。Owner从后台正常成套更新主控与网关获得修复，再核原接入任务完整维护、安全及完成回执；发行不能替代现场完成。不能单独热改helper、循环人工retry或手清门禁。正常宿主与客户、账务、原SSH/WG/Incus身份及单后端保持。独立OSS、A整机失联、B1/ARM失败/hold/72小时与OCIWorker等未新增验收范围继续单列。
