# v1.8.25 原接入任务恢复兼容与发行验收

2026-12-17。本文件记录实际证据；源码、CI、正式资产和目标主控生效分别验收。

## 最新现场与遗漏

- 04:57北京时间，主控仍v1.8.23/source 3e2d714108b6，唯一127.0.0.1:3001后端健康。244宿主online、poolFaulted=0、publicIpSyncBlocked=0；34实例running、49deleted。春川#251和客户102运行，新IPv4 168.107.24.22保持。
- #264原任务failed/hardening/GATEWAY_RECOVERY_BUSY；#265原任务已从queued变为failed/hardening/GATEWAY_DNS_HOST_IDENTITY_CHANGED。不能把正常Agent在线或排队文案当作完整接入验收。
- 对#265再次沿原pin执行候选只读加固，一次root SSH实际认证及检查成功；没有ssh-keyscan前置连接，原网关keys/routes/listen保持。SSH已修复，AppArmor尚未启用，未更新宿主或安全回执。旧版的raw身份变化码不能证明当前原身份真的变化。

## 最小修复与保护

- 在现有旧失败自动恢复名单中，仅追加GATEWAY_DNS_HOST_IDENTITY_CHANGED。该raw码来自旧扫描路径；原已安装空宿主、管理员、Agent新鲜度、原管理地址/端口/身份、客户占用、在途任务、维护与未知/活租约检查全保留。
- 重新排队仍使用HARDENING_READ_ONLY_RECOVERY，保留原task/凭据/attempt/host安全状态；worker强制先沿原pin只读复核。确认原身份后才使用既有加固/维护和完整完成门禁。
- 当前复核确认的身份变化归为HARDENING_IDENTITY_CHANGED，不在旧失败名单中；原管理密钥真实拒绝仍为SSH_AUTH_FAILED。不采纳新pin、不重装宿主、不清维护/可售保护或消费补丁预算。
- 包含v24已经验证的双栈地址监测、原WG endpoint恢复、临时管理读失败时保留实例真实状态及接入续接修复。IPv4无云API时仍遵守三次失败/60秒/180秒的当前显示待确认边界；双公网均失联不能宣称即时知道云删除。细节见[原修复证据](release-v1.8.24-validation.md)。

## 本地与发行门槛

- 真实独立PostgreSQL守卫onboarding-hardening-continuation通过新增旧raw码只读续接、原pin/凭据/attempt/host回执保持及当前确认身份拒绝。原真实锁争用、分页、活/未知租约、ARM维护、客户占用、丢失回复、只重启一次、库存准入与SSH_AUTH_FAILED负控仍通过。
- 本地最初测试配置误用不存在的DB角色、夹具未前进调度期限、全局恢复计数误包含另一符合条件的节点，原输出均保留。使用本轮既有隔离DB角色/库；在夹具中前进持久化时间，负控核目标节点不变，没有修改产品调度期限或守卫安全条件。
- v24原Windows全量265项为262成功/3临时目录与文件占用失败；三项短目录复核均退出0，原Linux同源全套通过。不是v25本地全量证据。v25两端类型、5项接入守卫、完整源码/原签名守卫和双端与后端构建已通过；新SHA Linux全量与完整候选待核。
- v24固定tag/source 34d55aee1485eb8506df378fa32c1f5d33b430d4保持。正式两包各329来源文件、8网关ELF、原公钥/签名/负控、完整gzip/tar、属主/权限/链接独核通过。原正式轮105成功/2失败/1预期跳过；ARM镜像仓库鉴权拒绝与AMD限流均保留，当前同tag/source仅补失败项。
- v25保留64旧面板场景并追加v24真实原worker的双架构正常升级、已迁移状态和失败回滚再升级，共70项；原Agent17–24的36项与双首装保持。v24原包SHA256分别f52c47643dd5cf8abb6e451b878144506034df8a129f0b6671d5953b55ceb52b、a6164061b2673758cf5359f522c50229d18f2bca26530c7fcf86eab157d3ccaa，仍必须从原公开包与原签名取得实际输入。原Release 485473034于05:18发布，匿名八资产/正式整轮尚待最终核验，两个公开包的API digest/size已与独核包匹配。
- Agent v1.0.25复用已公开且匿名六资产核验通过的原tag/source 34d55aee1485eb8506df378fa32c1f5d33b430d4。既有来源校验继续逐项核13个Go/兼容组件构建输入不变；不得重新把旧Agent标作v25面板源码或覆盖已发布资产。新来源CI/正式包与这项原Agent发行分别记录。

## 当前交付状态

v25源码待验证提交/推送；同SHA CI、完整候选、main、正式tag/Release及匿名公开资产尚未验收完成。按owner授权继续整条链，不重复询问。原v24正式失败与后续补验分别保全，不移动已有tag。

本次没有代执行生产OTA。正式版本完成后，owner从后台正常成套更新主控与网关，再核两台原接入任务的维护/安全/完成回执。不能只热改helper、循环人工retry或手清门禁；正常宿主/客户、账务、原SSH/WG/Incus身份及单后端保持。独立OSS、A整机失联、B1/ARM失败/hold/72小时与OCIWorker等未新增验收范围不据本次完成。
