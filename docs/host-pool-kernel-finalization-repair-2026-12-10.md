# 机器池内核完成确认与 CLI 更新接续

本记录承接 v1.8.18 / Agent v1.0.21，分别记录已发行、实际生产和追加源码修复。追加源码准备为 v1.8.19 / Agent v1.0.22，已验证阶段沿授权提交推送；尚未完成新同源CI/正式发行或生产应用，不能将实机只读补验当成库存已经解除。

## 已完成的正式来源与生产更新

正式产品来源为 `39b7d90e69bfecdae3c0ba04fed3a091e7505345`。面板 [v1.8.18](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.18) 与 [Agent v1.0.21](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.21) 均已公开，原 tag 不移动。分支 CI 48612998838、SSH 48613008125、Agent 预览 48613018946、Incus 48613028432、原内核 48613040040、完整面板预览 48613049371、main CI 48621615510、main SSH 48621615326、Agent 正式 48621615293、面板正式 48623611977 均已终态成功；预览及候选准备的预期 skip 单独保留。双实际包、公开资产、原发布签名与负控、API 摘要/大小、OTA 清单已独立核验。成绩属于该产品 SHA，不属于本轮未提交的追加修复。

生产任务 #72 首次调用原 CLI：直接启动旧 worker，缺少固定 root launcher 的受控 PATH。下载、验签及迁移通过后，旧 worker 的递归 chown 改变应用属主，新备份安装钩子拒绝 `Untrusted helper source.`；回退又改变共享环境文件属主，数据库启动钩子拒绝 `Untrusted database environment file`，唯一后端暂时停止。失败任务与完整日志保留，不能记录成成功升级。

先核原固定 root helper 与 v1.8.17 源字节相同，使用其 harden 恢复原权限，未重新 seal，环境内容逐字节不变，恢复唯一旧后端。随后 #73 通过原 CLI 与本次进程的受控 root 环境完成正常升级，保留 RUN_DB_CHECKS=1。起止 `2026-12-10T20:16:08.609Z`—`20:18:36.824Z`，终态 success。最新运行检查为 v1.8.18 / `39b7d90e69bf`、唯一后端 PID 1342503、NRestarts=0、127.0.0.1:3001、health 200、recoveryHeld=false。这次环境接续不是项目 CLI 缺陷已经修复的证据；后续源码补丁必须验证实际 CLI 默认入口。

208 台 Agent 全部自然升级 v1.0.21，已逐台经原登记 SSH pin 核对运行 exe 与磁盘 SHA，208/208 匹配正式资产；监督器原签名全部有效，升级结果 succeeded、active journal=0。不能只按登记版本要求替换通用监督器。更新后再次检查十台已分配宿主 16/23/29/48/53/63/64/65/66/97，原 Agent 配置字节/设备/inode、登记、宿主 boot ID、Incus PID/start/ELF、客户名称/UUID/状态全部与更新前相同。主控更新前后原管理身份、凭据及 WireGuard 拓扑比较独立保存；未操作客户或轮换秘密。

## 当前库存与根因

最新已保存样本 `2026-12-10T21:58:33.930Z`：208 在线、175 可售、10 已分配、23 不可售。与 21:05:27Z 相同，上一轮 50 不可售自然下降后仍稳定阻断 23 台，不能报告全池完成。22 台保持 restoring / pending 完成确认；#93 保留原 restoring / HARDENING_KERNEL_PREPARE_FAILED，没有清门禁或改原维护记录。

原内核准备记录保存完整软件包版本。#67/#92/#223 的实际变化包含原允许的 libseccomp/sqlite/xz 补丁，以及 Python、ndbm 和 pyc 组从 3.14.10 的已审核组合升级至 3.14.11-r0。旧补验只允许叶子库，拒绝 Python 组为 HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED。pyc 与 python3-pyc 是实际签名的空元包，还需单独取得和验证原生元数据，不能把空 payload 当作缺失/未知包。

首次旧 verified 完成确认会先持久化 restoring/pending。之后 Agent 错误改为 waiting-authority，旧自动入口仅接受 legacy-terminal 错误与 verified 阶段，未继续同一 pending 完成确认。普通安全队列还优先处理第一个在途 owner，不能依赖它及时补齐所有旧终态，也不能清记录绕过它。

## 追加源码修复

- 内核补验保持同一包集合，仅支持与 Agent 一致的已审核 Python/ndbm/pyc 组合；其他版本、部分升级、未知包、依赖变化与回退继续拒绝。原索引、签名、版本/架构、完整当前文件及原内核/身份/准备摘要核验保持。
- 两个已审核空元包仍要求准确包名/版本、noarch、python3 origin、size=0、准确依赖、无脚本 payload 及完整原生签名；只在私有缓存取包，不安装软件包。
- pending 完成确认由相同认证队列入口持续续接，不依赖首次错误文字；失败保留原 fence、持久错误和退避，已 released 的旧报告不重新开启维护。丢回执之后自然重启，重新证明同一原候选，只将最终确认绑定当前 boot，不改原 request/boot/hash/期限/重启屏障。
- CLI 在创建任务前核原 root helper、当前发行源、seal 和固定 systemd 单元，再进入与网页相同的 root worker。生产禁用 systemd、缺失/不可信启动器、变更源、额外启动钩子均拒绝；启动失败只结束未被认领的 pending。默认脚本不直接 spawn 特权 worker，不再为 artifact 更新修改全局 corepack/pnpm。

## 已取得的追加验证

原内核规划 342 控制通过（135 项原条件 skip）、Incus 45 控制通过、Python 补验 13 组通过、真实 PG 自动接续/丢回执/报告变化/自然重启/hold/客户保护及 HMAC 心跳通过。CLI 包含 root 路径、当前模板字节、seal、额外启动钩子及任务参数负控，最新单项已过；原 system-update 三项合计自然0，193 Bash/dotenv 数据、真实下载/断连及 pending 处理全部通过，Windows system-update 22m35s，不能因慢而跳过。源码还补新正式基线18/Agent21及双架构实际CLI公开签名包往返，完整全量/双架构/实际CLI与同源交付继续，不将前一成绩搬为后续已变更源码成绩。

最终双端前端/后端完整构建与 dist 边界自然0，Go 全包 `go test -work ./...` 自然0，升级包64.487秒；保留本轮自有临时目录，不关闭防护或跳断言。新来源/原下载/Agent签名守卫、50协议、13+7 Python、45Incus与前端路由均通过；259全量四分片正在执行。实际发行 CLI往返、双架构原生/预览与同源CI仍待，当前阶段提交推送不等于发行或生产更新。

经原登记 pin，在 #92/#93 仅调用原内核只读验证函数；变化包补验写入独立自有 scratch，未执行内核 execute、prepare/reboot/rollback/complete，未写原 kernel/owner/Agent journal。#92 九个包的原签名/当前 manifest、原内核文件和服务核验通过，41.561 秒；#93 四个包同项通过，31.800 秒。两台实际 kernel 匹配原候选，原 kernel journal 字节/校验保持。该证据证明追加补验能验证真实原记录，未解除生产 pending 或替代正常更新后的自动续接实证。

本地新隔离 PG 在原数据目录身份确认后启动；首次适配器因工具包缺 psql 查询失败，保留原进程/目录，改用已有 pg 驱动创建同一专用数据库，没有重复初始化或启动。248 迁移已成功，测试来源与生产数据库分开。

## 保持未验边界

客户价格/账期/归属/资源/IPv4/端口及原 dedicated IPv6 映射保持；dedicated IPv6 仅 checkedAt 刷新。三条通用 ipv6 字段有变化，实际客机地址与选择路径待补核，不能直接称全部客户记录未变或公网地址归一化。全池 48h、历史 B1/ARM 灾备失败、hold/72h/OCIWorker、真实 OSS 公网整机失联恢复，以及历史秘密撤销和整机可信分别保持未验范围，不由发行/签名/本轮局部验证推断完成。

全部原始任务、快照和工具输出位于仓库外私有事件目录；不提交凭据、私钥、原日志或备份。
