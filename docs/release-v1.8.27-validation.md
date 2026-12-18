# v1.8.27 Alpine 3.25 接入、恢复与 IPv4 管理通信验收

2026-12-18。正式 [v1.8.27](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.27) 与 [Agent v1.0.26](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.26) 已发布。源码、发行、隔离回归与生产生效分别记录。

## 问题与最终修复

新宿主 Alpine 3.25.1 在安装 Incus/Agent 前被旧开发版 SSH 基线拒绝，原日志位于 /root/.incudal-onboarding/71b556f2-80ae-4868-904a-c9e631455644/install.log，退出1。该目录由安装器以root权限保护，原日志/加密SSH资料仅仓库外保存；未重装或重试目标宿主。

- 支持稳定3.25官方同分支OpenSSH10.6_p2-r0，拒绝开发版/错误格式/edge，保留3.24。
- 核官方原镜像后补精确 https://cdn.alpinelinux.org/v3.25 来源，私有事务规范为原官方同分支HTTPS；宿主原配置不重写，重复别名/跨支/query/fragment/凭据端口/假域名拒绝保持。
- 支持Incus7.0.2、AppArmor拆分profiles、主控/Agent内核状态与ARM DTBO/合法逗号DTB名；原签名/根目录/属主权限/完整哈希/父目录/空间与回退保护保持。
- 相同旧主控false协调状态保留只读就绪检查，真实撤权及TLS/认证/MAC/解码失败继续取消和清许可。
- 当前受锁调用内，私有APK只有FD/命名路径及全部stat字段不变才复用已完整验证的证明；变化重读，普通文件与最终签名/模块/DTB/启动/期限保持。kernel131065/131072B、AppArmor65525/65536B，不提高原上限。

## 源码与发行来源

源码为36703efd2be965226f2045c159ff614a8a434880，分支codex/alpine-325-oss-compat。[PR #5](https://github.com/masta-lee/mastaincus/pull/5) 已合并，main从5fc17daa安全快进到同SHA。

| 证据 | 终态 |
|---|---|
| [工作分支CI50190460532](https://github.com/masta-lee/mastaincus/actions/runs/50190460532) | 30/30成功 |
| [main CI50204666418](https://github.com/masta-lee/mastaincus/actions/runs/50204666418) | 30/30成功 |
| [完整候选50191116378](https://github.com/masta-lee/mastaincus/actions/runs/50191116378) | 133成功、1预期Release跳过 |
| [正式发行50209154397](https://github.com/masta-lee/mastaincus/actions/runs/50209154397) attempt2 | 133成功、1预期候选Agent准备跳过 |
| [Agent正式50204666474](https://github.com/masta-lee/mastaincus/actions/runs/50204666474) | 9/9成功 |

面板annotated tag对象8f75c938eb39f87555989f0c15ef1aaeeeeb31a8指向上述源码，Agent轻量tag同源。Release ID487358415，公开时间2026-12-18T03:39:16Z；Agent公开时间03:39:16之前的01:59:51Z。正式标签与原资产不移动、不覆盖。

## 验证与准确边界

本地类型、恢复夹具完整类型、双前端/后端构建与dist边界、Go1.27.5 provisioning/vet/双Linux编译、365内核及对应安全/AppArmor/SSH守卫通过。Windows142个Linux专属条件单列；完整266入口首轮265成功/1安装器分组超时保留，冻结后全部66安装器用例逐组补验通过；本次Linux发行构建实际通过全套266入口。

| 同源码原生 | 结果 |
|---|---|
| SSH/混合PG/受pin原管理恢复50190460527 | 11/11成功，main50204666411同样11/11 |
| 内存50190460713 | 10/10成功；966MiB宿主/768MiB客户原预算保持 |
| Incus50190460680 | 14/14成功 |
| IPv4 WireGuard/固定SSH/方向相关UDP与换址50191123685 | 双架构2/2成功 |
| 3.25 VM50191103301 | 双架构成功，原身份、7.3.9新内核、两类回退、再次更新及最终IPv4WG实证之后产生资格JSON；同SHA、5个真实boot身份 |

3.24独立50197367148在e870d8f9774f84c01eb448ed03bf9e531242e432双架构真实启动/两回退/再次更新均成功，运行6.18.68；与生产源码只差2个CI驱动的4条只读诊断语句，server/agent/deploy字节完全相同。两个原资格JSON已独核，不把此run改记为367来源。

原367来源50191109435的两次ARM失败均保留：第一次stage末端原请求过期；第二次prepare成功后TCG慢启动未在测试器600秒内取得原SSH回执。原59秒/20分钟/600秒与身份/回退检查未放宽。这些一次性完全仿真失败不作为成功证据，也不等同于客户现场故障；完整生产代码的独立通过范围如上。

完整候选/正式包含84原面板、42原Agent、双架构首装、已迁移留库状态和后半程故障回退再升级；原包SHA、签名和原worker保持。正式attempt1为131成功/1 v1.8.14 ARM rollback/current失败及2跳过，日志已保全：升级自动回退与原root回退已完成，验证器观察未取得daemon-reload清除前同一新invocation的完成元组。只补跑该失败及依赖发布，原worker/包/源码/标签/严格回执条件不变；attempt2该项154877118597于03:38:31Z成功，发布154880650622于03:39:19Z成功，原失败不改绿。

## 备份、换址与客户保护

独立PG16.14实际249迁移和混合3.24/Agent25、3.25/Agent26的pg_dump→AES-GCM认证归档→解密→pg_restore通过。原HMAC/管理密钥/SSH/WireGuard peer/客户UUID、归属、双栈网络、配额、价格、期限和余额保持；后续换址索引/去重及旧schema迁移失败原子回退通过。受pin SSH的hold、intent-before-write、失回执续接、自动重排和零第二次修改通过。自建PG55453/PID5732核原数据目录/pidfile/端口后已正常停止；不删原备份、日志、缓存，不动5432或其它聊天私有资料。

本轮未执行生产OTA、DNS、生产数据库恢复、宿主重装/重试或客户操作。目标主控/新宿主通过owner的正常成套更新后另核原任务实际完成。真实云OSS、A整机完全失联、公网DNS接管、持续客户公网连接与原B1/ARM/hold/72h/OCIWorker未验/失败边界保持；隔离回归和发行不代表完整灾备完成。

## 正式实际包与匿名资产

| 架构 | 字节数 | SHA256 |
|---|---:|---|
| amd64 | 222082218 | 09f39446bce62a5f94ef42091d934e63d60da37368b5dc4ca8a92262af87ca81 |
| arm64 | 221217744 | dcdfb77ca71b2ae466c1e6a70a17e1c8acfe499d3e5428e871ce8d79c539feaa |

两正式包各323份仓库原源码、8个双架构ELF、31k条root属主/权限和有界包内链接、完整gzip CRC/tar尾块、版本/source、原面板/网关签名及错hash/架构/版本/签名拒绝独核通过。公开8资产均匿名HTTP200，API digest/size、两包与已审计原件、sha256文件相符；两份OTA清单字节相同、2架构原签名/版本/原包绑定通过，latest指向v1.8.27。

Agent四正式ELF原签名/sha/大小/架构/Go1.27.5及负控通过，逐字节等于同来源已跑原Agent升级/认证回退的候选四ELF。原buildvcs=false保持，不虚称ELF携带vcs.revision；来源由原tag/CI/publisher manifest及字节等价核对。

全部原始记录与凭据仅在C:/Users/adminuser/.codex/private/payincus/host-install-inspect-20261218；本文件只保存脱敏事实。封账文档不改变上述源码、tag、CI或正式包来源。
