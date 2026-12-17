# Alpine 3.25 稳定版接入与恢复兼容

本轮由 owner 于 2026-12-18 授权实现。既有宿主均由 owner DD 为 Alpine 3.24，不再重复核版本；新宿主 3.25.1 保留等待源码修复。工作分支为 `codex/alpine-325-oss-compat`，起点为 main `5fc17daa45783aa057c7e7ab7817680c2e3f7c7f`。本文件记录实际证据，不代表已经发行或生产生效。

## 已确认的安装失败

通过 owner 在本机密码窗口提供的 SSH 资料，只读取得新宿主的系统版本、原接入目录和完整安装日志。系统为 Alpine 3.25.1；第一轮安装于北京时间 01:12:32 退出 1，日志共 142 字节：

```text
Alpine SSH security: stable 3.25 requires its own signed branch baseline
```

下一行为 SSH 密码认证补丁检查失败。`alpine-ssh-security.sh` 将 3.25 基线限制为开发版并使用 edge，稳定版在安装 Incus/Agent 前主动退出。后续 AppArmor、内核维护和 Agent 终态回执清单也未包含 3.25，不能只删这一条拒绝。原始日志及加密连接资料只在仓库外私有目录保存，未重试安装、改主控、重装或修改客户。

## 实现范围

- 3.25 稳定版使用官方 v3.25 分支的 OpenSSH 10.6_p2-r0 基线；开发版、格式错误、跨系列或低于基线的包继续拒绝。
- 3.25 的 AppArmor 使用官方拆分 profile 组件，保留原包计划、锁、客户与条件性回退。
- 主控、配对执行器和 Agent 识别原身份下的 3.25 内核记录；同补丁系列、原请求、预算和重启屏障保持。3.25 的自动运行资格必须通过双架构真实启动、两类回退和再次更新后确认。
- 扩展实际数据库导出、认证加密/解密和 pg_restore 回归，保存 3.24/3.25 混合宿主、客户 UUID/归属/网络/价格/到期/余额、原管理密钥、SSH/WireGuard 绑定、换址保护与重试状态。
- 通过原生 IPv4 WireGuard/SSH 网络回归核验新握手、监听恢复、方向相关 UDP 故障、换址和身份拒绝。3.25 原生 VM 同时执行隔离网络回归。

## 官方来源与待验证范围

已读取 v3.25 的 x86_64/aarch64 官方 main/community 索引及 aports 3.25-stable 的 OpenSSH APKBUILD。两架构均为 OpenSSH 10.6_p2-r0、AppArmor 4.1.8-r0、linux-virt 7.3.9-r0、Incus 7.0.2-r0。原始索引含 Alpine RSA 签名成员；这一步是 HTTPS 来源/元数据观察，实际 APK 验签由原生 Alpine 测试完成。六份新分支原始 APK 已封存并记录 SHA256/大小，不替换旧分支基线。

Alpine 3.25 内核升级使用较早的官方双架构 3.25.0 cloudinit 镜像，以公开 SHA512 和完整大小固定；3.25.1 继续用于 SSH/内存原生回归。原 3.24.3 镜像/SHA256/升级回退输入保持。

当前主控类型检查已通过。新守卫首轮发现三个测试夹具问题：Windows 多行参数没有完整进入 shell；回退回执误配 verified owner；事后实例变化误要求之前的写入为零。修正为完整 stdin 引用、匹配原 rolled-back owner，以及分别核前置零写/事后身份拒绝；产品身份与回退条件未放宽。复验及其余本地、原生 CI、完整双架构候选、源码/main 交付仍待完成。

真实云 OSS、A 整机完全失联、生产 DNS 切换、原宿主恢复后公网接入与 72 小时稳定性仍须单独验收；隔离 PG/SSH/WireGuard 测试不替代这些范围。B1/ARM 原失败、hold、原 72h、OCIWorker 与客户/账务/单后端保护继续保留。

## 当前本地验证

- server 类型、两个前端及后端完整构建、双端 dist 边界通过；受影响恢复测试夹具与新进程验证器也已另做完整类型检查。
- 360 内核控制通过，其中 141 项为 Windows 无原生 Linux 条件的既有跳过；19 宿主安全控制与 27 AppArmor 维护控制通过，后者 1 项 Linux 专属跳过。Go 1.27.5 完整 provisioning 包通过。
- 四片完整 266 项守卫实际执行完毕：265 通过，1 项 Windows 安装器分组首轮超时。较大 companion/locking 仅拆成更小的 Windows 测试分组，原每子进程 300 秒、全部产品期限/签名/原身份/零写断言及 Linux all 入口保持；冻结后全部 66 项安装器用例逐组复验通过，不将首轮记为全绿。
- 仓库外独立 PostgreSQL 16.14/55453 已实际应用全部 249 迁移。混合 3.24/3.25 宿主真实 pg_dump、AES-GCM 认证归档、解密与 pg_restore 通过；客户 UUID/归属/双栈网络/资源/价格/到期/加密密码/余额、原管理密钥/peer/SSH pin、IPv6 重试及 IPv4 未核实保护保持。恢复库中新进程用恢复的原加密密钥解密两台 Agent 凭据，并验证原消息签名；篡改消息/错误密钥拒绝。恢复后后续 IPv4 更新、有效地址去重、老 schema 迁移及失败原子回退均通过。
- 独立恢复数据库上的真实 PG/受 pin SSH 网关测试通过：root 调度/持久 active 任务阻断网关 IO，终态后自动续接，先落 intent 后发 RPC、失回执复核、历史/就绪目标/重新排队及零第二次修改通过；3.25 原维护状态保持。
- 测试执行错误已记录：首次 Start-Process -Wait 等待了 PostgreSQL 后代树，已正常停止空测试库并改为只等控制器父进程；仅测试夹具缺 incusId/E2 配额、在换址保护中错误插入新客户与新验证器正则转义已修正，产品保护未改变。修改测试分组时另一旧轮仍在读取同一脚本，导致该旧轮 EOF；现已冻结源码，语法通过，受影响分组完整复验，旧错误保留。
- 后端仓库没有 ESLint 配置，原 lint 命令无法执行；类型/守卫/构建证据单列，不新增配置掩盖该边界。

后续继续同来源源码 CI、Alpine 3.25 双架构签名/密码/连续 SSH-SFTP、3.24/3.25 原生内存、IPv4 WireGuard 网络、真实 VM 启动/两类回退/再次更新，以及完整候选包验证。最新原 v1.8.25/v1.8.26 面板升级和原 Agent25 首升已加入，原包 SHA、签名与 sourceCommit 保持。当前未新正式发行或生产部署。

## 158d9e27 续接与原 OpenRC 清理计时

158d9e274aecce3c5677c59b8d524c4d4297c900 已推。该来源 SSH/PG 的 AMD64 与 ARM64 维护任务已成功，包含新 CDN 与原 HTTP 配置的两次实际签名事务、Agent25/26 混合数据库加密恢复及原身份保护。3.25/3.24 VM 50176818511/50176826146、网络 50176841670、完整候选 50176833816 及其它源码/原生检查仍待终态。

该 3.25 VM 的 AMD64 随后完整通过 setup、base、pre-rollback、activated、post-rollback、subsequent-activated 和 qualification-summary，包括最终新内核下 IPv4 WG/固定 SSH/UDP 的实际复验；最终 host 侧校验仍写死回执 branch=3.24，导致 run 失败。只改为严格匹配本轮已限制的所选分支，原 schema/架构/bootId/风格/GRUB、两类回退、再次更新与原身份布尔条件保持，并补双架构双分支及错分支/旧boot/缺回退/数字代替true拒绝控制。新来源须重新取得正式资格回执；保留这轮实际阶段通过及最终失败，不将局部成功记为整轮成功。

ARM 同轮通过 setup/base，但在签名 APK 已验证后，payload 解析拒绝新增 `.dtbo`。独立下载与该原生包相同的官方 aarch64 linux-virt 7.3.9-r0：43464632 字节，SHA256 `252f96d434c05945501f4b55ede97b0160030dbd8ce9f177bfb5cf4fb1d2b8a5`。其中有 442 个 `.dtb`、1 个 `qcom/talos-evk-camera-imx577.dtbo`（2000 字节，root/root 0644，FDT v17/v16兼容）及合法带逗号的 `qcom/talos-evk-lvds-auo,g133han01.dtb`。只扩展设备树命名/后缀校验，保留 aarch64、固定 flavor 根、原签名、完整路径/父目录、属主/权限、哈希、重复/链接/边界与空间预算；不接纳其它文件或跨路径。原 ARM 包现在完整解析 1347 条 payload、450 条设备树项；正反例通过，helper131065/131072字节，上限不变。该离线格式证据不替代新来源 ARM 真启动/回退资格。

另保全 4c2a3192 的 Incus runtime：13 成功/1 AMD64 empty-pool 失败。失败发生在第二次原 DNS helper 验证已全部通过之后，原 OpenRC stop 清理被一次性测试的 10 秒 context 杀死；Supervisor 仍为原 PID/启动时间、处于 `hrtimer_nanosleep`，Python 已退出。已核真实 OpenRC 0.63.2 原源码：`respawn_delay=10` 叠加每次 128ms，`TM_NO_EINTR` 会继续睡眠。因此只把该一次性测试清理 context 调整为 12 秒，原 stop 必须成功、原 PID/启动时间与 Wait4 回收、两份精确历史 helper、未知 helper/自定义 unit 拒绝与原 `-test.count=2`/外层 60 秒均保持。生产 DNS service、维护期限、回退窗口和全部签名/身份规则未变；该补验须新来源原生终态，不用旧局部成功替代。

## 4c2a3192 原生来源失败与官方 CDN 变化

4c2a31925484b418687cb5a16d06ae165bd7df99 已推。9 个 SSH 原生任务成功，但两个维护任务在新加的 3.25.1 实际 Agent 软件包事务中返回 `security package repository needs reviewed update`；ed68 的 3.25 VM 已通过 setup/base，AMD64 在 pre-rollback 返回 `HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN`。完整失败日志在仓库外 ci-4c2a3192/ci-ed68dc45 保存，未将失败记为通过。

已独立读取公开 3.25.1 x86_64 minirootfs，核 SHA256 `b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53` 后只读取原 `/etc/apk/repositories` 成员。它使用 `https://cdn.alpinelinux.org/v3.25/main` 与同路径 community；旧 Agent/内核只接受 `dl-cdn.alpinelinux.org/alpine/v...`，因此两个真实事务同时拒绝官方新来源。修复精确 3.25 HTTPS CDN 路径，并在事务私有文件中规范为已核的官方同分支旧 CDN；原宿主文件不重写。签名、root、SHA、原计划、客户及维护预算不变；新旧来源混用同一组件、HTTP 新 CDN、跨分支、query/fragment、凭据/端口与伪装域名继续拒绝。3.24/旧镜像仍按原历史来源规则验证。

原生诊断只增加固定分支/组件/重复标志，不输出原 URL 或凭据；新增真实来源拒绝与诊断负控通过。内核 helper 为 131043/131072 字节，AppArmor 65533/65536 字节；仅在仓库函数内压缩重复文本和格式以保留原上限。362 内核控制、主控维护计划/原屏障、Go 完整 provisioning/vet/双 Linux 编译及加固守卫通过；错位源码行负控改用真实 AST 行号+1，拒绝条件保持。主控类型/后端构建及两份恢复夹具完整类型通过；独立原数据目录/55453 的真实 PG 认证加密回归再次通过，旧 3.24/Agent25 与新 3.25/Agent26 混用的版本、原凭据和新进程 HMAC 均保留。原生包测试明确将新 CDN 仅在一次性容器中转成原 HTTP 端点，确保两次实际事务覆盖新/旧配置，生产规范与期限保持。3.25 VM 在初始启动和两类回退后的再次更新成功后均要求真实 IPv4 WireGuard/固定 SSH/UDP 复验，最终资格回执在该复验之后才产生。新来源双架构原生/完整候选继续验收，尚未 main/发行或生产操作。

## ed68dc45 续接与额外 Agent 仓库缺口

ed68dc45d44f41a11af59f127fdfe3f4afea5155 已推，SSH 原生/真实 PG 50169825933 为 11/11 成功，Agent 50169826136 已成功。原 906daf77 的 3.24 完整 VM 50163125287 双架构均通过，保留其实际来源，不移记为最新来源成功。ed68 的 3.25/3.24 双架构 VM 50170877167/50170885317、完整候选 50170895171 及源码/内存/Incus 原生仍待终态；此前 baf2d5b6/00c06bdd 的失败保留。

复查发现 `reviewedSecurityRepositories` 仍只接受 3.22/3.23/3.24，影响 3.25 Agent 的安全版本观察与有界软件包维护。新稳定版用例在原代码实际返回 `security package branch unsupported`；修复后 3.25.0/3.25.1/3.25.10 的原官方 HTTP/HTTPS 配置均通过独立 HTTPS 事务，同时拒绝开发版、错误版本格式、edge、跨分支、自定义、重复和含额外参数的仓库。旧宿主配置与原维护写者、租约、签名、计划及客户保护不变；3.24 专用历史 world/Python 迁移不套给 3.25。

该额外修复的 Go 1.27.5 Windows 完整 provisioning、vet 与 Linux AMD64/ARM64 测试包编译通过；SSH workflow 增加同源双架构 3.25.1 实际 APK 签名事务、原配置/完整包清单保护验证，待新来源原生终态。YAML 经现有 js-yaml 4.3.2 解析通过。新增源码须提交后重新核必要 CI、完整候选及真实 VM 资格，未达到门槛不合 main 或发行。

## fa897134 首轮远端检查

产品来源 `fa897134355b1547f256dd564ab6e40b555a3fe7` 已推工作分支，PR #5 为 draft。源码CI50148175883、Alpine50148175926、内存50148176028、Agent50148176136、候选50148413376、内核3.25/3.24的50148413225/50148412446及网络50148415454均按该SHA实际派发。网络双架构已2/2通过；Agent为8成功/1预期发布跳过。

源码与双候选构建被旧来源守卫的8版Agent/70面板用例清单拒绝；更新为保留旧用例的9版Agent42场景、84面板场景，并为v25/v26当前CLI补真实原发布sourceCommit。3.25原生SSH已返回ALREADY_FIXED（第一稳定版即含补丁），此前测试错误要求PATCH_INSTALLED；按精确原始/修复版本关系校正，原签名/最小版本/连续连接验证保持。3.25内存测试在OpenRC0.64.3新增挂载文件系统判断时被旧夹具拒绝；已读官方原包，仅增加该精确已核形式的私有cgroup重定向，不改966MiB/768MiB预算。两分支VM在setup失败，补早期固定phase/line诊断继续定位；不能记为真实升级/回退通过。

所有失败job日志通过completed job API完整保存在仓库外ci-fa897134目录；gh run --log-failed在整run仍运行时不可读的失败也保留。当前修正与新来源复验未完成，不改旧run或tag，不据单项网络/Agent成功合并main或发行。

## 054b50bd 续接与当前修正

054b50bd80900d05649f896e35539be3e5fc16b4 已推分支，新CI50155525368、SSH50155525325、内存50155525322、候选50155747978、双内核50155747477/50155747449均保留。CI当时23成功/7仍运行；3.25 SSH进入admission后发现新vendor默认已为30秒，测试现在同时核精确120/30秒与唯一等待时间变更。3.25内存进入真实daemon验证后暴露Incus7.0.2未被兼容源清单识别；增加精确7.0.2，继续拒绝7.0.3/7.1未知源与7.0.2→7.6数据库不安全回退，Linux编译通过。

3.25.1云镜像setup在原内核必须低于候选的断言正确拒绝；升级回归改用官方较早3.25.0镜像，公开SHA512/大小固定，目标仍7.3.9。3.25.1保留独立SSH/内存兼容测试。3.24真实inspect已取得6.18.68-r0，维护验证据此更新精确目标；原3.24.3镜像及原E04的6.18.66/旧67输入不变。

Incus原生empty-pool中Python安全升级要求精确历史DNS helper，而旧workflow复制了当前helper。核对原e3b9308提交SHA256 f3dbe6d…后，仅在该历史升级场景取此原字节并验hash；另一3327fc3b历史输入及两个生产source pin不变。当前库来源守卫、SSH守卫和新增Linux编译通过；新来源完整原生/候选与main仍待。两批失败的完整job日志分别在仓库外ci-fa897134/ci-054b50bd，未覆盖旧失败。
