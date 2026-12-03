# 2026-12-03 修复与验证

Owner在Gemini复核后要求修好并推送GitHub，继续按原门槛推进新版。本批基于 `b7182a78ba67c0ba64b861ddf83e909844f4f29d`，UTC修复已以`63e42d17b371190e5dcb42c739ec9bbfe86e2d1e`保存推送。Owner随后明确Codex提交剩余链接批处理与浏览器夹具修复后，由Gemini接手原B1的R35，专用入口见[GEMINI_R35_HANDOFF.md](../GEMINI_R35_HANDOFF.md)。

## UTC连接配置修复

Prisma、备份查询和恢复事务现在共用 `server/src/lib/postgres-utc.ts`。先解析node-postgres实际采用的最后一个URL `options` 参数，保留原有效选项，再将UTC作为最后一个启动设置；从连接地址移除已解析的 `options`，避免它覆盖最终Pool配置。其他连接参数保持。

选项拆分和转义按PostgreSQL原生 `pg_split_opts`，保留转义空格、反斜线和原生末尾转义语义。参考官方[PostgreSQL 16实现](https://github.com/postgres/postgres/blob/REL_16_STABLE/src/backend/utils/init/postinit.c)。非法连接地址和空参数只返回固定错误，诊断不包含连接正文。

当前验证：

- server类型检查通过。
- 后端完整构建及测试清单检查通过。
- `test:platform-backup-guards`通过；新增控制使用实际pg Client解析配置，验证UTC不能被URL覆盖、其他参数和转义保留。
- `test:startup-database-safety`、`test:financial-integrity-guards`、`test:platform-backup-interruption-guards`全部通过。
- Debian 13 ARM的真实PostgreSQL 16私有RAM／PID／网络namespace中，8个场景通过：非UTC服务器、URL时区覆盖、转义空格、反斜线、末尾转义、重复参数、ASCII空白和长格式时区选项。每次连接实际查询会话时区为UTC；自定义statement_timeout与application_name按PostgreSQL原生优先级核对。
- 原测试机唯一后端和原PG的PID／invocation、安装环境、授权文件及身份文件前后保持；测试集群在私有namespace停止，生产数据库未使用。结果为 `logs/security-fix-20261203/utc-native-result.json`。

原生验证工具首次在执行前因字符串界定错误被Python拒绝；后续发现测试日志目录权限和已结束的测试包路径不适用。各失败源保留在同一logs目录，改用已核原安装的pg库后实际8场景通过。这些夹具失败不作为产品修复或通过证据。

同提交CI、实际双架构签名候选和新版发行按后续实际终态补记。

## 链接批处理与浏览器夹具

`deploy/incudal-online-task.sh.example`将逐链接readlink子进程改为GNU readlink的NUL批处理，保留原两次完整SHA、精确链接记录、外部链接拒绝及受保护共享.env例外。输出条数与生产者退出状态分别检查，输出完整但返回失败也必须拒绝。新helper为20681B／SHA256 `c2a63020a260a24eeae8a1cd583c422a4918e3cd2365e62df8dd339989ed9ea4`。

原5ab完整19938字节保存在`scripts/fixtures/recovery-pre-batch-root-helper.sh`，已逐字节比对63e42d17包源助手一致。安装器仅保精确C2／5ab／2c／15fd pins；已核较新launcher在旧源码回退时必须有逐字节相同的受保护secure copy。反向降级和未知摘要拒绝，原a241仍需原seal认证。

UTC提交的CI 47110270256已终态29项成功、1项失败。唯一失败为`test:review-auth-refresh`的`refresh request admission timed out`：客户端原5秒冷却可以直接准入HTTP，旧夹具仅等待新refresh导致原3秒期限误超时。本批只修夹具观察实际HTTP、refresh及共享门禁；原客户端API和期限保持。新增同文档冷却场景先在旧夹具确定性复现，再在修复后通过。

本批检查均已取得自然退出0：

- ARM私有RAM／PID／网络namespace的链接及共享环境23项、启动归一化63场景，零skip；原服务PID、原环境及身份文件保持。15fd原正式整包可选矩阵仍须后续双架构预览覆盖。结果为`logs/security-fix-20261203/link-native-result.json`。
- 完整登录刷新浏览器回归，包含28个失效预刷新回执、双入口、跨账户／会话／角色及冷却期准入。
- 仓库来源、前端路由、平台备份、安全修复守卫及Bash语法检查。
- 完整安装器守卫；坏SHA、不安全tar、缺失helper等负对照按预期拒绝。
- 完整系统更新守卫；Bash／dotenv193场景、可信回滚、下载完整性／重试／断线与子进程控制通过。Windows专属链接／进程组限制仍由Linux证据分别覆盖。

误调用不存在的`test:system-security-fix-guards`未计作通过；正确的`security-repair-guards`已执行通过。63e42d17预览47110879756为17必需成功、Release skipped，但其助手仍为5ab，不代替本批C2候选。新同提交CI、双架构预览、实际签名包及R35分别验收；链接优化尚未证明解决原B1受保护启动失败。

源码已以`f718eb330d1f9973da4e7432640b911ec5841320`原子推送main和工作分支并核远端SHA。[CI 47129344081](https://github.com/masta-lee/mastaincus/actions/runs/47129344081)和[预览47129516582](https://github.com/masta-lee/mastaincus/actions/runs/47129516582)已绑定此完整提交。

该CI的Tiny Cloud原生job144334443422在`smoke-provisioning-six-incus.ts:220`的DNS修复后组合检查返回1，实例创建／密码SSH／资源检查已通过，具体失败子步骤和stderr未被旧断言保留。完整日志114375B／SHA256 `24f4bfea8636fe792514041f8ca66517e5217d820a9d4711d1b638aed825fe36`仅仓库外保存。后续只补测试的末尾4KiB脱敏诊断与该固定无凭据检查的shell跟踪；原检查条件、15秒命令及8秒解析期限保持。server类型和`test:dedicated-delivery`均自然exit 0。尚未确认DNS根因，不以没有诊断的重复运行或放宽期限称已修。

## 提交与云端终态

`f14182a1652f98fb6460c9bc33dd2a20552e6b11`已原子推main和工作分支并核完整SHA，仅在f718之后补Tiny Cloud诊断及交接记录。[CI 47132492232](https://github.com/masta-lee/mastaincus/actions/runs/47132492232)终态30/30成功，Tiny Cloud两架构在原条件及期限下通过。f718的CI终态29成功／1失败，原刷新失败步骤成功；预览47129516582终态17必需成功／Release skipped，实际包未独审。旧DNS失败具体子步骤无法从旧日志追回，保留原失败及新增诊断，不能宣称已定位某个DNS产品缺陷。

[f141预览47134301023](https://github.com/masta-lee/mastaincus/actions/runs/47134301023)已终态16项必需成功／1项ARM旧worker回滚job144358426084失败／Release skipped；双首装成功。原正式包校验及80项Linux归一化控制通过，退出70为预定故障注入，日志记录自动回滚收口和旧后端健康。随后`smoke-legacy-online-upgrade.mjs:106`对实际systemd启动回执的断言未通过，原断言所用执行字段未输出；完整旧版回滚／身份验收未完成，不放行候选或正式发行。此前基线502之后已通过基线，不作为该断言根因。

完整29652B日志仅仓库外保存，SHA256 `eefb751b985840da083d7d78b0a1ca81ae87ae520bfe021291b5db13665141d8`。下一步取原Unit状态、InvocationID／PID、ExecStartPost及单调起止时间，保留原成功／绑定历史回执判断。独审启动器仅绑定新来源并反向还原原实现，未执行下载或审包；完整候选验收、R35及正式发行仍未完成。R35专用交接见仓库根文件。

## 2026-12-04专项复现准备

为定位f141的ARM旧worker回滚回执失败，先只读检查该失败预览的精确ARM输入。保留原归档审查实现，仅绑定来源／API元数据／固定Git内容；反向替换后逐字节还原原实现。实际artifact15739516970的ZIP为219505488B，API摘要`d95047a658d3da192392bc1491597e1108a67bb20469756daf410d43883445f7`匹配；tar为220497185B／SHA256 `3b95802b7c60ce1efcc479b6481f47bb6bc617c757bdbb2cd8949109f2d109ee`。原发行公钥签名、321份固定Git源、8个ELF、权限、全部链接及完整归档核验通过，85.774秒、自然exit 0、stderr为空。只下载一次到RAM，磁盘无归档写入；不把包真实性通过算作原16/17预览通过。

结果在`logs/diagnostic-f141-arm-artifact-20261203/`。在现有诊断工作流增加一个固定ARM／legacy／rollback入口，仍使用这个精确包、原发行公钥和原v1.8.14包，不构建或发布。原断言保留，新增输出仅为原生读取器已验证的unit字段、命令参数摘要及受保护文件元数据；只上传限定JSON，保留原失败退出。来源守卫验证32个入口组合互斥及固定来源／签名／原包／退出／输出界限，Node及YAML／9段内嵌Bash语法均通过。一次Python辅助YAML检查因PyYAML未安装而未执行，改用已有js-yaml后通过，不计前者为验证证据。

## 原B1仍需收口

R34保持正常停止、原磁盘和已恢复数据库／身份、recovery hold。原restore结果为 `manual_recovery_required / OSS_BACKEND_SERVICE_FAILED`。

Owner补充的Gemini截图记录了R32被离线安全巡检占用维护锁的根因和R33修正。当前R34实际guest-flow已在隔离前停止该timer／service，核flock可用并在安装工具后复核，原失败与30秒预算保持。

本轮解码原正常停止盘已捕获的真实systemd journal，1874条该boot记录完整读取。原始解码和单元正文只留仓库外；没有启动B1、挂载原盘、还原数据库或重复整盘hash。服务在06:52:53 UTC开始受保护启动，06:54:27 UTC收口时控制进程被TERM终止；还没有足够执行身份／耗时证据确定卡住的具体子程序。该轮尚未完成，不能放宽启动限制或删除hold标绿。

日志解码首轮memfd入口不适用，随后发现SSH进程退出回执早于全部stdout排空；改为私有RAM普通journal文件并等待EOF后，完整记录成功解码。原不完整传输保留，诊断摘要为 `logs/security-fix-20261203/r34-systemd-failure-summary.json`。

正式发行、原完整灾备及生产可信恢复仍按原台账单独验收。此次记录不会改变原72小时失败事实或209台公网SSH访问范围的待确认状态。
