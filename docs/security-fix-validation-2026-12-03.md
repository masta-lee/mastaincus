# 2026-12-03 修复与验证

Owner在Gemini复核后要求修好并推送GitHub，继续按原门槛推进新版。本批基于 `b7182a78ba67c0ba64b861ddf83e909844f4f29d`，先保存已完成的UTC修复，原B1恢复启动问题继续处理。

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

## 原B1仍需收口

R34保持正常停止、原磁盘和已恢复数据库／身份、recovery hold。原restore结果为 `manual_recovery_required / OSS_BACKEND_SERVICE_FAILED`。

Owner补充的Gemini截图记录了R32被离线安全巡检占用维护锁的根因和R33修正。当前R34实际guest-flow已在隔离前停止该timer／service，核flock可用并在安装工具后复核，原失败与30秒预算保持。

本轮解码原正常停止盘已捕获的真实systemd journal，1874条该boot记录完整读取。原始解码和单元正文只留仓库外；没有启动B1、挂载原盘、还原数据库或重复整盘hash。服务在06:52:53 UTC开始受保护启动，06:54:27 UTC收口时控制进程被TERM终止；还没有足够执行身份／耗时证据确定卡住的具体子程序。该轮尚未完成，不能放宽启动限制或删除hold标绿。

日志解码首轮memfd入口不适用，随后发现SSH进程退出回执早于全部stdout排空；改为私有RAM普通journal文件并等待EOF后，完整记录成功解码。原不完整传输保留，诊断摘要为 `logs/security-fix-20261203/r34-systemd-failure-summary.json`。

正式发行、原完整灾备及生产可信恢复仍按原台账单独验收。此次记录不会改变原72小时失败事实或209台公网SSH访问范围的待确认状态。
