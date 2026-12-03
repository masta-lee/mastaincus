# ARM 旧版回滚启动回执验证

本轮继续完成 owner 已授权的修复、恢复验收和新版发行。本文记录验收工具的具体缺口与证据，不把测试工具修正解释为生产已经部署。

## 已核结果

- 源码 `1aa75bd13b8f66e9037fc19ba19367992b6f0dbc` 的 [CI 47162823575](https://github.com/masta-lee/mastaincus/actions/runs/47162823575) 终态 30/30 成功。
- 固定 [专项 47163223306](https://github.com/masta-lee/mastaincus/actions/runs/47163223306) 仅启动 ARM job 144456164594，终态 success；另外四个诊断 job skipped。原 worker 退出 0。
- 专项复用失败预览 47134301023 的原 f141 ARM 包，artifact 15739516970；tar 220497185 B，SHA256 `3b95802b7c60ce1efcc479b6481f47bb6bc617c757bdbb2cd8949109f2d109ee`。原 v1.8.14 包、签名和 worker 保持。
- 专项 artifact 15755088358 已下载，仅含三份限定 JSON。`execution-snapshots.json` 为 20402 B，SHA256 `709f8eb9efda81d4fddc43c865ca14ac05024d5b1fbe35ae96a9736fe30398c4`；原始子进程日志没有上传。

实际 `rolled-back` 与重试前 `before` 都绑定 InvocationID `ee4f0b735d8f41539518f052b3108829`、MainPID 23198。仓库启动钩子 PID 23199，exitCode=1、exitStatus=0，单调起止 383748087～383804942 微秒；落在后端启动 383747105 与 active 383818440 微秒之间。再次升级后 `after` 为另一真实 invocation，钩子 PID 26721 同样成功，完整时间顺序通过。

原 f141 预览 job 144358426084 仍为失败：它没有留下断言所用的原生执行字段。专项一次成功不能确定原失败由配置重载造成，也不能替代完整同提交预览。

## 已确认的验收缺口与本批改动

普通旧 worker 回滚和最后重启只检查最终快照；已有的同 invocation 历史回执分支只用于另外三个 root 回滚阶段。systemd 配置重载清空执行字段时，普通阶段无法使用已经验证的历史完成记录。

本批仅改验收与诊断工具：

1. 在原 worker 执行前启动只读观察器。旧安装尚无新启动钩子时仅等待不存在；出现文件后必须完整匹配签名候选的 SHA、大小、root 属主、单链接和权限。等待计入原 300 秒观察窗口，不扩大产品期限。
2. 回滚、重试及最后实际重启分别保留独立回执文件。停止并核观察器自然退出后，普通回滚／重试前／最后重启可调用原 `hasRecordedRepositoryStartup`。原同 invocation、PID、时间、命令、unit 文件和 normalizer 的全部绑定保持。
3. 固定 ARM 专项增加确定性重载控制：先要求实际完整启动回执成功，再执行不重启进程的 `systemctl daemon-reload`；要求原快照判定确实拒绝，而原绑定历史回执仍成功。尚待这轮原生结果，不能提前称已复现原失败。

本地来源守卫、44 个观察 pin／权限／身份控制、Node/Python/Bash 语法、工作流 YAML 与 9 段内嵌 Bash 均自然 exit 0。原完成断言、故障退出 70、DB／支付检查、签名、平台和管理身份保持。未修改产品或现场主控文件。

## 接续

先读取新的确定性 ARM 专项与同提交 CI 终态，必要时按实际字段修正；冻结源码后运行完整双架构预览，核全部 17 个必需 job，再独审两份实际包。原 B1 R34 正常停止盘、37 次启动、同版 a241／3116、hold、失败和原 72h 仍保持；继续 R35 恢复验收和最后完整可信热更新／发行。

## 已完成的后续结果

源码 `d674db133d92478c6728985ce18a80dd113ed2f5` 已推 main 与工作分支并核 SHA。[CI 47176194750](https://github.com/masta-lee/mastaincus/actions/runs/47176194750) 终态 30/30 成功；[完整预览 47179275830](https://github.com/masta-lee/mastaincus/actions/runs/47179275830) 终态 17 必需成功，Release 预期 skipped。

[确定性 ARM 控制 47176324813](https://github.com/masta-lee/mastaincus/actions/runs/47176324813) 终态 success。配置重载后实际同 invocation `e3740e189f6945b2a7ffd4b13759cc59`、MainPID 25846 的钩子 pid、退出与起止字段全部为 0；原 `hasCompletedRepositoryStartup` 返回 false，受保护历史回执判定返回 true。重试前继续使用同一绑定回执，再次升级后的新 invocation 有完整成功执行字段。它证明已修复这个确定性拒绝场景；原 f141 失败没有现场字段，仍不伪造其具体重载事件。

两个实际包独审自然退出 0、stderr 空，各只下载一次到 RAM，未落盘归档；签名、321 份固定 Git 源码、8 个 ELF、权限、链接与完整 tar 通过。AMD64 artifact15760964215 为 221459268 B／SHA256 `545ec05b3e0709e025d85aa916fbb3bbe1e7800742863a73c270ca2a9b68d7e3`；ARM64 artifact15762528111 为 220497444 B／SHA256 `480160d09b5222b4909f561e0deea0afa190a180fb79fb52837c9f01560d040b`。完成回执为 `logs/mastaincus-named-d674db13-independent-artifacts/completion.json`，SHA256 `e7a420e266355d27b93723587d3f460404e740d3aa98a7996b32f65cddc59f9e`。

## R35 初始化错误及修正

R35 作用域 `148ce0034b14405b812dc66e9fa4f3db` 实际启动 QEMU PID2184／creation134408015681892811，累计 38 次。新增自环的 TCP chardev 在本机 SSH 转发监听前立即连接127.0.0.1:23116，connection refused 导致 QEMU退出1；serial 为0 B，资格与恢复动作未开始。外层只等资格完成，至原1320秒期限才以 B1_RECOVERY_ACTOR_READY_DEADLINE 收口。这是本轮测试入口的初始化顺序与失败检测错误，不冒称产品恢复成功。

完整 qemu 日志555 B／SHA5b0efcdf...仅私有保存。原盘结束摘要仍为8894152704 B／76eca90e...、原 FileID 和元数据保持；没有正常客机关机，不把此次初始化失败标成正常停止。全部38份启动回执、原失败和原R34正常停止锚均已保全；未读原3116或执行生产操作。

新 R36 作用域 `be680ff90e824571b363b7be5fd0203b` 保留同一 restrict=on 与自环目标，使用 QEMU 文档支持的 reconnect-ms 延迟连接；Root 在资格完成前看到自身匹配的 cleanup 回执便立即拒绝，不再耗尽原资格窗口。6个离线控制与原生停止／源守卫自然0，元数据守卫没有重哈盘体。原有资金、权限、身份、TCP_INFO 与 nft 判定完整保持。R36准备／运行已启动，实际结果待收口；最大从38到39次，不复用已消费R35 ENTRY或重置原72h。
