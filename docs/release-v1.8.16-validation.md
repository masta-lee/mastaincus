# v1.8.16 / Agent v1.0.18 候选发行验证

2026-12-08，Owner明确「开始发版准备」。此文是候选进度，不是正式发行或生产生效声明。

## 来源与范围

- 准备起点：e9af3f8e7a28d26681f3ee94bcaf505cbfbda7ed；业务源码b0889017的CI30/30与Agent工作流成功，本地Windows全量105.21s／exit0。新版本提交／新候选CI单独记录，不复用旧源码成绩。
- 面板三package源码版本1.8.16，Agent源码版本v1.0.18；正式v1.8.15／Agentv1.0.17与原签名／资产／tag保持。
- 本版汇集五维审计的安全、资金／凭据恢复、受信更新、运营并发／备份续接、用户功能和双端UI修复，详见根审计§8–§15；包括独立升级监督器及Windows文件共享兼容。

## 必需候选门槛

- AMD64／ARM64完整签名程序包、固定来源、实际tar内容／权限／链接／尾块、SHA、签名及OTA清单。
- 原v1.8.14升级十场景保留，新增原v1.8.15双架构正常／已迁移／后半程失败回滚再升级六场景；不修改旧包、manifest、签名或身份。
- 原正式Agent v1.0.17 ELF与原f2e0f183来源／签名，升级同run v1.0.18＋独立用途签名监督器。实际systemd／Linux进程与HTTPS/HMAC回执，覆盖正常、历史空锁输入、只拒新18响应MAC后的真实回退；不伪造health.json或result.json，不手工重启凑成功。
- helper-only安装前后原PID／startId／ELF、config和unit保持；新18提交必须认证健康，失败仅原子回退旧17并看到恢复心跳。
- 签名发行包实际包含旧Agent首升helper及发布验签工具，不只留源码。

## 当前证据

- 候选源码59101b345143cc7e8eb048c799794d69b02a25c3只推工作分支，main保留e9af3f8e；[CI47886640241](https://github.com/masta-lee/mastaincus/actions/runs/47886640241)、[Agent47886651090](https://github.com/masta-lee/mastaincus/actions/runs/47886651090)与[候选包47886660090](https://github.com/masta-lee/mastaincus/actions/runs/47886660090)均手动触发并核headSha一致。Agent明确不发布，候选版本v1.8.16-test.59101b3不是git tag；当前未终态，不记通过。
- 最终本地来源守卫／双旧版本下载控制、三Agent守卫、Node/Python/Bash语法及现有js-yaml解析通过；未为缺少本机PyYAML额外安装软件。第一轮原生Agent脚手架已实际启动原17 ELF并取得HMAC，之后在严格父目录检查拒绝，完整首升未执行成功。
- 已核v1.8.15公开API tar摘要与原保全值：AMD64 1696199293c2281840fd1739d78ddf3aef73a71e48613b4f515ac967aa84f4e4，ARM64 6e78bc023e5d40e862d125d4e6107e12573a7ac8cdad1201fd6f835739f34f41；未下载重打旧包。
- 来源／旧下载本地守卫在两版本×两架构的有限重试、坏checksum拒绝与隔离清理控制通过前一轮；新完整门槛守卫仍需最终复验。
- 本地新增native fixture仅语法检查，不是实际17 ELF首升。新双包、首装／旧worker／原Agent验证、同提交候选run及独立资产审计尚待。

## 第一次候选原生失败及修正

59101b34源码CI30/30成功，Agent构建8成功／发布跳过；候选包两架构构建和同来源preview-Agent生成成功，但完整发行门槛尚未通过。原worker与首装仍按原运行收尾，没有重跑原失败或将它标绿。

12个原失败job完整日志已各一次私有保存：六原Agent17首升在supervisor-only-install拒绝runner普通可写父目录；六v1.8.15起点在legacy-install处拒绝旧stdin菜单输入与新增镜像选择错位。Agent17原ELF和目标四资产验签、旧有效HMAC已经越过，不是原发布签名坏或升级完成。失败日志摘要见私有failure-log-index.json，公开文档不含原始日志或凭据。

修正仅三个测试／守卫源码：空hostedVM内只准备root/root真实目录、去group／other写位并核原inode，不放宽产品parent guard；旧安装明确正常INCUDAL_DOWNLOAD_SYSTEM_IMAGES=later，不改旧发行包／worker／DB或健康检查。实际未改v15函数的本地控制证明ask＋3返回2、later返回0且保留旧nginx回答，v14行为不变。新语法、完整来源守卫／双旧版本下载控制本地exit0；正常旧17首升／空锁／失败回退及新完整候选仍待新源码实际CI，当前不记通过。

## 发布保护

候选只保存工作分支，不将新Agent VERSION推main/dev触发自动发布；Agent workflow_dispatch明确publish_release=false。面板workflow_dispatch用预览版本，ref不是正式tag，因此不发布Release。正式发布另待门槛通过与明确指示，生产OTA／客户／DNS操作不包含在当前准备中。

本地清理记录保持隔离，源码／私有原始日志／发行／实机／生产证据分别记录。原B1／ARM输入、未消费ENTRY、失败／hold／72h与两OCIWorker目录保持，不启动旧演练或清保护。真实OSS／公网A整机失联等原未验范围仍如实单列，不把本轮候选通过称完整灾备完成。
