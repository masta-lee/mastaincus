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

- 已核v1.8.15公开API tar摘要与原保全值：AMD64 1696199293c2281840fd1739d78ddf3aef73a71e48613b4f515ac967aa84f4e4，ARM64 6e78bc023e5d40e862d125d4e6107e12573a7ac8cdad1201fd6f835739f34f41；未下载重打旧包。
- 来源／旧下载本地守卫在两版本×两架构的有限重试、坏checksum拒绝与隔离清理控制通过前一轮；新完整门槛守卫仍需最终复验。
- 本地新增native fixture仅语法检查，不是实际17 ELF首升。新双包、首装／旧worker／原Agent验证、同提交候选run及独立资产审计尚待。

## 发布保护

候选只保存工作分支，不将新Agent VERSION推main/dev触发自动发布；Agent workflow_dispatch明确publish_release=false。面板workflow_dispatch用预览版本，ref不是正式tag，因此不发布Release。正式发布另待门槛通过与明确指示，生产OTA／客户／DNS操作不包含在当前准备中。

本地清理记录保持隔离，源码／私有原始日志／发行／实机／生产证据分别记录。原B1／ARM输入、未消费ENTRY、失败／hold／72h与两OCIWorker目录保持，不启动旧演练或清保护。真实OSS／公网A整机失联等原未验范围仍如实单列，不把本轮候选通过称完整灾备完成。
