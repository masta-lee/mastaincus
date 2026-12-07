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

## 修正候选在途

修正源码39852f77ee3bd9ae1a667b48e209ab636cb040c7仅推工作分支；[CI47894130768](https://github.com/masta-lee/mastaincus/actions/runs/47894130768)、[Agent47894145217](https://github.com/masta-lee/mastaincus/actions/runs/47894145217)（publish_release=false）与[候选47894156611](https://github.com/masta-lee/mastaincus/actions/runs/47894156611)（v1.8.16-test.39852f7，无git tag）均手动触发且完整headSha一致，尚未终态，不记通过。原59101b34候选终态17成功／12失败／发布跳过，完整原失败保持；原CI及Agent成功不代替发行门槛。

RAM流式独审已准备固定来源／run／版本／API metadata重绑定工具，原已验证reader与crypto控制SHA保持，不重写旧审计／恢复资料、不落重复大包；须新双构建成功后核实际ZIP／tar、签名、权限／链接／尾块和固定源码，尚未执行或声明成功。

## 39852f77已取得的独立证据与后续缺口

- 独立流式审计两实际候选artifact：AMD64 tar221491474B／SHA9114d429378c9064f2c9f811e86186ac4c0efcb8b780197cb2115dddc6040959，ARM64 tar220531018B／SHA698e0e73c4c5a08cce9e104d30e82e5a724262257533cd3532407ae69f3412c6；324固定Git运行文件、8ELF、原保留公钥签名／负控、API ZIP摘要大小、权限／链接／完整CRC与双零尾块均通过，两个进程自然exit0。每架构一次RAM下载，归档落盘0，原审计器保护仅重绑literal来源／run／版本。
- 已下载并独立读取同run原正式Agent17首升六小回执，核source/架构/版本/原f2e来源、原与当前进程SHA/startId、config/unit保持、空锁inode及自然helper退出，6/6：两架构正常／空锁succeeded（helper0），两架构坏响应MACrestored-running（helper1）。不冒充真实生产panel，HTTPS/HMAC接收器为明确隔离transport。
- 该源CI47894130768已30/30成功，Agent候选成功／不发布；完整发行门槛仍有六v1.8.15旧安装／升级失败。旧安装日志只有legacy-install不足以认定具体命令，不能把前一菜单修复或本包验签直接当作升级已成功。
- 另确认并精修原archive-normalizer夹具：v14历史helper15127／15fd...保留，v15原helper20681／c2a63020...必须全字节等于当前已保留helper，新增flat／atomic／篡改／退旧launcher四控制，其他大小／内容拒绝。实际classifier本地五控制通过、来源守卫0；本机没有执行此Linux/root归一化全套，不放宽生产normalizer。
- 仅再补原安装后backend／archive-normalizer／DB检查的精确阶段和脱敏旧安装日志，后续新源码/候选须实际验证；当前六v15失败及签名包独审属于旧39852f77来源，不能移记新候选成绩。

## v1.8.15旧准备再核

原39852f77剩六v15案例仍拒绝，第一阶段名不足以指认具体命令。新增准确backend／archive-normalizer／DB准备stage及脱敏旧安装日志，不能把菜单差异或新classifier直接当成全部根因。夹具另外确实把原v15当前helper误按v14历史15127字节比较；已补20681/c2a63020...的精确当前原字节、四显式当前正反场景，所有历史15fd...场景保留，生产normalizer不改。实际五classifier本地数据控制、语法／完整来源守卫0；Linux原生整套与新候选须实际核验，不用本地适配器冒充。

## 最新精确阶段候选在途

390b6c2383cdc0aa6e729e47366e5b8c3bb4712a仅推工作分支，main原e9af不改。[候选47901118671](https://github.com/masta-lee/mastaincus/actions/runs/47901118671) 已手动启动v1.8.16-test.390b6c2（无tag），headSha已核且自动跟踪。本次只改测试／守卫，未重复本地全量和无变化的独立Agent流水线；候选自身仍重新完整构建、执行全套必须门槛。旧39852的324文件双包独审／六正式Agent首升回执只记旧来源；新归档和v15实际精确阶段结果仍待，不冒充新CI已通过。

## 精确日志确认的独立签名遗漏

390b6c23两架构旧v15日志明确在legacy-install安装产物包时拒绝「缺少独立发布签名」。这是当前六项拒绝的直接根因；此前菜单输入与helper15127/20681分类是另确认兼容缺口，不是这次签名拒绝。旧安装器未被修改或放宽，未进入实际worker升级。

原v15两份89B .tar.gz.sig已实际下载，文件SHA分别ddb8c8efc53705bc788c28606770f8181d29fbeead2083a04d7fa44e231b9984／be8b5efb3b9f70e428702a10f8b73c030da76e2e802094c4a3042f432a4f1e6a，与官方API摘要一致；用原发布公钥及保留原tar SHA独立验签通过。v14无此签名资产，原精准历史校验保持，不新增或伪造签名。

修正仅让workflow下载／保留v15原sig、传递到旧安装缓存；真实旧installer继续执行原独立验签。两版本／两架构的下载子进程控制增加v15缺签名拒绝与完整三文件保留，来源守卫exit0；当前新真实旧安装／worker结果仍待新候选实际执行，390双包审计只记该旧来源，不宣称下一包已通过。

## 发布保护

候选只保存工作分支，不将新Agent VERSION推main/dev触发自动发布；Agent workflow_dispatch明确publish_release=false。面板workflow_dispatch用预览版本，ref不是正式tag，因此不发布Release。正式发布另待门槛通过与明确指示，生产OTA／客户／DNS操作不包含在当前准备中。

本地清理记录保持隔离，源码／私有原始日志／发行／实机／生产证据分别记录。原B1／ARM输入、未消费ENTRY、失败／hold／72h与两OCIWorker目录保持，不启动旧演练或清保护。真实OSS／公网A整机失联等原未验范围仍如实单列，不把本轮候选通过称完整灾备完成。
