# v1.8.16 / Agent v1.0.18 发行验证

2026-12-08最终：[面板v1.8.16](https://github.com/masta-lee/mastaincus/releases/tag/v1.8.16)和[Agent v1.0.18](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.18)均已正式发布，完整流水线和公开资产独立核验完成。发行源码固定 **fbe4d68acccea5b2ab9494de313a47b2385345ea**；本次未执行生产OTA、SSH、DNS、数据库、宿主或客户操作，不等于生产已升级或完整OSS／公网灾备目标已验收。下文在途文字均为此前时点记录，原失败保留。

## 最终发行结果

| 证据层级 | 已核结果 |
|---|---|
| [正式源码CI47978484279](https://github.com/masta-lee/mastaincus/actions/runs/47978484279) | 30/30 job成功，同一完整fbe来源 |
| [Agent18发布47978484350](https://github.com/masta-lee/mastaincus/actions/runs/47978484350) | 9/9 job成功，正式发布完成 |
| [面板正式47982626866](https://github.com/masta-lee/mastaincus/actions/runs/47982626866) | completed/success；29 job成功，只有候选Agent准备预期skip，正式发布job成功 |
| 正式双首装 | AMD64／ARM64 2/2成功 |
| 原worker升级 | v1.8.14十场景、v1.8.15六场景，合计16/16成功，含迁移后状态、后半程故障回滚再升级 |
| 原Agent17首升 | 同正式run六个实机proof已独立读取：两架构正常／历史空锁／坏MAC后恢复原17，6/6成功 |
| 正式双包独审 | 324固定Git运行文件、8ELF、原保留公钥签名及架构／版本／hash／签名负控、API ZIP摘要大小、权限／链接／完整CRC和双零尾块全部通过 |
| 面板公开资产 | 8项全部匿名实际下载，tar流式重算SHA与正式artifact独审一致，两份checksum与原签名正确 |
| OTA清单 | 两个公开manifest逐字节相同，架构、完整包SHA／size／signature、来源／URL正确 |
| Agent公开资产 | 6项全部匿名实际下载；四ELF用途域签名／架构／负控、API digest/size、publisher完整sourceCommit和原LICENSE正确 |

公开发布时间：Agent v1.0.18为 **2026-12-08T03:30:34Z**，面板v1.8.16为 **2026-12-08T04:36:20Z**；均非draft／prerelease。面板annotated tag对象 **5b23465e6a2adb29dcef3e38ec41b7e5c31cdde9**，peeled来源及Agent tag均为上述完整fbe来源，旧tag和资产未覆盖。

| 正式架构 | tar字节数 | SHA256 |
|---|---:|---|
| AMD64 | 221489448 | e1a007ded99d78d89bc6d9fa080a7a9b1bcd94b33513ab59cf163644f6a2ad84 |
| ARM64 | 220515567 | 37d1680b0a01b3c1fb44d672d5daaa1200ddf73cc3c97fc4045a9e7336d2699f |

终态和独立公开验证回执在原本机私有目录保留，不上传原始日志、凭据或备份：正式面板流水线终态SHA **f5b0feed1ee4ae7fd17e28a2ad3dca0602a1b853d34ee9134d7c88c37461a196**，面板8资产验证SHA **f04eab0b6dd533dcc08c8ae2467d607013835e9c6f0c8912b50e3058118f935a**，Agent6资产验证SHA **ec27382fa0d01e74d209c78e4443f6464e5a5477d7826ea13ac87303a246b492**。所有大tar／ZIP只在RAM流式读取，归档落盘0，未执行公开下载程序。

最终只保存脱敏发行文档与版本状态，不改变已通过并发布的业务／测试／依赖／工作流，使用文档skip-ci避免重复同源码CI；本机清理段仍只留本地。Windows全量105.21s／exit0是先前本机实跑，符号链接负控缺创建权限明确skip，不改记成通过或冒充远端Windows验证。旧候选失败、原v15／Agent17发行身份、原B1／ARM恢复输入、hold／72h和两OCIWorker保护保持；本次未部署新版到原ARM、未启动旧恢复或操作客户。真实OSS／公网A整机失联、完整主备接管、失陷OS可信重建等未验范围继续按原台账管理，不以发行成功替代。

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

## 原签名传递修正候选在途

fbe4d68acccea5b2ab9494de313a47b2385345ea只推工作分支，main仍原e9af。[候选47910140209](https://github.com/masta-lee/mastaincus/actions/runs/47910140209)已手动v1.8.16-test.fbe4d68（无git tag／不发布），headSha已核并自动跟踪；当前未终态，不记成功。产品业务／旧installer／原签名未改，缺签名guard仍严格拒绝，新原生升级和包独审将按新Source取得。

原390b6c23候选已终态23成功／六v15缺签名拒绝／发布跳过。该来源两个实际包独审自然0（AMD221496649B/SHA d591ef4d31f655dfd8fa0259e7a8225913d3463ca0ffc95fbfe45ceb7c4bb29d，ARM220511743B/SHA cfeff13e6c951be0d3cef600cbffdcb855db37ace9dbb3052a0a380d2b929540），324Git文件、8ELF、原保留公钥签名／负控、API digest/size、完整权限／链接／尾块通过，归档落盘0。该旧审计与全部失败保持，不算新fbe资产已通过。

## fbe4d68a当前新包与升级在途

run47910140209的两构建已success，artifact16101996126／16100163877按完整source fbe4d68acccea5b2ab9494de313a47b2385345ea与版本v1.8.16-test.fbe4d68绑定独立RAM读审；新的reader仅literal绑定，原crypto控制／归档安全规则保持。本轮读审已后台执行，当前未终态，不记通过。v15带原完整独立.sig后的实际worker及首升仍执行／排队，未以旧成绩宣称新候选成功，未正式发布或OTA。

## fbe4d68a已完成独立审计／首升回执

同source fbe4d68acccea5b2ab9494de313a47b2385345ea及run47910140209的两实际包已独立读取完整ZIP／tar、原保留公钥签名／负控、324固定Git运行文件、8ELF、API digest/size、链接权限／双零尾块检查通过：AMD221490615B/SHA29cb1503080212ccd97830bc20f342d51ad94a9274fa3b1bb914bc5e319d2b83，ARM220529983B/SHA8a5e3c61cc6923e702d56252a9e53fe484e4c2351012c71558987c8341e74aae。进程自然exit0，每架构一次RAM下载，归档落盘0。

该同源原Agent17→18六实机小回执已实际下载并独立核artifact摘要、source/架构/版本/原f2e来源、原及当前进程SHA/startId、config/unit保持、空锁inode和自然退出，6/6：两架构normal/empty-lock succeeded、helper0；两架构bad-response-mac restored-running、helper1。原17及目标仍真实签名ELF／systemd，HTTPS/HMAC panel为明确隔离transport，不冒充生产。

流水线当前21项success、无失败，完整旧worker门槛仍未终态。当前不能只凭包独审或六首升成绩正式发布，最终需全门槛/预期发布skip分别确认；原失败及所有身份／恢复／清理保护保持。

## 同一候选最后双首装观察

已实际读取run47910140209的27个成功job：原v1.8.14十场景、原v1.8.15六场景、六原Agent首升及前置构建均success，无失败。两未终态job明确为全新安装验证AMD64／ARM64（in_progress），不是旧worker尚未通过；先前在途文字以此具体job事实为准。监控观察窗口到期仅结束客户端观察，已续接同一run，未重跑任何用例或增加产品期限。当前双首装及整体success／预期发布skip仍待核，不能正式发布。

## 最终候选门槛已通过（待正式发布授权）

冻结来源 **fbe4d68acccea5b2ab9494de313a47b2385345ea** 的[候选47910140209](https://github.com/masta-lee/mastaincus/actions/runs/47910140209)已completed/success，实际逐job核验 **29项必需成功、1项正式发布预期跳过**：AMD64／ARM64首装均success，原v1.8.14十场景／v1.8.15六场景全部success，六原正式Agent17首升／空锁／认证失败后回退全部success。原观察窗口到期不记CI失败，续接同一run后得到实际完整终态，未重跑或重置用例。完整终态回执SHA-256 **ca294a79409c14971cd6ddd3515a462e74aedcfa86d13e3a0d6fb8d4fabbeddd**。

该同fbe来源的两个实际包独审与六原生Agent小回执已再次核source/run/版本/签名/摘要与内容，全部一致；以上原包数据及原失败保留。候选阶段不生成正式Release或OTA清单公开资产，正式包／资产与最终部署仍须分别核验。

为保持正式Agent发布manifest与面板tag的完整sourceCommit一致，当前工作分支/HEAD继续冻结fbe，main原e9af不动；最终本地记录暂不另提交推进候选来源。后续若owner明确正式发布，须使用同完整冻结来源准备Agent18和面板v16，再核最终正式流水线／公开资产，不自动执行生产OTA。此结论仅完成当前候选发行验收，不宣称真实OSS／公网整机失联／完整主备接管及原未验范围全部完成。

## 正式发布授权与固定来源执行

Owner2026-12-08明确「正式发布」。按冻结fbe4d68acccea5b2ab9494de313a47b2385345ea同步main，工作分支与main同完整SHA，不改候选源码；[正式源码CI47978484279](https://github.com/masta-lee/mastaincus/actions/runs/47978484279)与[Agent18发布47978484350](https://github.com/masta-lee/mastaincus/actions/runs/47978484350)已触发并绑定同fbe。先核新Agent正式六资产及完整publisher来源／原签名，再创建同来源面板v16tag并跑正式发布门槛、独审双包／OTA／公开资产。main推进已触发正式源码CI47978484279和Agent18自动发布47978484350，两个headSha均为fbe；不是重复手动发布旧版本或覆盖历史资产。

原v15／Agent17的tag、资产、字节和签名保持；不强移已存在tag，不覆盖不一致Release内容。当前正式执行尚未完成，不记已经发行成功；这份授权不含生产OTA、SSH／DNS／数据库／宿主或客户变更。最终发行台账与候选事实／生产证据分别保存，清理段继续隔离本地。

## 正式Agent18已发布并核公开资产

[Agent v1.0.18](https://github.com/masta-lee/mastaincus/releases/tag/agent-v1.0.18)已由run47978484350正式发布，9/9 job success；原tag直接解析fbe4d68acccea5b2ab9494de313a47b2385345ea，Release不是draft/prerelease。六实际公开资产已匿名完整下载并核API digest/size：双架构Agent及独立监督器四用途域Ed25519签名／ELF架构／负控通过，publisher-manifest完整sourceCommit与固定fbe匹配，LICENSE原字节一致。未执行下载程序、未落盘大归档。合并公开验证回执SHA ec27382fa0d01e74d209c78e4443f6464e5a5477d7826ea13ac87303a246b492。

源码CI47978484279当前29/30 success、无失败，最后一项尚未终态；完成后继续同来源面板v16标签及正式流程，不需owner再次确认，当前不将Agent完成当成面板已发布。生产OTA／SSH／DNS／DB／宿主／客户操作仍为0，原v15/Agent17不覆盖，原保护保持。

## 正式面板标签已推送

正式源码CI47978484279已completed/success、30/30 job成功；Agent18正式发布47978484350已9/9 success，六公开资产验签回执已核。新面板v1.8.16 annotated tag对象 **5b23465e6a2adb29dcef3e38ec41b7e5c31cdde9** 已推送，peeled来源仍 **fbe4d68acccea5b2ab9494de313a47b2385345ea**，没有推进源提交或覆盖旧tag。Tag仅启动正式流水线，不等于面板Release完成；新正式双包／首装／16旧worker／六原Agent／公开OTA资产继续按实际run分别验收，不把候选包签名移记正式包。

本批仍无生产OTA／SSH／DNS／DB／客户操作，保留所有旧失败和原身份／恢复／清理边界；正式完成后才更新发行终态及公开资产事实。

## 正式面板流程已启动（进行中）

v1.8.16 tag已实际触发[正式流水线47982626866](https://github.com/masta-lee/mastaincus/actions/runs/47982626866)，headSha=fbe4d68acccea5b2ab9494de313a47b2385345ea、event=push、headBranch=v1.8.16已核，正在自动跟踪。必须等正式双构建／双首装／原升级／六Agent及发布job终态，再分别核新实际签名包和公开八资产／双OTA，不能复用候选包hash或把tag生成记为发行成功。

正式审计工具已限定push-tag来源、版本v1.8.16和同fbe源码，仍保留原流式archive安全规则及保留公钥验证；公开资产工具只匿名读取／流式hash，不执行下载程序或落盘大归档。当前工具准备不是正式包已经验证。

## 正式v16双包独审在途

正式run47982626866的AMD64／ARM64构建已success，两个artifact **16134550346／16133149202** 按event=push、tag=v1.8.16、完整fbe源码及API digest/size绑定RAM流式独审，readerSHA **2ed6254c69a9cc17115a8eb5104c0a467034bc9c827fa250119989122502e7fa**；原reader仅literal来源／run／版本／metadata重绑定，安全规则及保留公钥控制不变。已启动一次双架构读审，未终态不记通过，也不复用候选hash。

本次原Agent实机proof按source＋run分目录，不覆盖同源码候选run的原始回执；正式旧worker／双首装及Release仍未全收尾，公开八资产／OTA尚待，不记面板已经发行完成。

## 正式双包审计与同run六原Agent回执已通过

正式push-tag run47982626866／完整源码fbe4d68acccea5b2ab9494de313a47b2385345ea的两实际v1.8.16包已独立流式读审，自然exit0：

| 架构 | 正式tar字节数 | SHA256 |
|---|---:|---|
| AMD64 | 221489448 | e1a007ded99d78d89bc6d9fa080a7a9b1bcd94b33513ab59cf163644f6a2ad84 |
| ARM64 | 220515567 | 37d1680b0a01b3c1fb44d672d5daaa1200ddf73cc3c97fc4045a9e7336d2699f |

324固定Git运行文件、8ELF、原保留公钥Ed25519签名／架构版本hash负控、API artifact ZIP digest/size、权限／链接／完整CRC及双零尾块检查均通过，归档落盘0，不复用候选hash。

正式run的六个原Agent17→18小回执已真实下载并独立核source/run/版本/原f2e来源、PID/startId/实际ELF SHA、config/unit/空锁inode保持及自然helper退出，6/6：两架构normal/empty-lock succeeded/helper0、bad-response-mac restored-running/helper1。新证明按source＋run分目录，不覆盖同fbe候选证明。

当前正式流水线25项success／无失败，首装／旧worker及Release仍未全终态；公开八资产／OTA双清单尚需发布后匿名下载核验，当前不记面板正式发行已完成。Agent18正式六公开资产及main源码CI已通过，仍无生产OTA或客户动作，原保护及失败记录保持。

## 发布保护

候选只保存工作分支，不将新Agent VERSION推main/dev触发自动发布；Agent workflow_dispatch明确publish_release=false。面板workflow_dispatch用预览版本，ref不是正式tag，因此不发布Release。正式发布另待门槛通过与明确指示，生产OTA／客户／DNS操作不包含在当前准备中。

本地清理记录保持隔离，源码／私有原始日志／发行／实机／生产证据分别记录。原B1／ARM输入、未消费ENTRY、失败／hold／72h与两OCIWorker目录保持，不启动旧演练或清保护。真实OSS／公网A整机失联等原未验范围仍如实单列，不把本轮候选通过称完整灾备完成。
