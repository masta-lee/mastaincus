# v1.8.17 / Agent v1.0.19 发行验证

日期：2026-12-10，北京时间。本批源码、main CI、双架构原生专项、面板v1.8.17与Agentv1.0.19正式发行及公开资产均完成验收。生产未执行OTA。

冻结来源：`a34594709d38a5f7d24f10c462bd4ac2d3bd06ef`。该产品源码已同步工作分支与main并核同源CI；后续仅验收文档提交单列，不改变tag/包来源。面板新建annotated tag为`v1.8.17`，远端peel后仍为该来源。既有tag和发行资产保持。

| 证据 | 运行 | 实际结果 |
|---|---|---|
| 工作分支源码CI | [48445743068](https://github.com/masta-lee/mastaincus/actions/runs/48445743068) | 30/30成功 |
| Agent预览 | [48445750905](https://github.com/masta-lee/mastaincus/actions/runs/48445750905) | 8成功，发行预期skip |
| 双架构原生维护 | [48445763996](https://github.com/masta-lee/mastaincus/actions/runs/48445763996) | 两架构各五次启动、启动前后回退及后续补丁通过；原身份保持，无关隔离任务预期skip |
| 明确semver候选预览 | [48449793643](https://github.com/masta-lee/mastaincus/actions/runs/48449793643) | 39成功，正式发行预期skip；双首装、22旧面板worker、10旧Agent场景完整通过 |
| main源码CI | [48455262548](https://github.com/masta-lee/mastaincus/actions/runs/48455262548) | 30/30成功 |
| main Alpine SSH | [48455262491](https://github.com/masta-lee/mastaincus/actions/runs/48455262491) | 9/9成功 |
| Agent正式发行 | [48455262500](https://github.com/masta-lee/mastaincus/actions/runs/48455262500) | 9/9成功；六个匿名公开资产、tag/source、四ELF架构/用途签名与负控、API摘要大小及LICENSE独立通过 |
| 面板正式发行 | [48459034148](https://github.com/masta-lee/mastaincus/actions/runs/48459034148) | 39成功，候选准备预期skip；双首装/22旧worker/10旧Agent成功，正式双包及8公开资产独立通过 |

本轮机器池维护协调、原任务补验、服务检查/激活分离、心跳队列/认证备路及三语诊断收口，见[实现与完整验收](host-pool-maintenance-recovery-validation-2026-12-10.md)。本地两端类型、相关守卫与完整双端/后端构建通过；29项隔离PG/mTLS/relay、1000次真实HMAC心跳P95=1444.0ms/P99=1658.2ms、18组Chrome三语/明暗/三宽/键盘/失败保留和重试通过，自己的PG已确认停止。编译或回环负载不代替生产实效。

候选两实际包各327份来源文件、8个ELF及完整归档权限/链接/尾块、原公钥签名与版本/架构/hash/签名负控自然0；包只在RAM读取。AMD64为221659039B/SHA256 `fbc1a0d4cfc7fcda4e0bed22b994dca2bb4a68a2d49a970dc7606b5993210cbb`；ARM64为220674805B/SHA256 `fa48f9ac46fefe76ae9e6b751533b9ec32798b1f50b49dcec09d9db0e74f103e`。这些是候选包，正式包另核，不改包内版本或重seal。

首轮[48445757844](https://github.com/masta-lee/mastaincus/actions/runs/48445757844)遗漏semver候选输入，27成功/12失败/发行skip。签名绑定`preview-a345947`，旧worker夹具却按`v1.8.17`验签，原保护正确拒绝。12个逐job完整日志/摘要与两份独立读取版本门禁失败均保留；随后在同一SHA使用明确`tag=v1.8.17-test.a345947`、完整原矩阵重建通过，没有改旧worker、放宽校验或隐藏失败。前轮c5ca及更早失败、原Windows OpenSSL PATH失败和修复后专项、两次停止构建与焦点复验失败分开保留。

原生结果是本批Alpine3.24/linux-virt/GRUB/6.18.67-r0维护专项，原E04/66失败和默认门禁保持。本次未执行主控/宿主部署；208台实际运行版本/通道能力、全池48小时自然周期、历史#104具体故障位置、历史秘密撤销及整机可信重建尚未验收。原S11/E03/E04、B1/ARM停止盘、hold/72小时、真实OSS/公网整机失联及完整网关接管、OCIWorker保护继续保留；本次不操作客户、轮换凭据或执行生产恢复。

## 最终正式发行与公开资产

冻结产品来源 `a34594709d38a5f7d24f10c462bd4ac2d3bd06ef` 的main CI48455262548已30/30成功，main Alpine SSH48455262491与Agent正式48455262500各9/9成功。面板annotated tag `v1.8.17` 新建推送后已核远端peel为原产品来源，没有移动既有tag。正式运行[48459034148](https://github.com/masta-lee/mastaincus/actions/runs/48459034148)自然终态39成功/候选准备预期skip：双构建、双Incus构建、双首装、22条原v1.8.14/15/16 worker升级及10条原Agent17/18首升/认证回退、Release均成功。

面板于北京时间2026-12-10 11:25:58正式公开，Agent19于2026-12-10 10:25:06正式公开。两份本次正式artifact均独立自然退出0，各327份固定来源文件、8个ELF、原公钥Ed25519及版本/架构/hash/签名负控、API摘要大小、root权限、全部链接与gzip/双零尾块通过。正式包与候选包分开保留：

| 正式架构 | 字节数 | SHA256 |
|---|---:|---|
| AMD64 | 221642066 | `2e3107aa07827d824623b50ac70cf5242f64252cf5702ccea7721a32db93ef43` |
| ARM64 | 220683279 | `a0d3c4f271665d9b087189a3228de563052caa76f0f5721532e498ec76d9c959` |

八个面板公开资产独立匿名下载自然退出0，公开tar与正式artifact字节一致；SHA文件、用途签名、API摘要/大小和两份完全一致的OTA清单及固定来源全部通过。Agent六个公开资产、四ELF架构/用途签名与负控、LICENSE同源核验已独立通过。大包仅在RAM读取或流式计算摘要，未保存或执行下载程序。原始证明分别为`audit-a3459470-48459034148`及`public-verifiers-a3459470`，不提交原始日志/缓存/凭据。

后续结账仅提交必要脱敏验收文档，使用`[skip ci]`，上述产品CI仍绑定a3459470，不移记成文档提交的成绩；正式tag/包来源保持原完整SHA。没有生产OTA、主控/宿主部署或客户操作。现场208台运行/能力、全池48小时自然周期、历史#104具体网络阶段、秘密撤销/整机可信重建仍未验；原S11/E03/E04、B1/ARM/hold/72h、真实OSS/公网整机失联和完整网关接管、OCIWorker保护保持。
