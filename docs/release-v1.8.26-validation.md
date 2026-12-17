# v1.8.26 接入并发隔离与管理网络连续性验收

2026-12-17。本版修复新增宿主接入被单台维护长期挡住，以及旧管理网络检查在甲骨文云 NAT 网关
环境下把真实 WireGuard 隧道误判为失败的问题。正式发行与生产生效分别记录。

## 修复范围与代码审视

- `hostOnboardingWorker` 使用独立的 `onCreateOnboardingWorkQueue`，接入最多 3 台并发；回收、退役
  等清理工作在后台去重执行，不再与接入任务共用一条串行生命周期锁。每个节点仍保留自己的原任务、
  attempt、租约、超时、退避和错误回执；一台慢或失败的宿主只占自己的槽位。
- `prepareAutomaticHostMaintenance` 只在已证明原 onboarding 节点 lease、空宿主和原身份后，为空
  宿主接入使用独立维护通道；有客户的宿主维护继续走原有全局串行 lane。不清理维护意图、不重置
  重启预算、不接纳新 pin、不改变客户/账务/可售保护。
- 管理网络探针保留新明文 UDP 五元组的优先尝试；当端点相关 NAT 拒绝该明文元组时，要求宿主与主控
  两端都有新鲜的真实 WireGuard 握手（180 秒窗口）、宿主运行时 endpoint 与配置域名当前 DNS 解析
  一致、监听端口已固定，并由主控自己的 peer 握手复核后才接受。不能把旧隧道、伪造 readiness 或
  静态回执当作新路径。

## 现场诊断

- 2026-12-17 09:03 UTC，#265 `queued / hardening / HARDENING_BATCH_PAUSED`；实际占用维护许可是
  #95 `frankfurt-amd-9` 的 `prepared` 维护（09:01:45Z 至 09:21:45Z）。此前同日报 `hyderabad-amd-7`
  的 `reboot-intent/waiting-boot` 也造成过同类全局阻塞。
- #265 宿主实测：明文 UDP 探针已从 `eth0` 发出，但主控网卡和本机外部向 `130.61.72.222:51820`
  的同类新 UDP 均收不到；#265 WireGuard 最近握手 43 秒、收发计数正常，`gate.mv.ci` 解析到
  `130.61.72.222`，`ListenPort=58555` 与运行时 `wg show listen-port` 一致。该网络是 NAT 网关的
  端点相关新流限制，不是 #265 单独故障，也不是协议形状或错误出口。

## 本地验证

| 检查 | 结果 |
|---|---|
| `pnpm --filter server type-check` | 通过 |
| `pnpm --filter server build` | 通过 |
| `pnpm --filter client build` | 通过 |
| `pnpm --filter server test:onboarding-work-queue` | 通过（3 个并发槽、慢任务隔离、清理/恢复独立） |
| `pnpm --filter server test:host-security-maintenance` | 通过（隔离 PG，客户维护/身份/租约/恢复保护） |
| `pnpm --filter server test:onboarding-hardening-continuation` | 通过（真实隔离 PG，原任务续接） |
| `pnpm --filter server test:onboarding-bootstrap-guards` | 通过 |
| `pnpm --filter server test:host-management-network` | 通过（51 项管理网络控制） |
| `python scripts/test-host-gateway-dns.py` | 通过（26 项，含 NAT/WireGuard 回退与 stale 负控） |

## 源码与发行

- 本版源码来源、工作分支 CI、main CI 和正式发行 run 在完成后补录；不以本地结果替代同 SHA CI 或完整候选。
- 未代执行生产 OTA。生产仍为 v1.8.25，唯一 `127.0.0.1:3001` 后端健康；正常成套升级后再复核
  #265 的原任务、维护回执和客户/账务/身份保护。
