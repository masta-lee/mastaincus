# 后台登录自动退出：现场原因与本地修复

Owner反馈 `vm-admin.oci.ee` 登录后短时间自动退出，要求先查主控、再修本地代码。随后明确主控不修改，正式新版等另行要求。本轮只读检查已完成，本地程序版本标记仍为1.8.19；没有修改主控配置、数据库、凭据或运行程序，没有重启、OTA或正式发行。

## 主控现场证据

2026-12-12北京时间21:27—21:41，主控面板为v1.8.19，产品来源 `3e1f45f9644e0850b347bb7539e4791575304043`。唯一后端PID1583171，自12月11日15:47持续运行、NRestarts=0，health返回200、recoveryHeld=false。管理员账号active，137条管理员Refresh会话均未到期；最近25条会话的最后活跃时间均停在创建时间，没有近期撤销证据。

Nginx管理端同源 `/api/` 转发至唯一私有后端。站点禁用访问日志，后端默认禁用请求日志；认证日志无匹配不作为“未发生刷新”的依据。检查实际StandardOutput/StandardError均为journal后，直接以不携带Cookie的诊断请求核HTTP解析行为：

| POST `/api/auth/refresh` 请求 | 主控响应 | 到达刷新校验 |
| --- | --- | --- |
| `Content-Type: application/json`，没有请求体 | 400，`Body cannot be empty when content-type is set to 'application/json'` | 否 |
| 没有Content-Type、没有请求体 | 401，`REFRESH_TOKEN_MISSING` | 是 |
| JSON请求体 `{}` | 401，`REFRESH_TOKEN_MISSING` | 是 |

上述三次请求没有使用管理员或客户凭据，没有返回或写入新登录凭据。主控实际admin构建中也检出相同的空JSON刷新请求，证明这不是只存在于本地源码的问题。原始检查结果保留在仓库外私有事件目录 `C:/Users/adminuser/.codex/private/payincus/controller-admin-session-20261212-r1` 和 `controller-admin-session-20261212-r2`，不提交原始日志或秘密。

## 根因和修复

管理员Access JWT原有效期为15分钟。前端在到期前一分钟或收到普通401时尝试刷新，但声明JSON后没有发送请求体，Fastify在进入刷新路由前就拒绝为400。前端随后把任意刷新400与401一起判为会话失效，主动清本地登录并跳回登录页。数据库中仍有效的30天Refresh会话因此没有得到使用或延期。

最小修复覆盖全部三个刷新入口：

- `client/src/api/auth-session.ts`：保留JSON请求头、包含Cookie的传输和15秒超时，补请求体 `{}`；仅刷新401触发原失效处理，普通400沿原失败退避保留会话。
- `client/src/App.vue`、`client/src/admin/AdminApp.vue`：两端原定时补充刷新同样补合法JSON请求体。
- `server/scripts/test-auth-session-reliability-guards.ts`：在既有守卫中加入真实本地HTTP、Fastify JSON解析、原生产刷新与鉴权代码、JWT和Cookie组合校验。两端定时请求直接从当前Vue源码提取执行；两端真实Axios经过HTTP刷新后访问受保护接口。
- `scripts/test-auth-refresh.mjs`：两端Chrome浏览器回归增加刷新400，核过期JWT不会在刷新失败后继续发送、会话保持且沿原退避恢复。

没有延长Access JWT或Refresh会话时限，没有修改服务端鉴权逻辑、会话身份或安全门禁。真实401、过期、撤销、封禁、完整性失败和伪造凭据保持拒绝。

## 本地验证

新增守卫在修改前确实失败：`App.vue`真实定时刷新HTTP400，而预期200；单独的Fastify5解析复现同时确认未进入处理器。该失败与现场错误相同。

修复后已通过：

- 13项真实HTTP协议控制：旧空JSON请求仍拒绝；两端定时刷新成功；两端客户端到期、即将到期、普通401后刷新成功；解析400保留会话且无需重新登录便恢复；无效Cookie仍退出。新JWT保持原sid、角色和管理员900秒/用户3600秒时限。
- 既有72项Fastify/JWT/Cookie认证控制、6项Axios/OAuth控制、12项实际鉴权错误依赖控制。
- 管理员会话状态守卫、双端类型检查、前端路由守卫、认证身份状态守卫。
- Chrome双端刷新回归及身份状态回归，覆盖400/502/503/断网、跨账号/会话/角色/标签页、迟到响应和正常退出。
- 用户端与管理端完整构建、dist边界守卫、i18n键守卫、测试清单校验；Lint退出0、无错误，现有668条样式警告没有扩大为本次修复。

首轮源码 `676b9a514ae1c8cee3f2708066f8881c625a2edf` 的CI48982857086终态为28项成功、Agent测试失败、依赖Build跳过。原失败在既有 `TestSupervisedUpgradeActualChildrenFailuresRestoreOriginal/restart-before-error` 场景，准备与独立助手交接期间出现文件身份拒绝；完整201,515字节原日志和job元数据已保留在仓库外私有事件目录，未隐藏或重写原失败。

本轮复核发现CI没有执行新增的真实HTTP守卫，已将三个Web会话守卫加入既有认证检查。既有Agent失败另加25次真实子进程交接及区分未链接文件/替换状态的失败诊断；只改测试和CI，不改Agent产品逻辑、不放宽原文件身份或升级门禁。Windows25次专项、Go全量、仓库来源守卫、YAML解析与实际命令检查通过；Linux同源CI仍须独立核实，不能据Windows通过宣称旧Linux失败已解决。

此记录不表示生产已生效。正式包与主控更新等待Owner另行要求；本次反爬虫不实施。源码CI、正式发行与生产应用分别记录。
