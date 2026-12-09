# af798117 CI 鉴权夹具失败 — 本地修复验证

保存补充：owner已要求本地提交本次已验证修正；只解除该批本地保存限制，不自动推送/重跑远端CI、发行或改生产。下文未提交描述属于修复验证时点。

2026-12-09。原同源CI48138116361终态29成功/1失败，失败job147732030438在续费价格集成测试的恢复保护场景报FinancialIntegrityError未定义。Owner同意「修复并验证」；本批仅本地测试修改和验证，没有新提交、推送、远端重跑、发行或生产操作。

## 根因与最小修复

`test-admin-instance-renewal-price-integration.ts`以new Function提取app.ts真实鉴权段，却遗漏新增FinancialIntegrityError/AuthenticationIntegrityError依赖。另三处同类夹具有同样潜在遗漏，一并只补正确模块导入、构造参数与调用参数：

- test-admin-instance-renewal-price-integration
- test-admin-instance-expiry-integration
- test-admin-user-email-integration
- test-account-registration-cleanup

原续费价格恢复保护控制只有空hold文件，没有匹配恢复操作者。现在明确分开两个测试，未改变业务代码：

1. 不完整恢复配置：503/AUTH_SERVICE_UNAVAILABLE，价格、实例、余额、账单、其他实例和方案均不改变。
2. 有效hold批次+隔离操作者：普通Web JWT仍401/OSS_RECOVERY_LOGIN_REQUIRED；直接续费价格服务仍RENEWAL_PRICE_RECOVERY_HELD，手动续费仍PLATFORM_RECOVERY_HELD。保持价格和完整账务零变更，并清理本测试创建的两个保护文件。

原真实账户行锁等待中激活hold的控制保持，继续证明没有扣费、账单或到期覆盖。没有把原401简单替换成503凑通过，没有修改产品鉴权、价格、金额或恢复保护逻辑。

## 防遗漏回归

`test-auth-session-reliability-guards.ts`新增四处夹具的AST参数/实际调用一致性检查，并按各夹具声明的参数运行真实app钩子。12个错误捕获控制通过：普通验证依赖错误503，两类完整性错误401，业务handler全部0。

原72项Fastify/JWT/Cookie控制、6项真实Axios控制、auth-session-status、instance-renewal-price、security-config及server type-check均通过；新增控制复用已登记守卫，无新清单遗漏。

## 独立真实 PG 验证

全新loopback PostgreSQL16.14，先迁移空schema模板，再为四个脚本分别创建独立空库。测试子进程限制loopback网络，未进入原PG、生产、宿主、TG或SMTP。结果全部exit0：

- price：18.259秒，完整原失败集成及新增合法/不完整保护拒绝。
- expiry：13.612秒，真实JWT/PG权限、账期编辑、恢复保护及续费竞争。
- email：12.689秒，角色/会话/邮箱并发、恢复保护及验证锁。
- registration：8.989秒，真实注册/账户清理及原拒绝控制。

回执：logs/ci-fixture-fix-af798117/native-pg/receipt.json；迁移exit0，四测试exit0，started/stopped均true。自己的测试实例9428已正常停止，所有日志保留。未改任何server/src或client/src产品文件，未以本地成功改写远端CI原失败。

## 当前边界

后续owner已明确本地保存和「推送并重跑」，修正提交6dadf9be245394fe4e2b04ffdde95edbd7ccf914已推送工作分支。新CI48204884349已实际completed/success，30/30任务全部success；SHA/分支/整体及全部任务经终态回执和新的GitHub查询核验，原失败分片2也完整成功。验证回执在logs/ci-6dadf9be/verified-receipt.json。

原af798117/CI48138116361的失败和日志保留，不以新结果覆盖旧证据；前面的未提交/未推送描述为修复阶段事实。main、正式Release/tag、生产、原B1/ARM/失败/hold/72h、清理记录与OCIWorker保护保持；源码CI成功不自动授权合并、发行或生产应用。
