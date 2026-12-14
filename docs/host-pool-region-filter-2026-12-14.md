# 机器池地区筛选与状态行距（2026-12-14）

本批按 owner 最新授权调整机器池上方筛选区，并补齐管理按钮左侧的状态行距。基线为 `ce8ad9ca76a00ad1415dea4930072db630882207`，独立工作区 `host-pool-region-filter/payincus`，分支 `codex/host-pool-region-filter`。产品 `debc0fade4d636a6d85d5b698aeddd9c1fa5b958` 已安全非强制快进 main，远端完整 SHA 核对一致；[分支 CI](https://github.com/masta-lee/mastaincus/actions/runs/49284417468) 与 [main CI](https://github.com/masta-lee/mastaincus/actions/runs/49289929658) 各 30/30，失败步骤为 0。CI Build 中新增真实浏览器回归也已通过。收尾只提交脱敏文档，成绩归产品 debc0fad；源码/CI 与正式发行和生产生效分开。

## 实际变化

- 保留机型快捷按钮，去掉地区平铺标签，改为一个可搜索下拉。未选机型时按机型分组；选定后只展示该机型的地区。
- 搜索覆盖原地区名、目录三语城市/国家和机型。按名称及原编号稳定排序，库存数量变化不重排；同名地区继续使用各自原编号。
- 全部地区、未分组、零可售但有宿主的地区保留；空地区可主动显示或搜索，当前已选空地区保留。数量来自原库存响应。
- 菜单限高并内部滚动，固定浮层适配窄屏、向上展开和矮视口。搜索、鼠标滚轮、键盘高亮和滚动位置跨原 15 秒/3 秒库存轮询保持。
- 刷新移除当前高亮地区时清除高亮并提示重新选择，旧 DOM 点击和 Enter 都不会提交另一地区。保留 IME 输入、焦点返回、外部关闭、失活/卸载清理。
- 筛选栏桌面一行，窄屏两行；没有在 640px/768px 强塞固定宽度四列。
- 管理按钮左侧状态区统一为 20px 文字行高、4px 行间距；桌面安全加固入口为 20px，手机仍至少 44px。长翻译可换行，详情入口、状态文案与回执不变。

主要产品文件是 `HostInventoryPanel.vue`、新增 `HostPoolRegionFilter.vue` 和三语 `hostInventory.regionFilter` 文案。新增浏览器夹具/脚本登记到 server scripts、测试清单的环境例外和 CI Build job；没有新增依赖。

## 代码复核与红线

逐项复核筛选传参、真实编号、空/未分组、稳定排序、过期点击、轮询、IME、焦点/滚动、Teleport 边界与监听清理。复核中补正向上展开的锚点、中文输入法 Enter/Escape、删除高亮后的误选保护和浮层搜索框继承的蓝色焦点框。

父组件原 `selectGroup`、`filter`、`refresh`、分页、库存/宿主搜索与勾选清空行为保持；原库存请求、权限、规格、组配置写入、换机、加固与维护函数未改。`server/src`、`agent`、宿主接入/心跳、可售/故障隔离判定没有本批改动。加固行仍只打开原详情，不触发维护或加固写入。

没有连接/修改生产主控、宿主或客户，没有 SSH/DNS/数据库/OTA/正式 tag/发行操作。既有 OSS、公网整机失联恢复、B1/ARM、hold/72h/48h/OCIWorker 与整机可信未验边界保持。

## 本地验证

| 验证 | 实际结果 |
| --- | --- |
| client 类型与构建 | `type-check` 及双端构建通过；追加状态行/焦点样式后的最终 admin build 含 `vue-tsc` 通过 |
| 前端路由/表格守卫 | `test:frontend-route-guards` 通过 |
| 三语/机器池守卫 | `test:frontend-i18n-keys`、`test:host-pool-guards` 通过 |
| 加固守卫 | 统一测试入口 `--only security-hardening-guards`，1/1 通过（12s），含原身份/维护/无重启保护 |
| 双端边界 | `test:frontend-dist-boundary-guards` 通过 |
| 清单 | `pnpm test:check` 通过，261 条清单、364 条有明确环境原因的例外，新增浏览器脚本已分类 |
| lint | 新组件/父组件 ESLint 0 errors/0 warnings；全库 0 errors、既有 664 warnings；新组件技能 lint 0 FAIL/0 WARN |
| 完整真实浏览器 | 原父组件、真实 Chrome 和只读合成 API；全部交互、自然轮询、原请求序列、鼠标/键盘加固详情通过，0 浏览器异常 |
| 响应式与主题 | 三语 × 1440/768/640/390 × 明暗共 24 组通过；390×360 矮视口通过；无横向溢出，菜单边界/内部滚动通过 |
| 状态行测量 | 各组直接子行间距均 4px、文字行高 20px；中文桌面安全加固行高 20px，非桌面保留至少 44px |
| 视觉检查 | `inspect --app` 明暗各 1440/768/390，均 0 FAIL；前后图和最终各尺寸/完整滚动截图人工复核 |

浏览器数据为 1000 台合成宿主、两个机型各 45 个目录地区及自定义/空地区，保留真实目录来源与原 ID。初始为 990 可售/10 已分配/0 不可售；测试主动将一台合成可售改为已分配后为 989/11/0，自然刷新保持菜单状态。所有窗口只请求本地 Vite 资源/模拟只读接口及内置 SVG，0 宿主/配置写入。这不是生产库存或真实千台宿主运行证据。

完整交互证据在 `logs/host-pool-region-filter/browser-2026-12-14T11-37-09-849Z/`；补齐实际字体和等待主题过渡后的最终视觉证据在 `browser-2026-12-14T11-45-39-717Z/`。原界面三尺寸证据在 `before-2026-12-14T11-32-33-132Z/`；最终技能完整滚动图和报告在 `inspect-light-final/`、`inspect-dark-final/`。原始日志/图片只留本地，不提交源码。

## 视觉复核

沿用项目黑白界面，组件范围不抽签换设计系统；无新图像、视频或外部素材。

ROUND 1
Seen in one second: 地区标签占满首屏，找宿主与切地区都费力。
Idea (one sentence): 把选择地区收进一个可搜索、按机型分组的菜单。
Live thing: 真实库存筛选和宿主列表。
Layout words by section: 顶部=多行地区标签 / 宿主=被下推 / 状态=安全加固占额外高度。
Scores: design 6 · usability 5 · creativity 4 · content 7 → overall 5.4（自评）。
Caps applied: 无。
Top three problems: before-1440 的地区堆叠；before-768/390 的首屏被地区占满；原状态列 44px 加固按钮造成不等间距。对应改为单下拉、响应式两行筛选、统一状态行距。

ROUND 2
Seen in one second: 地区/库存/宿主搜索集中，首屏显示宿主，状态列更紧凑。
Idea (one sentence): 先缩小选择范围，再查看原库存。
Live thing: 跨自然轮询仍稳定的可搜索 DOM 菜单。
Layout words by section: 顶部=机型快捷选择+一行/两行筛选 / 菜单=分组与内部滚动 / 状态=20px 行高+4px 间距。
Scores: design 8 · usability 8 · creativity 6 · content 8 → overall 7.6（自评）。
Caps applied: 无。
Top three problems: 最终修改范围内未发现需要继续改动的可见问题。保留全页检查的既有数字格式与 12px 宿主辅助摘要告警：本批不扩成全页字体重做，地区主选项为 14px、数量/分组为辅助文字。浅色“cream”告警来自原协议待处理琥珀状态按钮，符合 owner 状态色要求。首轮夹具遗漏的 JetBrains 字体已补齐，最终无字体回退告警。

## 失败证据与范围

首轮浏览器把 Vue Proxy 数组直接返回给 CDP 得到 `{}`，改为显式展开；第二轮把内置 `data:image/svg+xml` 当成外部网络，改为按实际本地/内置资源判定；追加原加固详情键盘回归缺少真实 Enter 字符，补完整 CDP 按键输入后通过。三个原失败的 `failure.txt`/图片分别保留在 `11-19-10`、`11-20-48`、`11-34-50` 的浏览器目录，没有删掉失败凑绿。

独立调用加固守卫时缺 `DATABASE_URL` 在导入阶段退出；改用仓库统一测试入口自动填充既有占位符后原守卫通过，没有放宽守卫。当前源码交付沿 owner 的固定 Git/CI/main 授权推进，正式版本和生产部署仍保持原事实。
