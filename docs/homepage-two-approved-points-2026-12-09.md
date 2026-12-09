# 首页两点最小调整

2026-12-09。Owner不喜欢本轮独立demo和购买页方案，只批准：①首页左上角细线椭圆标识+品牌名的一行组合；②弧形只服务全球总览。随后明确停止并删除demo。当前只实施这两点，不改变购买页或其他首页布局。

## 改动

- `HomepageMapDemo.vue`：左上角换为细线椭圆SVG与后台品牌名，删除该处副标题。仅首页此标识改变；后台配置、标签/网站图标、其他页面及页脚品牌说明保持。亮色黑字、暗色白字，桌面22px/手机18px，长品牌名仍可省略，原菜单/主题/语言/登录路径不变。
- `HomeRegionAtlas.vue`：独立的globe-atmosphere原来处于地图缩放组外，切洲后仍固定。现在透明度跟随全球/聚焦状态，280ms淡出/恢复；只有all、无局部筛选、zoom≤1.05时作为全球概览显示。真实海岸线、坐标、节点、缩放/拖动、原手机球体和购买绑定不变。

## demo处置

独立demo已停止。精确删除 `demos/home-purchase-20261209` 10个新建演示文件和 `logs/home-purchase-demo-20261209` 20个专用缓存文件，逐项检查无链接/特殊文件，不清理其他目录；移除本次两条demo启动项。原项目/配置/私有资料/失败/备份/B1/ARM/hold/72h/OCIWorker保护保持。

## 验证

新增 `test:homepage-brand-atmosphere-guards` 已登记根/服务端清单，25项控制通过，包括实际SFC模板/所有样式编译、后台品牌文本/无副标题、全局/切洲/缩放/局部选择/返回的真实computed、原地图/手机球体/购买守卫与减少动态支持。原frontend-route与frontend-i18n守卫通过。

双端类型、完整client/server构建、dist边界及255项守卫清单校验通过（不是全量255项重跑）。实际原用户端构建页面已核：品牌名OCI/22px/32pxSVG/头部无副标题；全球弧形opacity1，切欧洲opacity0，回全球1，手动zoom1.4时0，原底图路径保持。手机395×925下品牌18px/标识25px/无横溢出、原球体保留，亮色黑字/暗色白字通过。测试主题偏好已恢复；浏览器prefers-reduced-motion=true时实际transition0，源码280ms过渡及减少动态规则均通过。

截图与回执位于logs/homepage-two-points-20261209/browser/，目录/品牌为明确loopback验证数据，没有真实下单、登录、TG/生产操作。测试环境的service worker禁用返回404与本批UI无关；未改变实际SW源码，其他API/生产动态验收不冒充通过。

## 交付边界

本批已按Owner固定源码Git/CI/main授权保存推送并安全快进main。源码验收锚为9c53eef21503f64e2f2ec1e7b190e2cbe7ea52e0：[工作分支CI48276536327](https://github.com/masta-lee/mastaincus/actions/runs/48276536327)和[main CI48281633209](https://github.com/masta-lee/mastaincus/actions/runs/48281633209)均completed/success，各30/30任务全部success，终态记录与新的主线查询已核完整SHA一致。

最终封账只修改本文件与本批HANDOFF段落，使用skip-ci，不重复运行未变化的源码，也不把源码CI成绩移记为封账文档SHA。正式tag/发行/Release/OTA及生产仍无授权。购买页不实施demo、不修改其源码；其他对话的调查记录、本地清理和配置凭据不入提交。
