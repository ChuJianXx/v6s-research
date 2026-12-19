# 离线版源码与复核

[使用说明](使用说明.md) · [设备迁移审查](../audit/旧版升级路径核查.md) · [旧通道拒绝原因与目标身份](../audit/旧通道拒绝原因与升级后身份.md) · [上游文件来源与 SHA-256](sources.json)

## 源码

`vendor/2.5` 和 `vendor/legacy` 保存公开网站的前端代码、所需配置及部分原站静态资源，按 2026-12-18 下载的原始字节归档。涵盖新版前端入口、客户端依赖、升级界面、固件驱动、旧版网站主程序和机型表。没有厂商服务端、管理后台、历史固件仓库或完整装饰素材。归档中的原始 index.html 仍可能引用官网资源，不是离线入口。

`build.py` 验证 59 份原始文件的 SHA-256，并复用项目根目录的验包器。构建只把厂商原驱动的必要模块放入单文件页面，转换 ES 模块的导入、导出，保留烧录逻辑和芯片传输顺序。不打包在线更新、上报和外部依赖。构建无需联网。

- `src/driver.js` 将 UI 接到归档的赛洛斯 2.5 `parseFirmware`、`planFirmware`、`createUpgradeSession`、`createDualUsbUpgradeSession`、`readVersions` 和 `upgrade`。常规路径保持 `ignoreVersion=false`。同版本维护重写默认关闭，只允许鼠标有线单端、已识别的 395A 现代设备、逐槽版本完全相同和精确的 V6S 官方鼠标原版哈希。两份现存 FIFO 候选在普通和强制模式下均禁止生成刷写计划，文件保留归档。3554 旧通道、接收器单端和双 USB 均不开放同版本维护重写。写入前仍重新核对设备身份、版本、包引用和写入类型。
- `src/legacy.js` 复用旧站构造版本查询的函数、文件头解析和校验。使用限时的版本查询适配层，不装载旧版配置写入、引导或配对逻辑。没有把 V21.21 重新包装成旧格式。
- `src/page.html`、`src/style.css` 和 `src/ui.js` 是本地界面，提供独立文件输入、目标选择、日志和二次确认。CSP 禁用网络连接。没有对外服务的刷写 API。
- `generated/driver.mjs` 和根目录 HTML 中的驱动来自同一次构建。内嵌文件通过构建和运行时 SHA-256 校验，两个源 BIN 均不改写。
- `tests/driver.test.mjs` 仅对内存对象执行，包括双端全量传输、字节比对、单端模式、旧版本身份核对、同版本维护边界、FIFO 候选计划拒绝、错误和模拟恢复条件。没有打开物理设备。测试不能替代实际的设备兼容与掉电恢复验证。

## 本地设置站

`settings-2.5/启动本地设置.cmd` 启动独立的 S-Center 2.5 设置界面。仅识别已经迁移的 `395A:000B/000C`，不执行固件更新。修改参数会立即尝试写入当前设备。读取与写入验证分开记录，页面的保存提示不能替代重新读取。

本地构建显示原有“读取设备配置”按钮。点击它会调用原有配置读取流程。生成站点的 `app.js`、`protocol.js` 和 `view.js` 与归档上游逐字节一致，按钮可见性由本地 HTML/CSS 适配。`tests/test_settings_readback.py` 负责相关回归。

根目录 `启动离线设置.cmd` 提供同一入口，`V6S-Settings-Offline.zip` 是独立设置包，不包含固件 BIN。`package_settings.py` 核对站点清单后打包，`tests/test_settings_server.py` 通过独立的临时回环服务验证读取按钮、模块字节、路由边界和畸形请求后的服务存活。

## 实验候选

两份鼠标候选和重建/验证脚本位于 [`experiments/phase2`](../experiments/phase2)。

- `candidate-v21.21-mouse-fifo-only-experimental.bin` 只含两处 FIFO 分支修改。
- `candidate-v21.21-mouse-fifo-wake-experimental.bin` 在 FIFO 修改上增加两处成功完成唤醒修改。
- 测试包不放进便携升级 ZIP，不作为官方固件。
- FIFO 修复已按当前计划暂停。这两份候选仅供历史研究，升级工具在普通和强制模式下均阻止其刷写计划。同版本维护入口只保留官方鼠标原版，仍需最终确认，未进行实机重写。

## 本机复核

在工程根目录运行以下 PowerShell 命令。重新构建会覆盖本项目生成的 HTML、测试模块和页面校验文件。分发包需重新运行打包命令。

```powershell
$runtime = (Get-AppxPackage -Name '*CodexPrimaryRuntime*' | Select-Object -First 1).InstallLocation
$py = Join-Path $runtime 'dependencies\python\python.exe'
$node = Join-Path $runtime 'dependencies\node\bin\node.exe'
& $py -B offline/build.py
& $node --test --test-reporter=spec offline/tests/driver.test.mjs
& $py -B offline/package_portable.py
```

升级时只需运行包。仅供自有设备本地维护，安装程序、厂商固件和图像的权利归各自权利人。
