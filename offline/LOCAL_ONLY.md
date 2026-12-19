# offline/ · 仅公开原创包装器源码

本目录保留项目原创的离线维护包装器、构建脚本、来源清单、测试与说明，用于展示如何在不重打包官方固件的前提下复用其解析/校验/升级逻辑，以及如何为离线设置站增加只读控制。它不是可直接运行的完整离线升级包。

## 本公开包保留

- `build.py`、`build_settings.py`、`package_portable.py`、`package_settings.py`、`serve.ps1`；
- `src/`：本地包装页面、样式、桥接/驱动封装源码；
- `tests/`：既有离线驱动/设置服务测试；
- `sources.json`、`README.md`、`使用说明.md`：上游来源清单与原始研究说明。

## 本地工作区另行保存、公开包未包含

- `vendor/2.5/`、`vendor/legacy/`：从厂商公开网页归档的原始前端、依赖、配置文件与静态素材；
- `generated/`：由厂商模块生成的本地运行文件；
- `settings-2.5/`：提取/构建出的 S-Center 设置站与资源；
- 根目录便携包 `V6S-Offline.zip`、`V6S-Offline.html`、`V6S-Settings-Offline.zip` 以及一键启动脚本。

这些未包含内容的权利归厂商或相应权利人。没有本地上游归档时，`build.py`/`build_settings.py` 等可能因缺少输入而退出，相关测试也不是本公开树的默认 CI 前置。需要重新运行时，请自行从公开来源取得匹配版本并先核对 `sources.json` 中的来源/哈希与上游条款。

包装器源码中出现的官方 VID/PID、字段偏移或升级流程仅为既有互操作研究的原始参考，不代表当前公开包提供可刷入固件或官方工具。
