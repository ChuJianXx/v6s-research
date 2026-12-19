# audit/ · 公开证据子集

本目录是公开归档保留的原创研究笔记、虚拟/离线模型输出与关键回放记录，不是本地工作区原始 `audit/` 的全部转储。

## 公开包含

- 本次 SUPER-Lite / Hyperdrako 复核直接引用的证据：`v6s-mode-trace-20261220.json`、`frame-sync*.json`、`optional-sync-test-latest.json`、`scan-modes.json`、`sensor-edge-callbacks-20261219.json`、`motion-sync-switch-20261219.json` 等；
- 原始长篇研究笔记 `*.md`，用于保留当时的分析过程与证据链；其中部分试验已取消或被后续报告纠正，请以根 README 与两版主报告为准；
- 只保留模型/仿真输出和脱敏后的必要数值；公开副本中的本机工作区路径已替换为 `<workspace>`。

## 本地另行保存、公开包未包含

- 厂商官方/参考固件 BIN（包括 `official-v8s` 等）；
- 官方/第三方升级器 EXE、embedded BIN、提取物；
- 原始 USB/HID 设备清单、设备实例路径、可能包含序列号/机器标识的原始捕获；
- 用户实机证据截图、实机网页截图、交付压缩包；
- 大段从官方固件提取的原始反汇编/镜像分析文本、已取消的 FIFO 实验 BIN 与其构建物。

这些文件不出现在公开树，未被根 LICENSE 覆盖。请通过测量日志/哈希/原创分析结论交流；不要提交个人设备标识或未获授权的厂商二进制。
