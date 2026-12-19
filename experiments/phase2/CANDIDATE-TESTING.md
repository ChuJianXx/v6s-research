# V21.21 鼠标候选测试准备

## 候选包

| 包 | SHA-256 | 改动 | 目标顺序 |
| --- | --- | --- | --- |
| `candidate-v21.21-mouse-fifo-only-experimental.bin` | `1c7f11e1eddd5c353b3388c3135b264a4372296cd58f230a81859b91369ef15a` | FIFO 两处修改 | 第一包，隔离比较 |
| `candidate-v21.21-mouse-fifo-wake-experimental.bin` | `d5be3c2d984f81421583164689118040b1b462f067555a9613fd50d1a24c3438` | FIFO 两处 + 成功发送完成唤醒两处 | FIFO-only 通过后再测 |

两包都仅修改鼠标 Nordic 段。CH564 段与官方鼠标包一致。它们的格式及校验经过本地离线驱动解析，但哈希不是官方发布哈希。

## 驱动行为

- 默认写入路径保持 `ignoreVersion=false`，原版发布包遇到同版本仍会跳过。
- 实验强制重写默认关闭，页面显式勾选后才生成强制重写计划。
- 强制模式仅允许鼠标有线单端、设备身份为 `395A:000B`、当前两个分段都为 21、且导入哈希精确等于表内候选之一。
- 烧录确认需要单选确认和额外的恢复设备/风险确认两项都勾选。
- 拒绝 3554 旧通道、接收器单端、双 USB、官方包、任意其他非官方包、版本不一致或身份/版本复读变化。
- 确认框还有单独实验风险勾选，刷写前由原厂引擎重新读取身份和版本。

## 实机测试准备状态

可用的测试载体需确认是兼容候选的 `395A:000B` V6S。有线连接，保持接收器运行原官方固件作为无线配对端。现有唯一设备 `3554:F515/F517` 不能用于这条候选写入路径。没有旧通道迁移和原厂回退镜像，也不能通过强制开关绕过此限制。

首次测试顺序应为先保持现有官方 V21.21 基线，记录鼠标/接收器两端版本、DPI、回报率、性能模式与配对状态。一次只刷入一份候选。先验证枚举、原驱动回读、基本移动、按键和滚轮，再按原测试条件采集长间隔及后继位移。失败时停止继续写入，保留当前日志和设备状态。

FIFO+wake 的非空 Zephyr 等待线程恢复路径仍无可信离线闭环，故它的状态为实验候选，可排队列行为时验证，但不能声称通过固件执行器/调度审查。测试前必须读取完整性差异和候选说明。

## 可重复验证

在工程目录运行：

```powershell
$runtime = (Get-AppxPackage -Name '*CodexPrimaryRuntime*' | Select-Object -First 1).InstallLocation
$python = Join-Path $runtime 'dependencies\python\python.exe'
$node = Join-Path $runtime 'dependencies\node\bin\node.exe'
& $python -B experiments/phase2/build_experimental_candidate.py --fifo-only
& $python -B experiments/phase2/verify_experimental_candidate_fifo_only.py
& $python -B experiments/phase2/build_experimental_candidate.py
& $python -B experiments/phase2/verify_experimental_candidate.py
& $python -B offline/build.py
& $node --test --test-reporter=spec offline/tests/driver.test.mjs
```
