# V6S Research & SUPER-Lite

> **赛洛斯 V6S（官方 v21.21）非官方研究归档、真帧同步可行性复核、SUPER-Lite 产品方案与 UI 设计预览。**
>
> 这不是厂商固件仓库，也不是可直接刷写的升级包。仓库内没有可刷入的帧同步 BIN，也没有随包分发官方/第三方厂商固件、厂商安装器或提取的厂商网页资源。

[简体中文](#项目简介) · [归档总览](docs/archive/项目归档总览-20261220.md) · [两版方案](#两版方案) · [UI 预览](#立即体验-ui-设计预览) · [验证命令](#离线复核命令) · [许可证与第三方边界](NOTICE.md)

---

## 项目简介

项目起点是一次已经由设备所有者在真机上完成的官方迁移：Scyrox / 赛洛斯 V6S 从旧管理通道 `3554:F515 / 3554:F517` 迁移到现代通道 `395A:000B / 395A:000C`，鼠标与接收器均读回 v21.21。此后研究沿着两条路线展开，并在 2026-12-20 整理成这个可公开的工程归档。

| 路线 | 回答的问题 | 当前成果 | 状态 |
|---|---|---|---|
| **方案一：真传感器帧同步研究** | Hyperdrako 的帧锁需要哪些寄存器与硬件资源，V6S 已经证明到哪一步？ | 固定提交源码复核、V6S 官方固件 32 条件 Unicorn 模式回放、寄存器/算法/硬件边界报告、阶段 A–F 工作单 | 已定位帧周期执行器与同传感器配方语义；真实相位观测源、物理标定和恢复闭环仍待真机 |
| **方案二：V6S SUPER-Lite** | 不等观测源解决，目前高/中高可行性、能交付价值的功能是什么？ | 扩展帧率配方 + 八寄存器快照 + 本地预设的需求/协议/状态机/测试门，以及深色 V6S Control Center 可点击 UI 预览 | 方案与模拟 UI 已完成；固件补丁、正式前端与真机验证属于后续 W0–W9 |
| **离线维护研究** | 如何在不重打包官方固件的前提下维护设置与升级体验？ | 本地离线升级/设置包装器的**原创源码**、上游来源清单、历史审查与测试 | 厂商资源未随此包分发；包装器源码作为工程参考保留，单独运行需自备合法取得的本地上游资料 |

**两版方案不可混为一谈：** SUPER-Lite 的 FPS 是开环设置 PAW3955 帧率配方，不等于把传感器帧相位锁定到 MCU/无线读取节拍的“帧同步”。真正帧同步在方案一中仍由观测源、恢复和实测门禁约束。

本项目由设备所有者主导、AI 助手参与源码复核、分析脚本、报告和 UI 设计。所有技术结论均标注证据级别：源码已证、离线回放、外部同传感器参考或待实机；欢迎按 `CONTRIBUTING.md` 补充可复现证据。

---

## 核心发现

### PAW3955 帧时序三寄存器

结合 V6S v21.21 固件 `0x6E` 分支回放、Hyperdrako 的寄存器实测以及 SuperLamzu 的 PAW3955 配方模型：

| 参数 | 寄存器 | 含义 |
|---|---|---|
| `U` | `bank 0x07 / reg 0x42` | 周期单位；最终帧锁的每读调制执行器 |
| `slow` | `bank 0x06 / reg 0x53` | 慢速倍率 |
| `fast` | `bank 0x06 / reg 0x62` | 快速倍率 |

- 合法范围：三者为 `1..255`，并要求 `slow >= fast`。
- 固定帧率：`slow == fast`，名义周期 `T(µs) = U × fast × 1.25`。
- 动态范围：名义最低 `800000/(U×slow)` FPS，最高 `800000/(U×fast)` FPS。
- V6S 官方模式脚本实际会写这些寄存器；例如开 20K 标志档为 `U=0x25(37), slow=fast=1`，名义固定约 `21.62 kFPS`。
- 公式给出的是**名义值**；V6S 的真实振荡器系数、物理帧周期、漂移与写入风险需外部测量，PAW3950/Lamzu 的实测值仅作参考。

### Hyperdrako 帧锁的实质

- 固定读节拍为时间主轴，传感器 `MOTION` 引脚边沿为相位反馈，`07:42` 的 `U/P` 为周期执行器。
- 最终算法为**离散 PI + 一阶 sigma-delta 调制**，并带有自动基线校准、停走频率飞轮、再捕获相位跳变、写边缘保护带、SPI 独占与官方模式脚本重入处理。
- 早期 `plan/69` 的 bang-bang 控制律已被替代；广播无线读节拍对 USB 的 radio PLL 也不是帧锁本体。
- 这些机制的详细代码位置、证据与限制见 [Hyperdrako 复核报告](docs/reports/Hyperdrako帧同步复核与后续工作单-20261220.md)。

### SUPER-Lite 首版范围

- **M1 帧时序配方（高可行）：** 官方 ID0、37 个扩展预设、自定义 `U / slow / fast`；只在实际请求时由原生 sensor worker 写三寄存器并逐项 SPI 读回；默认仅本次上电有效，复位回原厂。
- **M2 手动传感器快照（中高可行）：** 原生 worker 等 burst 结束后读取 `07:42、06:53、06:62、06:6D、06:6E、07:40、07:43、00:40` 八个白名单寄存器，整包成功才发布。
- **M3 本地预设：** 主机侧收藏与 JSON 导入导出。
- 首版只涉及鼠标 Nordic 段，接收器保持官方 v21.21；不纳入帧同步、无线 LOCK、ABS、direct、设备端持久化设置或自动刷机。
- 需求、协议状态机、W0–W9 流程、完整预设表见 [SUPER-Lite 综合方案](docs/reports/SUPER-Lite综合方案与UI设计-20261220.md)。

---

## 立即体验 UI 设计预览

直接用 Edge / Chromium 打开单文件：[design/v6s-ui-mockup.html](design/v6s-ui-mockup.html)。

![V6S Control Center 帧时序工作台预览](design/v6s-ui-frametiming-preview.png)

预览采用深石墨底、亮青强调色、左侧导航、中间主工作区、右侧常驻状态的界面语言；视觉气质参考兰族公开 Aurora Web 驱动，品牌、图形与布局为 V6S 自有，不包含兰族的 logo、鼠标图片、图标或页面代码。

可点击体验：

- 推荐 / 固定帧率 / 动态范围 / 自定义四类配方切换；
- 自定义 `U / slow / fast` 的范围校验与固定 `slow=fast` 联动；
- 点选仅进入待应用预览，单独确认后模拟“请求发送 → 待读回 → 已验证”；
- 手动快照八行结果、token、RAW hex、历史记录；
- 恢复官方 ID0 与过期快照提示；
- 概览、本地预设、固件与恢复说明。

**预览顶部和页面明确标记模拟状态。所有按钮都在浏览器内存中运行，不连接 HID、串口或真实设备。**

---

## 目录结构

```text
.
├─ README.md                     # 本文件
├─ LICENSE                       # 本项目原创内容 MIT
├─ NOTICE.md                     # 第三方名称、参考来源、未分发内容与商标说明
├─ CONTRIBUTING.md               # 证据级别、提交与验证约定
├─ requirements-research.txt     # 离线研究脚本的可选 Python 依赖
├─ docs/
│  ├─ reports/
│  │  ├─ Hyperdrako帧同步复核与后续工作单-20261220.md
│  │  └─ SUPER-Lite综合方案与UI设计-20261220.md
│  ├─ archive/                   # 项目阶段归档总览、阶段交接文
│  └─ history/                   # 早期审查与历史稿（仅背景）
├─ design/
│  ├─ v6s-ui-mockup.html         # 可点击设计预览
│  └─ v6s-ui-frametiming-preview.png
├─ audit/                        # 原创研究笔记、虚拟模型结果、模式下推/回放证据
├─ tools/                        # 离线分析、取证解码、虚拟检查脚本
├─ lab/                          # 运动/帧同步虚拟预算与 C 模型
├─ experiments/phase2/           # 默认 OFF 的可选同步原型、测试、历史实验构建脚本
├─ offline/                      # 离线维护包装器的原创源码/测试（第三方资源未包含）
└─ data/baseline/                # 官方 v21.21 无线 2K 实测间隔基线（仅时序元数据/样本）
```

**归档方法：** 公开树保留原文、脚本与设计证据；仅对少数文件中的本机绝对路径做脱敏（`<workspace>` 或 `$env:USERPROFILE`）。原始工作区中的文档/哈希不受影响。历史笔记可能谈到已被取消或替代的 FIFO/同步试验，请以 README、两版报告和归档总览的状态表为准。

---

## 离线复核命令

### 1. 可选同步 Thumb 原型（公开包内自包含可跑）

需要一个 Zig 可执行文件（开发者当时使用 Zig 0.14.x）：

```powershell
python experiments/phase2/test_optional_sync.py --zig <path-to-zig> --check
```

期望输出：`Optional sync Thumb and offline tests match.`。`optional_sync.c` 默认 OFF，只验证状态机/决策格式；没有真实 V6S GPIO、timer、MMIO 或 SPI 适配，也不是可刷入固件。

### 2. 虚拟帧同步模型（需自备本地官方 v21.21 输入）

Python 3.10+，安装依赖：

```powershell
python -m pip install -r requirements-research.txt
python tools/check_frame_sync.py --check
```

期望输出：`Offline results match audit/frame-sync.json`。该脚本的控制器/振荡器部分为虚拟模型，但整项检查还会从本地官方包回放三个真实传感器模式脚本，因此原始工作区需自备合法取得的官方 v21.21 鼠标/接收器输入文件与清单；这些厂商 BIN/元数据未随公开包分发，公开克隆中直接运行会因缺少本地输入而退出。即使运行成功，结果也不是实物锁相验证。

### 3. UI 预览

无需服务器、Node 或网络。用 Chromium/Edge 打开 `design/v6s-ui-mockup.html`，或在仓库根运行任意静态文件服务器。截图由无头 Edge 以 `1600×1000` 渲染。

### 4. 离线维护包装器

`offline/` 仅保留原创包装器源码、来源清单和测试，详见 [offline/LOCAL_ONLY.md](offline/LOCAL_ONLY.md)。它面向已迁移的官方 v21.21；上游厂商页面、固件 BIN、生成产物与便携 EXE/HTML 不随本包再分发，因此原始构建/测试在缺少本地厂商归档时不会全部通过。本仓库不包含可重新打包官方驱动或刷官方固件的第三方素材。

---

## 证据地图

| 文档/数据 | 说明 |
|---|---|
| [Hyperdrako 帧同步复核与后续工作单](docs/reports/Hyperdrako帧同步复核与后续工作单-20261220.md) | 最终控制算法、MOTION/MCU 限制、V6S 回放、SuperLamzu 对照、纠偏、阶段 A–F |
| [SUPER-Lite 综合方案与 UI 设计](docs/reports/SUPER-Lite综合方案与UI设计-20261220.md) | M1/M2/M3 规格、逻辑协议、固件事务/失败回退、UI 规范、W0–W9、37 预设表 |
| [项目归档总览](docs/archive/项目归档总览-20261220.md) | 本地工作区全貌、两版方案、哈希、归档边界 |
| [32 条件模式回放](audit/v6s-mode-trace-20261220.json) | 官方鼠标 Nordic 段 `0x6E` 分支的输出侧证据；是固件将写什么，不是实物读回 |
| [虚拟帧同步结果](audit/frame-sync-v21.21.json) / [可选同步原型](experiments/phase2/optional-sync-README.md) | 只证明模型/归档自洽，与实物效果隔离 |
| [数据基线](data/baseline/Scyrox-Turbo-8k-dongle-v21.21.json) | 官方无线 2K 间隔样本与统计元数据；仅作为历史基线 |

---

## 路线图：若继续推进

### 真帧同步（方案一）

1. 恢复能力验证与只读基线的硬门；
2. 外部/固件内确认真实帧相位观测源：MOTION 引脚、GPIO/timer 资源，或验证 `01:53` 等替代；
3. 实测 V6S `U/slow/fast` 周期模型、写入响应、风险窗与漂移；
4. 通过门后才进入控制器离线适配、Unicorn 验证与真机分级试验。

### SUPER-Lite（方案二）

1. **W1 静态目标映射：** 原生 sensor worker、配方分派后挂点、WR/RD 约定、可用配置命令通道、代码洞/RAM 状态；
2. **W2 主机算法库：** 配方校验、名义计算、因式反选、37 预设表测试；
3. **W3 离线补丁原型 + Unicorn 失败注入：** 写失败、读回不等、旧 token、模式重入、八寄存器整包；
4. **W4 恢复验证后只读上机：** 先验证 M2 快照，再分级解锁 M1 固定/动态/自定义；
5. **W5 正式前端：** 将预览模块化并接协议/模拟后端，保留全部状态与可访问性。

任何 PR/实验请保持“默认只读/默认 OFF”，并遵守 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 许可证与第三方边界

- **本项目原创内容**（原创报告、分析脚本、C 模型、UI 预览、归档整理）采用 [MIT License](LICENSE)，版权归 `V6S Research Project contributors`。
- **第三方厂商固件、安装器、提取网页/图标/字体及第三方参考源码未随本包分发。** 本包仅在文档中为说明、互操作研究和归因目的提及产品名、寄存器事实、提交哈希与公开链接；相关商标归各自权利人。
- 完整清单、参考项目提交与本地留存项见 [NOTICE.md](NOTICE.md) 及各 `LOCAL_ONLY.md`。

---

## English abstract

**V6S Research & SUPER-Lite** is an unofficial, evidence-graded research archive for the Scyrox V6S mouse on official firmware v21.21. It contains (1) a source-level review of Hyperdrako's sensor frame-lock controller, an offline Unicorn replay of 32 V6S sensor mode selections, and a staged feasibility plan for true sensor-frame synchronization; and (2) the SUPER-Lite product specification for high/medium-high feasibility features—PAW3955 frame-timing recipes (`U / slow / fast`), readback-verified native-worker transactions, an eight-register sensor snapshot, and a dark, clickable UI design preview. No vendor firmware, installer, extracted vendor web bundle, or flashable frame-sync image is distributed. All UI data is simulated. Original project materials are MIT-licensed; third-party names and references belong to their respective owners. See [NOTICE.md](NOTICE.md).
