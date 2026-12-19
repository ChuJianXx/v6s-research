# experiments/phase2/ · 离线原型公开子集

本目录保留项目阶段二的部分原创研究源码/文档，便于公开复核：

- `optional_sync.c`、`optional-sync-README.md`、`optional-sync.json`、`test_optional_sync.py`：默认 OFF 的独立决策状态机及其虚拟测试；
- `optional-sync` 以外的 FIFO/候选研究脚本与说明仅作历史留存；相关方向已取消，不属于当前两版方案的可交付功能。

## 重要边界

- `optional_sync.c` 是纯决策/状态机原型，不含真实 V6S 的 GPIO、TIMER、DPPI、MMIO、SPI、MOTION 或无线预算；测试通过只证明状态机与归档 JSON 一致。
- 历史 `check_fifo.py`、`build_experimental_candidate.py`、`patches.py` 等脚本用于当时研究，依赖本地官方底包或参考文件；公开包不包含这些二进制，也不将它们标为推荐使用入口。
- 公开包**未包含**任何 `candidate-*.bin`、已取消的 FIFO 实验固件、从厂商镜像提取的长篇反汇编文本或其他二进制。请不要从历史脚本推导“仓库随附可刷固件”。
- 若需要复核虚拟模型：见根 README 的 Zig 命令。任何真实硬件试验须设备所有者另行明确授权并先满足恢复条件。
