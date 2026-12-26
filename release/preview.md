**Windows x64 · Codex 桌面版 · 测试发行**

EW（Engineering Workflow for Codex）按工程目标组织多代理开发、复核与验收。本版将运行时
1.2.0-d01.7 和安装助手 1.0.0-preview.2 一同发行。尚无稳定渠道。
修正部分 Store 桌面版的 `APP_NOT_RUNNING` 误判。主程序按已核清单定位，同包同会话的完整路径和内置服务仍须核验。
旧版若未发事务，可在新目录核准本版，按 [缓存指引](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.2/setup/host.md#从上一版的本机缓存继续)
重验 `packages.json` 对应的原档。保留旧版未决操作，禁止借用旧批准。

安装、试用、全局启用和普通新会话业务验证是独立步骤。真实目标机的账号、插件、
宿主权限、试用和新会话行为须逐机核实。短名搜索的可见性因搜索入口及索引状态而异。

请让当前受信的 Codex 会话核准发布者及版本，按
[本版安装说明](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.2/README.md)
核验具名 EW 安装 ZIP、EW-FILES.txt 和 SHA256SUMS。GitHub 自动提供的 Source code 压缩包没有经过同一资产验收。
安装前请核对 [自有许可](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.2/LICENSE)
与 [第三方公告](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.2/NOTICE.md)。

This Windows x64 prerelease requires explicit preview selection. Verify the named installer ZIP
and both checksum files against the approved annotated tag. Real device activation and a fresh
Codex business session require separate observations. First-party terms permit unmodified
noncommercial use only and prohibit Claude, modification and redistribution. Commercial use
requires separate permission. Third-party terms remain in effect.
