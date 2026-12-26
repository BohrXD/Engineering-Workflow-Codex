**Windows x64 · Codex 桌面版 · 测试发行**

EW（Engineering Workflow for Codex）按工程目标组织多代理开发、复核与验收。本版将运行时
1.2.0-d01.7 和安装助手 1.0.0-preview.3 一同发行。尚无稳定渠道。
本版修正全局 `AGENTS.md` 超过 32 KiB 时的误挡。`project_doc_max_bytes` 管理项目指令读取预算，EW 不将它用作全局文件写入上限，也不修改用户的 `config.toml`。
先运行 `Plan`。未提供原生事实时，`pendingChecks` 中仍有宿主待核项。下载依赖前由当前受信父会话核实宿主、权限、容量和缓存，集中说明实际缺项。

按[宿主指南](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.3/setup/host.md)复验 `packages.json` 对应的 370 份原档。已有旧版安装记录时先核归属，禁止跨提交续用旧批准或重新发出未决操作。

安装、试用、全局启用和普通新会话业务验证是独立步骤。真实目标机的账号、插件、
宿主权限、试用和新会话行为须逐机核实。短名搜索的可见性因搜索入口及索引状态而异。

请让当前受信的 Codex 会话核准发布者及版本，按
[本版安装说明](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.3/README.md)
核验具名 EW 安装 ZIP、EW-FILES.txt 和 SHA256SUMS。GitHub 自动提供的 Source code 压缩包没有经过同一资产验收。
安装前请核对 [自有许可](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.3/LICENSE)
与 [第三方公告](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.3/NOTICE.md)。

This preview fixes the false rejection of global AGENTS.md files over 32 KiB. The project instruction budget stays separate and your configuration is preserved.
Run Plan and complete the host checks before fetching dependencies. Verify cached archives again and reconcile earlier operations under their original commit.
This Windows x64 prerelease requires explicit preview selection. Verify the named installer ZIP
and both checksum files against the approved annotated tag. Real device activation and a fresh
Codex business session require separate observations. First-party terms permit unmodified
noncommercial use only and prohibit Claude, modification and redistribution. Commercial use
requires separate permission. Third-party terms remain in effect.

上版首次 samples 遇到 Git READER 拒绝时，保留原状态与缓存，按[本版宿主指南](https://github.com/BohrXD/Engineering-Workflow-Codex/blob/v1.2.0-d01.7.setup.3/setup/host.md)核对 Status 的 retry。不能仅凭内层未决为空重试，不能直接沿用旧批准。支持无扩展名缓存的受审 Windows 读取器副本。
