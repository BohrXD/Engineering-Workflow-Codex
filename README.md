# Engineering Workflow for Codex

**EW 1.2.0-d01.7 · Windows x64 · 独立设备验收候选**

Engineering Workflow（EW）在 Codex 桌面端组织多代理软件开发。用户给出工程目标，主控核对需求和已有工作，安排任务依赖、派发、独立复核、集成和验收。当前候选支持在安装前检查工具和依赖、恢复缺失材料、试用、升级与回退。

本仓库按普通 Git 项目分发。[源码](src/) 可直接查阅和比较。安装准备阶段使用仓库中的源码与固定版本材料，在本机生成经审查的原版安装介质。无需 Git LFS，也无需预装 Python、Node 或 EW。

## 用 Codex 在新设备安装

在已登录的 Codex 桌面端打开一个空的本地文件夹，将下面的目标交给 Codex。若这台电脑还要用于原生 Codex 对照测试，请先保留纯净快照。

> 从 https://github.com/BohrXD/Engineering-Workflow-Codex 拉取完整 main，核对目标版本 1.2.0-d01.7，按 README 使用 Install-EW.ps1 准备介质。比对主 ZIP、依赖清单和设备条件，展示许可与下载范围。由当前受信 Codex 会话组织安装，在取得本机必要确认后自动恢复依赖、试用并按授权启用。保留原有配置和独立工具。遇到阻断请保留证据并说明，不要代签。最后用普通新会话测试独立的多模块工程，并区分实测与未验项。

### 手工取得与准备

请使用 Windows x64、Git 和 系统自带的 Windows PowerShell 5.1（也可以从 PowerShell 7 启动），在路径较短、普通用户可写的本地目录执行。准备期间只在克隆目录的 `.ew-local/` 中生成文件，不联网、不安装、不改动现有用户配置。

```powershell
git clone https://github.com/BohrXD/Engineering-Workflow-Codex.git
Set-Location -LiteralPath .\Engineering-Workflow-Codex
.\Install-EW.ps1 -Action Prepare
```

成功返回 `MEDIA_VERIFIED` 代表安装材料已核对。输出给出 `Archive`、`Instructions`、`Dependencies` 和 `BuildInputs` 的实际路径。完整安装还需目标机的用户授权、账号和宿主观测。未安装 Git 时，可用 GitHub Desktop 克隆，或由 Codex 协助取得仓库。

### 正式安装入口

1. 由当前 Codex 会话读取 `.ew-local/1.2.0-d01.7/app/INSTALL.md`，展示[许可和第三方公告](src/docs/许可.md)以及[固定来源清单](src/docs/接口与迁移.md)。先核对目标设备、安装前状态、空间和用户授权。
2. 由受信宿主按安装说明建立当前用户、本次操作及该版介质的审批和观测。仓库中的 `approval.json` 是构建输入清单，不授予设备权限。不得复制其他电脑的信任、登录状态或审批记录。
3. 在相应授权就绪后，宿主可通过 `.\Install-EW.ps1 -Action preflight` 进行独立预检，或用 `.\Install-EW.ps1 -Action samples` 进入带预检的正常安装流程。其余步骤按同版 `INSTALL.md` 推进。脚本逐次转交给核验过的原始安装器，使用系统 Windows PowerShell 5.1 的独立进程。缺少宿主凭据时应停在对应条件上，不能直接跳到激活。
4. 安装后通过新会话验证总目标接入、任务派发、结果回接及恢复。升级前保留原版和回退所需原件。遇到中断，先由原操作对账。

**网络与空间**　默认离线，获准后才能联系声明的上游。无缓存恢复涉及 370 份不同的外部原档，合计约 651 MB，不含重试、宿主或浏览器。独立预检与后续安装可能分别下载。恢复后的依赖约 2.70 GB，另需准备脚本、临时副本、工作目录及回退空间。以本机预检为准。

## 仓库结构

| 路径 | 作用 |
|---|---|
| [src/](src/) | 本版本的 131 件受审源码和构建输入，含模块测试、策略、接口及文档 |
| [src/bridge/](src/bridge/) | 任务、依赖、权限、证据、配置和工具适配 |
| [src/desktop/](src/desktop/) | Codex 桌面工作流、路由和会话接入 |
| [src/distribution/](src/distribution/) | 正式安装、升级、回退及供应验证 |
| [kit/](kit/) | 同版启动文件、工具原档、生成清单、许可和压缩的供料内容 |
| [Install-EW.ps1](Install-EW.ps1) | 克隆后的准备与安装入口 |
| [kit/layout.json](kit/layout.json) | 源码与安装文件映射，记录顺序、长度及摘要 |

## 验证与维护

准备入口复核原始文件与供料，按该版构建器的无压缩 ZIP 格式和固定顺序生成 146 个安装文件。Node 可执行文件取自同版归档。供料在本地解压后使用。两份模块测试留在源码树中。脚本每次都检查同版介质，发现变更则停止，不覆盖未知文件。修改源码后需要重新构建和验收，不能继续沿用本版发行身份。

| 核验对象 | SHA-256 |
|---|---|
| 本机重建的主 ZIP | `3c54967c2049e2d03d5144d60250bfcdb6e21eba1e007c340999fe140ab59c82` |
| 供料索引 supply.json | `48156dc779c732928131281d8f1bd9e79fcf4cbcbea1c4eb52f583cfded187b0` |
| 复原后的 supply.bin | `0a7fd268501f002f0fa5c13dfc37cd956d39ee7bb9ce83924e4d7849f7e40a0a` |

本版在受控环境中通过了独立双建、公开来源冷恢复、断网复核、干净安装、完整 1.1 升级与回退、卸载复装及三卡工程流程。联网恢复和两路安装分别验证。独立设备的真实 Codex 登录、信任、插件启用、实际工作者和普通桌面新会话仍需现场验收。当前没有正式发布或替换生产环境。

[使用说明](src/docs/使用说明.md) · [接口与迁移](src/docs/接口与迁移.md) · [模块开发](src/docs/模块开发.md) · [许可与第三方公告](src/docs/许可.md)
