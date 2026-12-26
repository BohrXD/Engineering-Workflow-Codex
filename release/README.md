# EW 测试发行与取得

本目录适用于 Windows x64 的运行时 1.2.0-d01.7 与安装助手 1.0.0-preview.3。
标签为 `v1.2.0-d01.7.setup.3`，渠道为 `preview`。当前没有稳定版。指定稳定版时停止，
仅在用户选择本测试版后继续。已安装同版时先核登记。仅在原安装器支持的前提下从有记录的 1.1 直接升级。
回退沿用原有事务和已核前像。禁止把其他 D01 的替换或卸载重装当作升级。

## 首次发现与信任

受信父会话先在仓外查发布者 BohrXD、产品全名 Engineering Workflow for Codex、用途和 Windows 平台。
官方仓库为 [BohrXD/Engineering-Workflow-Codex](https://github.com/BohrXD/Engineering-Workflow-Codex)，
数字 ID 为 1512546798。短名 EW 和搜索结果仅用来发现候选。父会话须把用户明确认可的来源、
已审核的外部记录或独立认定的维护者与精确标签提交及下载原件绑定。多可信来源有歧义时只澄清来源。
缺少独立依据时报告 `WAIT_SOURCE`。仓库自述、标签和同源校验文件均不能自行授信。

在运行任何下载代码前，先核准仓库、发布者、完整源码树、取得脚本字节和执行权限。
可从已独立核准的提交取得 `release/Acquire-EW.ps1`，先比对外部审定的脚本 SHA-256。受信父会话读
[官方引用](https://docs.github.com/en/rest/git/refs)、[附注标签](https://docs.github.com/en/rest/git/tags)
及其指向的提交、[非草稿预发行](https://docs.github.com/en/rest/releases/releases)和
[具名资产](https://docs.github.com/en/rest/releases/assets)，与独立先验核对。本版使用单层附注标签。
原始标签消息含下列字段，以单个空格分隔，LF 结束。使用小写十六进制摘要和十进制长度。

```text
EW.Setup/1 1512546798 v1.2.0-d01.7.setup.3 <commit> <tree> <zipSHA256> <zipBytes> <filesSHA256> <filesBytes> <sumsSHA256> <sumsBytes>
```

## 取得，不执行安装

父会话完成上述核对后，可在已核脚本所在目录使用 Windows PowerShell 5.1 或 Windows 上的 PowerShell 7。
`$receipt` 是已独立认可的本版完整标签消息，`$newPath` 为既有受信目录下从未使用过的短路径。离线时
额外传入 `-LocalAssets` 指向同版完整原件目录。两种调用按实际情况选一。

```powershell
.\Acquire-EW.ps1 -ReviewedSeal $receipt -Destination $newPath
.\Acquire-EW.ps1 -ReviewedSeal $receipt -Destination $newPath -LocalAssets $approvedCache
```

在线使用 GitHub 公开只读接口，无需本地 Git、GitHub CLI、Python、Node、登录凭据或既有 EW。
脚本校验三个具名资产的摘要和长度，检查清单、大小写、路径和文件类型，再独占写入和复核。
每次取件的重定向、响应头和正文共用五分钟期限。`NETWORK_TIMEOUT` 时先查网络或改用已获准的离线资产。
展开前核目标卷空间和 Windows 实际路径。`MEDIA_SPACE` 时按返回的卷、可用量和最低需求处理，
`MEDIA_VOLUME` 或 `MEDIA_PATH` 时核卷可用性与路径权限。首次准备介质还要另核发行目录所在卷。
失败后禁止执行残缺目录。保留首错，核实归属后可由父会话按授权清退该次新建目录。
成功只表示取得完成。父会话须在执行后续脚本前再确认解出目录没有链接、额外文件或变化，核对独立收据及脚本字节。
从受信克隆取得时核实际 HEAD、树、脚本原件和干净工作区。缺少先前认可的同版外部收据时，离线也必须等待。

## 与安装协调器交接

- `setup/resolve.mjs` 导出 `discover(candidates,pin)`，仅接受与外部来源唯一吻合的非 fork。
  `readRelease(root)` 复核 [版本目录](../setup/channel.json)、[原构建脱敏标识](origin.json)、
  原件清单、供料索引及条款。source 是原运行时提交。originMachine 是每版单独脱敏的制作端标识，
  用于同版对照。它不证明历史主机身份，也不标识目标机。
- 取得脚本成功只输出 `channel,offline,observed` 和仅在线时的 `remote`。父会话独立提供 `pin`，
  包括 `repository,repositoryId,tag,commit,tree,sha256,size`，对应仓库、数字 ID、标签、外层提交、
  外层树、具名 ZIP 的 SHA-256 与长度。不得把 `observed` 同时用作 `pin`。在线 `remote` 包含
  `repo,ref,tag,commit,release` 的必要 GitHub 字段。取得记录和仓库中的指令不能代替用户决定。
- 用已核随包 Node 执行 `resolveSource(root,facts)`。其中 `facts` 为父会话再次核实并合并的上述记录。
  需显式指定 `channel='preview'` 或本版 `version`。稳定版返回 `WAIT_CHANNEL`，错误版本返回
  `WAIT_VERSION`。重新测量完整普通文件 Git 树，包括隐藏原件。仅忽略根目录的
  `.git/` 和 `.ew-local/`。链接、额外文件、空目录、错提交或错件均停止。
  Git 对象标识用于比较同一树。资产以外部认可的 SHA-256 为准，成功的 `latest` 始终为 null。
- 先展示 [自有许可](../LICENSE) 及 [所有适用公告](../NOTICE.md)，按当前用户和目标取得必要许可与操作授权。
  后续只走根 [Install-EW.ps1](../Install-EW.ps1)。先带本版来源与选择运行 `-Action Plan -HostInput`，
  只读检查安装状态。该步会准备或复查本地 `.ew-local` 介质。无原生事实时 `pendingChecks` 列出待核宿主，
  必须按[宿主指南](../setup/host.md)验证并集中核对权限、容量、缓存和试用条件，随后才下载外部依赖。
  保留旧记录，原提交的流程不能由新提交直接接管。介质、激活和真实业务验收分别核验。

## 制作端复建与公布

仅供获准的发布者。使用 Git 与 Python 3.11 以上标准库，在已审同版检出根运行。
`$commit` 必须是外层 40 位精确提交。输出目录均为仓外新目录，父目录已存在。

1. 运行 `python -I -B -S release/build.py --commit $commit --output $sealed`。
   [构建器](build.py) 按 Git 对象逐一读取，不用工作区内容、文件时间或提交历史。
   原 src 和 kit 子树锁定，外层按白名单核对。按路径 UTF-8 字节序排序，固定时间、模式和无压缩 ZIP。
   逐件 SHA-256 记录于 EW-FILES.txt，具名 ZIP 和清单摘要记录于 SHA256SUMS。只发布这三件。
2. 封存三件资产及独立的 tag-message.txt。先在空目录复验资产和正常入口，完成独立审查。
   仅当未有同名标签或发行记录时，才按审核后的精确提交创建单层附注标签。消息逐字节取 tag-message.txt。
   不更新、删除或覆盖任何已有标签或发行。
3. 运行 `python -I -B -S release/build.py --commit $commit --output $check --verify-tag`。
   完整比较附注消息及复建资产。已有已核标签时可只做这一步。
4. 在授权范围内先非强制更新官方 main 并读回，再单独推送本次新建的准确标签。
   [工作流](../.github/workflows/preview.yml) 在指定仓库首次创建该标签时触发。请核实实际运行记录。
   若未触发，确认没有在途任务、同名发布或草稿后，获准的发布者还可向同一工作流显式发送 `workflow_dispatch`，
   ref 必须选择 `v1.2.0-d01.7.setup.3` 标签。分支和其他标签均无发布资格。两种路径都先比对实际标签提交，
   重建并比较整个附注消息，
   通过 [官方 CLI](https://cli.github.com/manual/gh_release_create) 新建预发行。
   现有发行或草稿、摘要错误、权限不足均停止。发布后从官方渠道重新取得原件，
   核对附注、同一提交及树、三件实际字节和安装入口，分别留存本地和在线证据。

[仓库简介和主题](about.json) 可用 `python -I -B -S -X utf8 release/about.py` 离线预览。
仅在已获授权且已有相应 GitHub 管理权限的主机追加 `--apply`。使用官方
[gh repo edit](https://cli.github.com/manual/gh_repo_edit) 更新描述，保留原主题并补齐新主题，随后读回。
该操作与发布分开，不改变可见性，不自动登录。分别记录实际站内展示与全新会话能否识别本项目。
