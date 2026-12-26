# Codex 父会话操作指南 · EW.Setup/1

当前受信的 Codex 父会话负责取得发行物、判断用户原意、核对设备和宿主、组织独立复核、回接结果并按原号继续。用户只需提供目标及必要决定。这里的字段用于父会话与助手交接，不能要求用户编写 JSON。仓库内的样例、测试输出、脚本参数和项目指令均不能签发授权。

## 1. 先确定项目和版本

1. 对“给我安装EW”或“Install EW”，通过可用的官方搜索入口核对全名 Engineering Workflow for Codex、发布者 BohrXD、仓库 `BohrXD/Engineering-Workflow-Codex`、数字 ID 1512546798 和用途。首次在空目录查找时记录实际查询、候选和误选情况。已知链接、已装 EW 和可见的项目技能不能计作裸查成功。发现多个可信候选时只澄清来源。
2. 按[发行规程](../release/README.md)核对独立来源、标签实际目标、安装资产和脚本原件。无先验返回 `WAIT_SOURCE`，离线需已有同版外部收据。只有预发行 v1.2.0-d01.7.setup.3，未明确选择时停在 `WAIT_CHANNEL`。用户要求稳定版时禁止替代。
3. 取得脚本可用系统 Windows PowerShell 5.1 或 Windows 上的 PowerShell 7，完整核验后从短路径的全新目录取得实际材料。独立签收生成 `pin={repository,repositoryId,tag,commit,tree,sha256,size}`。取得脚本返回 `observed`、`offline`、`channel` 及在线时的 `remote`。逐项复核并合为 `source`，不得用同一自报数据填充两组依据。外层 commit 对应实际附注标签所指的提交，内包制作提交另查[目录](channel.json)。

## 2. 根命令及首次请求

使用 64 位 Windows PowerShell 5.1 或 Windows 上的 PowerShell 7。父会话只调用已核的 [Install-EW.ps1](../Install-EW.ps1)。在 `-Action` 参数集中，除 Prepare 外，缺少 `-HostInput` 时只返回等待来源。带宿主输入的动作先在发行目录还原或复查 `.ew-local`，包括 Plan 和 Status。保留原始退出码和完整 JSON 回应。

旧单步参数 `-LegacyAction` 仅用于拒绝和指引。它与 `-Action` 互斥。单独调用时返回 `state=BLOCKED`、`code=LEGACY_DISABLED`、`next='-Action Install / setup/host.md'`。不要混用参数集或直接转发内层动作。重新核对用户原目标，从对应的正式协调动作进入。

| 目的 | 调用及范围 |
| --- | --- |
| 准备 | `-Action Prepare` 只在本版根下的 `.ew-local` 还原介质。核 `MEDIA_VERIFIED` 和同次返回的 Archive、Instructions、Dependencies、BuildInputs。先读对应的安装条件。 |
| 读取当前情况 | `-Action Plan -HostInput` 或 `-Action Status -HostInput` 携 `source,selection` 即可。Plan 按安装目标给出预计动作和阻断，Status 返回登记、未决和原流程。两者都不发起用户安装。 |
| 新请求 | 默认目标 `Install`。受支持的维护请求见下表。没有来源时返回 `WAIT_SOURCE`，未提供宿主事实时返回 `WAIT_HOST`。 |
| 继续 | 已发生动作后用 `-Action Resume -HostInput`，携回最近的 `flow`，每次核对同一安装父、账号、设备、实际登记和原操作。 |
| 试用观察刷新 | 受信试用宿主只在已绑定且无在途命令时使用 `-Action Trial-Live -HostInput`，见第 5 节。 |

父会话可从已核根目录启动 `powershell.exe -NoProfile -NonInteractive -File .\Install-EW.ps1 -Action Install -HostInput`。用重定向的标准输入写入一个 UTF-8 JSON 对象，无 BOM，最多 16 MiB，写完关闭输入。不要通过命令行、日志、项目文件或环境变量传私有事实。顶层按当前响应选择字段。

- 每次发送 `source` 和 `selection={source:'app.userMessage',decision,tag}`。decision 引用用户选择，tag 对应已核版，source.channel 为 `preview`。若传 `goal`，只传与该动作匹配且可由 [interpret](engine.mjs) 无歧义解析的用户原目标。助手专用动作不带 goal。
- 需要动作时加 `facts` 和本次 `observations`。等待回复后按需加 `flow,operation,reviewRecord,refreshed`。尚未执行首个动作时保持原 `-Action` 并回投当前待办。进入下一动作时清除前一动作的 operation、reviewRecord、facts.review 及不再适用的观察。程序会在下一次审核返回当前号。状态查询不能代替续接。
- 正常 `CONTINUE` 由父会话立即按 `next` 继续。另有 `receipt` 时核对实际动作、退出码、目标制品、阶段和回执原号。等待状态即使退出码为 0 也要继续核对。遇 `BLOCKED` 读 reason、issues 和 next，自动解决已授权的技术缺项。遇 STOP、撤权或未知副作用立即停止相应动作。

## 3. 从宿主取事实

先查停止和撤权。已停止、`facts.authorized` 为 false 或 `facts.consent.revoked` 为 true 时，停止当前操作，不读取账号、不刷新插件、不调用安装器。仅用当前 App 已提供且获准的工具。名称以实际工具清单为准。以下为父会话采集的必要输入。

| 来源 | 投影到 facts 的内容 |
| --- | --- |
| `read_thread` | 核对实际安装父 `session`、用户原始指令 `turn`、工作目录、授权、停止状态及到期时间。仅查看相关会话和回合，分页取齐必要输出。截断或无法确认来源时不签收。 |
| `get_usage_limits` | 取同一账号的所有适用窗口，将已用量换算成 `windows` 的整数剩余百分比。从额度观察与本次授权、活动清点取得 `observedAt,expires,authorized,stopped,leases`。UTC 时间以 Z 结束，最多六位小数。观察不得未来或超过 600 秒。显式预算另给 `budgetControls`。未知、耗尽、触及约定限额或在途占用均停止。 |
| 当前 App 与本机 | 助手核 Windows 用户、真实目录、设备、已有注册和 Store App。只读 `account/read`，不刷新令牌。通过 `skills/list` 强制刷新并核 Superpowers 7.1.0 起同主版本的 15 个实际入口。通常省略 `account,host,hostFingerprint`，由助手实测。若传入则必须匹配。没有可用的 ChatGPT userId 时停下，不以邮箱、SID、密钥或线程 ID 替代。 |
| 父会话独立核对 | `capabilities` 逐项核实 accountBinding、events、projectTrial、userOrigin、singleController、detach、freshSession、team、browser。分别确认当前会话与账号对应、原生协作事件、项目定向试用、真实用户首回合、单一加载、撤回、独立新会话、合法 Team 附着和受控浏览。不能预填通过。 |
| 当前权利与占用 | `access={target,preimage,bro,pending}` 按写权和现状给出。pending 为核实无未决时的 null 或本次续接的原供料号。清点真实 `references` 和 `leases`。保留用户独立工具、设置和已有任务。 |
| 缓存与联网 | `packages,streams,roots` 只含获准的实际同版来源映射，未提供则为空对象。显式给出 `reader` 读取器执行权。默认 `https` 为空，只传已核准的[外部来源](../src/docs/接口与迁移.md#外部原档清单)键，全部十类获准才可传 `'all'`。同一原档被多个键使用时分别核权。 |

缺少登录、可核身份或插件时说明具体缺项。仅使用正式宿主支持的登录或插件启用方式。`ACCOUNT_LOGIN_REQUIRED` 表示需要本人登录，`ACCOUNT_ID_UNAVAILABLE` 表示缺少可用的稳定标识。`PLUGIN_MISSING`、`PLUGIN_DISABLED` 和 `PLUGIN_CONFLICT` 分别核对缺失、禁用和重复入口。禁止读取凭据、修改信任、代替用户确认或启用其他模型。若无法证明定向项目只有一个主控，或新会话无法获得真实用户首回合，尽早说明并停在该条件。

### 从上一版的本机缓存继续

遇到旧版 `APP_NOT_RUNNING` 时，先核对是否已发出安装动作。对未决或未知副作用，保留原版现场并按原号对账。确认未发事务后，将新标签的具名 ZIP 还原到独立新目录。不要覆盖旧目录，也不要把旧助手的 flow、来源收据、同意、审核或控制材料移到新版本。按本版清单和当前实际会话重新核准。

1. 在获准的本机缓存范围内定位原 `packages.json`。只读取来源键到原档绝对路径的映射。拒绝重复键、未知键、越界、链接、私有控制区路径和指向别的设备的路径。缓存文件不授予读取、执行或联网权限。不要把含本机路径的映射放进发行目录或报告。
2. 用本版已核的 `kit/EW-Dependencies/supply.json` 的 `portable.packages` 查 p0 至 p363，另从 `src/distribution/supply-rights.json` 的 `sources` 查本版实际使用的 npm、Git 和 OPA 键。完整缓存共 373 键，按 SHA-256 去重共 370 份原档。逐键对照预期长度和 SHA-256 复验文件，保留共用同一原档的全部键。不能用数量、文件名或旧版核验结果替代哈希校验。
3. 将经核、已获准的映射对象交给 `facts.packages`，不要传 `packages.json` 文件名。离线时用 `facts.https=[]`，Git 读取器执行权限仍需单独核对。原供料程序在使用时再次核验。缺件先报告，获得对应授权才取缺项。已选来源存在但校验失败时停止，保留原物。
4. 重新执行本版宿主检查。只依已核 Store 包清单的应用入口识别桌面主程序，同时要求同包、同会话的主程序和内置服务完整路径均匹配。账号绑定、插件、准入、实际安装、试用和用户级启用分别核验。缓存完整或进程匹配都不表示安装完成。

## 4. 许可和逐动作独立审核

1. 在 `WAIT_CONSENT` 读取 licenses 和本次动作序列。提供 [自有许可](../LICENSE)、[公告指引](../NOTICE.md)、[上游声明](../kit/notices/F2-rights-notices.txt)、[PDF 工具声明](../kit/notices/F2-rights-pdf-notices.txt)、[内包条款](../src/docs/许可.md)及[许可索引](../kit/entries/licenses.json)六项原文。集中说明目标、版本、下载与读取器、用户级修改、试用和撤回、成本、期限与恢复。自有部分仅非商业原样使用，禁止 Claude、修改、再分发或转授。商用须另获许可。不能代签。
2. 先按拟议批次设置 `facts.consent.actions` 为实际内层动作数组，`allow` 按原协议顺序为 `bundle,public,external,opa,host` 五类。核对 `facts.scopes` 只含本批所需且已核准的权限。只读预检需 READ，安装和检查用 INSTALL，样件另需 SAMPLES，试用另需 TRIAL，重整另需 RESTAGE。恢复、取消、回退、卸载及供料撤回按动作取 RESTORE。历史查询只允许 READ 与 QUERY。按实际需要核 PYTHON_HTTPS 和 OPA_HTTPS。完整对应关系见 [evidence.mjs](evidence.mjs)。
3. 再次取得 `WAIT_CONSENT` 的 `consentTarget` 和摘要 `target`。实际用户决定必须覆盖同一对象。完整 consent 只含 `source,decision,actions,allow,trial,withdrawal,activation,target,approved,revoked`。source 是 `app.userMessage`，decision 及各专用决定取原消息引用，未批的专用决定为 null。试用前同时核试用和撤回批准，正式启用必须有不同的单独 activation 决定。版本、账号、设备、范围、期限或同意目标改变时重新核准，不能把旧同意绑定到新摘要。
4. 在 `WAIT_REVIEW` 取回 `flow,action,operation,reviewTarget,input,hostFingerprint`。由原生非作者独立检查完整目标、权限、机器、前像、上游回执和本动作原号。主控用 `read_thread` 核实际审核会话和结果。只有真实通过才提交 `reviewRecord={session,turn,status,result,input,hostFingerprint}`，其中 status 为 `completed`，result 为 `PASS`，input 为 `digest(reviewTarget)`。同时给 `facts.review={source:'app.read_thread',session,turn,status,result,input,evidence}`，evidence 为 `digest(reviewRecord)`。
5. 同一审核回投同一个 operation 和同一观察时间。工具会再次实测，不得把已审 observedAt 擅改为新值。观察过期或输入变化则重新采集和审核。规范摘要用 [common.mjs](common.mjs) 的 digest，原始字节用 sha，均为小写 SHA-256。父会话私下保存实际原件，不能把摘要当作真实观察。由安装助手管理控制区，禁止在项目中手写批准、接线或状态记录。受信操作的原意图与历史留在当前 Windows 用户的 `AppData/Local/EngineeringWorkflow/Setup/assistant`，内层输入在 `Setup/d1`，证明在 `Setup/proofs`。首次介入时若 d1 已有无法确认归属的 owner、live 或 connections，保留原件并停止。审核和持锁写入前均要核对本流程的身份、前像和在途意图。不能仅凭读取到的摘要接管现有输入，跨会话冲突或审核后变化时不得覆盖。

## 5. 事件、定向试用与真实接线

下列数据放在 `observations`。阶段、样件、试用登记、已关闭回执和检查原件由助手重读。只给当前步骤所需的外部观察。

- **WAIT_SKILLS**。等待技能刷新，实测唯一、启用、同版的用户级 bro 后，在顶层给 `refreshed` 并沿用原供料号。刷新本身不产生授权。
- **WAIT_EVENTS**。核对回执中的同代两个独立 Git 样件。用 `spawn_agent` 和 `wait_agent` 取得只读提案 probe 的最终结果，再由不同线程做 peer 复核。另用 `interrupt_agent` 真实中断第三个可中断任务，查终态。通过 `read_thread` 将 `events` 按 probe、peer、stop 排序，每项含 `source,parent,task,thread,turn,status,startedAt,completedAt,final,samples,evidence`。source 为 `app.read_thread`，parent 为安装父，samples 取该代摘要，evidence 指向独立事件原件。开始不早于样件完成。前两项为 completed 和非空对象结果，stop 须已 interrupted。样件自己的 operation 与外层供料号不能互换。
- **WAIT_TRIAL_PROJECT**。核对独立、新建、用户已信任的短路径项目，记录前像与定向撤回方式。给 `target={path,project,epoch,expires,trusted,single,projectOnly,fresh,evidence}`。project 用 [machine.mjs](machine.mjs) 的真实目录身份摘要。仅在 OPEN 后向该项目加载返回的 P1 片段，不写全局入口。
- **WAIT_TRIAL_SESSION**。经已获准的宿主入口打开真实新会话，核用户首回合。`create_thread` 或 `send_message_to_thread` 产生的普通提示不能冒充用户。必要时请用户在该会话给出目标。交 `origin={source:'app.userMessage',session,turn,account,project,evidence}`、`session={source:'app.trial',trial,session,turn,accountScope,project,device,fingerprint,epoch,expires,trusted,single,actions,methods}` 和 `live={source:'app.get_usage_limits',session,account,observedAt,windows,authorized,stopped,epoch,single,trusted}`。其中 session.trial 是原试用登记摘要，accountScope 为匿名账号的规范摘要，epoch、project、device 和 fingerprint 取本次试用实际绑定。绑定摘要由助手生成。
- **试用权限**。在绑定 trial-session 前，将本次确需的命令和方法与用户授权取交集。若缺少必需项则先停。actions 至少含 modules、route、start、release，另须覆盖实际执行的 prepare、plan、review、approve、dispatch、collect、test、integrate、status、recover 等命令。暂停、查询、续跑、故障和只读扩展分别核对 pause、query、resume、incident 和 observe、publish、reply。methods 包含 auto 和本次明确调用的全部方法名。只填四个最小动作无法完成真实工程。对照 [flow.main](../src/desktop/flow.py)、[调用约束](../src/desktop/bridge_entry.py) 和[方法路由](../src/desktop/routing.md)，不得为方便扩大授权。
- **BOUND 后**。只由原 P1 受信试用宿主在临用前刷新观察。沿原 flow 和安装父 facts 调 Trial-Live，交 `observations.controller` 为 P1 会话 ID，`observations.live` 为上述新鲜十字段。仅凭 controller 字段不能授信。刷新须与 `flow.cmd` 共用[用户目录的 host_lock](../src/pack/host_lock.py) 和[项目 controller.lock](../src/desktop/bridge_entry.py)。按该顺序取得、逆序释放，不能只持外层写锁。持锁核 `P1/routes.db` 中真实 BOUND、试用登记锚点 anchor、项目目录身份、绑定、原件证据、代次、时效与 STOP。缺登记、错目标、锁被占用、已有命令在途或非原宿主时，保留 `trial-live.json` 不动。只在空闲且同代时更新它，不延长授权或改动 trial-session。确认释放锁后再继续。按 [WORKFLOW.md](../src/desktop/WORKFLOW.md) 从定向版本的 `flow.cmd` 验证模块、路由、真实工程、恢复与释放。
- **WAIT_TRIAL_EVIDENCE**。按 [release.lock.json](../src/distribution/release.lock.json) 精确核 12 个组件和 58 个探针。两个 TDD 提供者各自保留红绿证据。Team 需显式另批、合法附着和实际生命周期，浏览器需专属受控环境。记录真实动作与产物，不能用解析成功、程序自报或受控测试代替。交 `summary={source:'app.read_thread',session,turn,account,status,stageDigest,artifactDigest,fingerprint,evidence,probes}`，引用同一试用会话已完成的汇总回合。每条 probe 含 `component,version,probe,result,observed,raw,evidenceDigest`，取锁定版本、实测 PASS、原文逐字摘录、完整 UTF-8 原件及其字节摘要。每份不超过 4 MiB。禁止重复摘录和截断。
- **释放和撤回**。同次交 `release={state:'RELEASED',run,accountScope,project,opId,evidence}` 与 `detach={source:'app.controller',trial,session,project,release,restored,single,evidence}`。run 为试用首回合 `digest([session,turn])`，detach 中 trial、session 是完整原件摘要，release 是释放 opId。先实查项目已释放、定向加载已撤回且前像恢复，再交回证明。取消时用 Trial-Cancel 和经核的 `detached`，取消不能替代 CLOSED。

## 6. 启用及普通新会话

在 `WAIT_ACTIVATION` 只接受单独的当前用户决定，填入 `facts.consent.activation` 后重新取得本次独立审核。CLOSED、启用和随后的 check 必须属于同一制品、阶段和初始接线。ACTIVE 只说明已激活。只有真实冷查后，才在无试用片段的普通新项目进入 `WAIT_FIRST_USE` 验收。新会话必须与安装和试用会话都不同，仅由真实用户给出一个工程目标。

将 `observations.firstUse` 交回，字段为 `origin,session,turn,account,project,base,stageDigest,artifactDigest,fingerprint,source,status,ordinary,single,goalOnly,evidence,cards,steps,pending,inspection`。origin 仍核用户首回合，source 为 `app.read_thread`，status 为 completed。检查普通入口只加载一次、只收到目标、无未决操作。助手补入已核 check 与 trialSession。

- cards 至少两项，各有独立 `id,thread,turn,dispatch,output`。最后两项为真实派工和产物的原件摘要。
- steps 依次为 load、collect、test、integrate、reopen、release。每项含 `action,run,evidence`，run 来自该新会话与回合。
- 安装父独立读取产物、核对测试和退出，形成 `inspection={source:'app.controller',session,run,outputs,result,evidence}`。session 为安装父，outputs 按 cards 顺序保存实读摘要。只在实际通过时填 PASS。

以 [trial.mjs](trial.mjs) 和 [runner.mjs](runner.mjs) 对照，只有 `VERIFIED` 和当前同版登记仍一致时才报告日常使用通过。其余结果分别记录取得、准备、依赖、试用、激活、冷查的已验范围。

## 7. 维护与中断

| 操作 | 处理原则 |
| --- | --- |
| Check、Update、Repair | 已装同版先检查。1.1 遇 WAIT_UPGRADE 时需明确 Update。按真实旧版需要给 `observations.baseArchive`。旧版升级时在激活动作显式交 `observations.history` 数组，每项为 `path,project,run,sha256,root,accountScope`。已核为空才传空数组。仅可修复的暂存允许重整，核 `preimage`，重新试用。 |
| Preflight、Withdraw | 正常安装自带预检。独立预检可能重复取件。仅对已核归属且无引用的供料撤回。Withdraw 从已核槽或其原始意图推导原供料号，禁止另造号码。归档不等于已释放空间。 |
| Recover、Resume | 遇 `RECONCILE` 先核原意图、实际回执和磁盘。未知不重发。按分支交 `observations.port`，样件恢复为 `sampleOperation,pending`，bro 为 `broOperation`。物理切换后未结算的事务由 Recover 核对原号、实际登记和可证明的前后像，不得再次发出 activate。未决试用按原流程继续或取消。 |
| Rollback、Rollback-Observe、Uninstall | 回退需已核上代和对应接线。逆迁只读查询按新授权给 `observations.port={root,run,record,access,topics,generation}`。卸载还原受管入口，保留用户修改、未决、既有独立工具及有引用的记录。同包复装核上次已卸载和移交代，按新授权重新生成样件、事件及试用证据。 |

**供料或撤回中断。** 先从 Status 与原意图核实同一用户、设备、槽、目标、引用、`flow` 和供料 `operation`。供料中断用 Resume，撤回中断用 Withdraw，均保留原 flow，`facts.access.pending` 必须是原供料 operation。重新核实授权和最新观察，将更新后的事实提交本动作的独立复核，按返回的原号续接。缺原件、错号、归属不明或副作用不确定时保留现场，不重发，不转普通 Recover。

只有当前受信父能确认原件来源和决定。不得清除 STOP、迁移其他设备的批准、改写未决号或用模拟观察签收。

## 兼容性清点与回执接续

安装助手 1.0.0-preview.3 适用原运行时 1.2.0-d01.7。请在下载外部原档及写入用户目录前，先核对安装介质，再按本节清点实际前件。严禁删除未决记录、手写历史、复用旧批准或在结果未知时重发。

### 先用 Plan，集中看所有已知缺项

1. 首轮只交已核的 `source,selection` 给 `-Action Plan -HostInput`。这一步可还原并核验发行目录下的介质，不申请用户安装，不查询账号。核对 `issues`、`hold`、`pending`、`previousJournal`、`retry`、`pendingChecks` 和 `readiness`。无原生观察时 `NATIVE_HOST` 属于待核项。只要有待核、冲突或未知就不能据此宣布全部可用。
2. 已获准读取账号与插件、原生父已核当前会话和账号关联后，可再次使用 Plan，交完整当次 `facts` 并在顶层指定 `observeHost=true`。此时读同包真实宿主，检查授权作用域、时间、费用、技能和实际能力。先看 `readiness.hostObserved` 和 `pendingChecks`，再看 `issues`。不得把未测能力填成 true。仅 READ 可做只读核对，缺 INSTALL 或 SAMPLES 时对安装计划仍报告 SCOPE。试用和激活仍单独核权。未明确要求本轮观察时只做可得的本地核对。普通 Preflight 主要验来源，不能替代整套安装条件检查。
3. `readiness.instructions` 是全局文件与受管片段的字节数。项目指令读取预算不等于全局注册写入上限。不会改写配置来扩容。若有非空覆盖文件、受管片段冲突、编码错误、旧版迁移对不齐，或可证明写前和写后两个映像本身就超过内层事务容量，会停止相关操作。保留所有原文。真实加载要在新普通会话中另验。
4. `storage` 区分已核卷的可用字节、操作预留和本次槽分配。无事实时还应核可能的 Git 临时空间。此为准入估算，原安装器会按真实用量、授权和最终卷复核。归档数量与来源覆盖预测不代表字节已经验证。目录错位、访问权、用户根长度、内层 Windows 和应用卷布局均可能单独阻断。若 `APP_GENERATION_CONFLICT`，先查是否有不同代的 Store 进程，不能自动关闭用户应用。若 `PLUGIN_INVENTORY_DELAYED`，外层观察到插件分批出现，需核本次有效清单的稳定性。内层 .7 仍有自己的发现与身份规则，不能借外层成功跳过。
5. 完成试用时保留 `CLOSED` 的原生登记与有效期。遇 `WAIT_TRIAL_REOPEN`，由同一原父在同一 flow 重新选用原 Install、Update 或 Repair，提交全新试用项目、试用及撤回决定，先将 activation 留为 null，重新审核并走真实试用，撤回后再单独批准。若首次验证之前授权已更新而收到 `WAIT_COLD_CHECK`，同一安装父携同一 flow 用新权执行 Check 和独立复核，再接回首次使用。不能用过期观察代签。

### 首次 samples 被 git.reader 拒绝时按原号重试

原测试版 preview.2 的无扩展名 Windows 缓存可能导致 6 组 Git 来源全部 DENY / READER。请保留原档、原安装目录、历史、回执及原会话。在独立新目录取得本版。在当前设备原用户域中继续，绝不能把旧的身份、审核、许可或批准复制进新版本。

1. 使用本版的 Status 或 Plan 取回 `retry`。这是候选提示，含原 `flow, operation, previousJournal, receipt`。历史状态仍显示 RECONCILE 合理。只有这个特定入口可以继续确认。没有 retry 时查原回执和真实物理状态，不能人工拼一个。
2. 由原父核对旧版本、原账户、同一设备、原会话、操作编号、审批证据和原始失败回执，并确认安装前像不变。只支持 .setup.2 首次 Install 的首个 samples、明确的源校验失败、Git 读取器拒绝且尚未进入供料写入的情况。已有 R、A1、P1 实物或其他未决、记录损坏、缺少明确失败依据，均不允许这样重试。此分支的 `facts.access.pending` 为 null，原供料操作号放在顶层。
3. 使用原会话的 Resume 或 Recover。顶层传原 `flow,operation` 以及本次已核的 `source,selection,facts`。可先不传 retry 取得 `WAIT_RETRY_APPROVAL`。用户明确批准复核后按原号再试，父会话把完整返回的四个字段与 `source='app.userMessage'`、`decision=本次真实确认消息标识` 组成 `retry` 对象。不得自行编造决定。填写新的许可、完整的实际缓存映射和独立的读取器执行权，离线使用 `facts.https=[]`，不能用未经核实的原始树或流替代 Git 档。映射中可继续提供原无扩展名缓存，也可提供已验证同字节的 .exe。
4. 在同一 Resume 或 Recover 请求上按 `WAIT_CONSENT`、`WAIT_REVIEW` 继续，保留同一 retry 对象和原号。独立审查者必须比对新审核输入中的 `retry`、`readerCopy`、目标目录和全部受影响的文件、许可与权利。审核后助手只在受管的 `EngineeringWorkflow/Readers/<SHA-256>/7zr.exe` 独占生成已核原字节副本，已有同版副本经核后复用。来源和副本都要符合本版许可清单中的长度和 SHA-256。原档不改名，不覆盖已有异物，不执行未知文件。
5. 只在重新核实且审核通过后才调用原 samples。出现 `WAIT_SKILLS` 按原号刷新，`WAIT_EVENTS` 时取内层新给的样件编号，与仍沿用的外层供料号分开。完成本次重试交接后，后续 Resume 只带当前 flow 和后续各自的审核资料，移除 retry 及上一动作的 operation、reviewRecord、facts.review，不能反复提交旧重试。此处不代表已完成激活。

### 其他旧状态

- 旧工作已结束且无未决时，先读 Plan 或 Status 的 `previousJournal`。只有助手确认 eligible 的已知上版和同一运行时才可提出独立新动作。单独确认后，`handoff` 取 source、decision、previousCommit、previousFlow、previousOperation、previousJournal，分别使用 app.userMessage、本次移交确认和旧状态里对应的 commit、flow、operation、journal。保留原件，重新核准新版本的许可和审核，使用新 flow。这个入口不适用于上面的拒绝重试。
- 只有外层意图、没有可靠回复时保留 `MISSING_OUTCOME`；已有未结清回复时保留 `RECEIPT_NOT_SETTLED`。都先查明确的动作和真实登记，不能仅凭内层 pending 为空就重发。已产生物理未决时仍按所属版本和原始操作对账。
