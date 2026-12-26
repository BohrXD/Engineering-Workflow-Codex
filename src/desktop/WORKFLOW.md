# Engineering Workflow 1.2 D01 · 普通桌面入口

**主控留在用户当前的 Codex App 会话。** 用户只需说明工程总目标。主控核批准范围、审计工程、组织独立判据、构图、调原生代理、复验并交回隔离候选。以下控制器操作、JSON 和临时目录都由主控负责。禁止要求用户填写卡片或运行命令。不要启动第二个 Codex CLI。

1. 先查真实用户消息、保护规则、账号窗口、可用 GPT 和槽位。停止优先。单纯问答、进度或只读请求直接在已准范围取证，不建实施账或派开发。已绑定旧版受管通道时仅在原宿主按原 C 流程查状态、提交、停止，不能在此新开同号操作。
2. 在工程外建立主控私有控制区，按下文采集当前会话原件。主控可安排只读探针与独立核实。入口 `start` 固定目标、工作树、方法和实际扫描结果。用 `prepare` 在同一次运行登记估算、核实问题与实际消费、核对规则和当前版本。主控根据真实入口、测试和消费者确定模块，另由独立代理先列覆盖义务和外置判据。两边最终按同版比对。
3. `plan` 固定整版。用两个新的原生审查线程先后执行 `design` 和 `total`。主控每次仅消费已完成线程的审查原件，运行 `review`。有明确审后审批点时只到 WAIT_APPROVAL，取得用户对准确版本的批准才运行 `approve`。
4. 对每张实际就绪卡运行一次 `dispatch`，拿到意图后从当前会话调用一次 `spawn_agent`，初始最多两名作者。返修意图含 authorThread 时用 `followup_task` 回到该原生作者，禁止另建同名作者。每人仅改指定副本。主控据真实最终事件 `collect`。一批收齐后 `test`，两个新线程依次 `code`、`total` 复核，主控各调一次 `review`。只沿新返回的 ready 继续。
5. 所有必需交付验收后 `integrate` 从真实合并目录重放所有入口。另起两个全新只读原生审查线程依次 `entry`、`total` 终审并逐次 `review`。取得 Candidate 引用后 `status` 重核，再报告路径、正常调用、自测、独立审查、主控实测、未验范围和保留依据。禁止写回母本、自动发布、移除尚在引用的目录或宣称严格隔离。

安装模式需要受信安装根父目录的 `policy.json` 与 `deps`、运行根内同版 `media`、安装登记和路由库的独立摘要。检测到安装标志即按安装态核对，残缺时不得切回开发模式。仅本机受信的正式构建目录、指定分支及固定前件的 Git 后代可用开发路径。策略缺失、漂移、根冲突、审批不足或保障下限不符时停止。方法入口见 [routing.md](routing.md)。

## 正式会话与试用会话

**<u>普通用户只说目标。安装助手及原父会话负责取得真实授权、组织试用，并在结束后撤回定向入口。</u>** 正式入口仅使用 A1 里已激活的末槽。新装没有正式登记，或直升时旧版仍在使用，均不得提前执行正式候选。正式预览片段只留给切换事务。

1. 安装助手先查同版供料、用户许可与上游来源。父会话展示[安装许可](../docs/许可.md)，据实登记同意、联网和执行范围。全部可查前件通过后准备无敏感样本，再由受信父会话取回真实探针和独立审查。只有在设备、用户许可、单项目定向加载和唯一主控均已核实后，才在同一 Windows 用户目录下的 AppData/Local/EngineeringWorkflow/P1 打开试用。运行槽、依赖、配置、策略、目录、登记、控制区和操作号全部独立。不得更改正式 active.json 或为试用注册个人技能。
2. 主控核对安装事务的试用目标、真实项目路径与目录身份。安装会话和试用新会话必须分开。新会话只沿已核试用片段指向的同版 flow.cmd 操作。trial.json、trial-session.json、trial-live.json 与独立路由锚分别记录试用、实际会话与当前可用性。主控每次操作前更新受信观察，核授权期限、撤销代、账户、唯一加载、设备和宿主指纹。工程启动使用已绑定的目标及原回合。缺证、换工程、旧会话、双主控、过期、目标变更或关闭后均不能继续调用。试用不得查询正式历史。
3. 试用中在 P1 下按下文同一控制区规则准备样本和原件，继续由已绑定的新会话执行。模块发现和方法解析也受单独授权。试用成功须由原父核对真实效果、停止情况、已收口操作和有效回执。助手撤回定向加载后才能进入单独的正式激活审批。已关闭的试用绝不能重新开放为正式通道，未完成或未知的操作须保留原号。

## 命令与位置

`$release` 取已验证的版本根，含 `desktop`、`bridge`、`core`、`protocol`、`contracts`、`distribution`、`adapters`、`policy`、`release`、`extension_api`、`modules`、`skill`、`media`。使用锁定的 Python 3.12.10 x64。安装后从同版 `media/tools/bin/node.exe` 与同级槽的 `../deps` 调用 I02，开发源按 A04 已核路径查找。不得从工程、PATH 或工作者指定解释器。所有命令从工程及作者副本之外发起，显式指定目录，防止工具钩子在工作树写入 `.omx`。选择短的本地 NTFS 路径，不用共享盘、链接、硬链接、重解析点或禁用对象库隔离。

日常命令在主控区通过已核实 Python 的 subprocess.run 调用，传递本次独占的 ctl、root 与锁定启动器。安装后无需指定组件或授权模式。下列函数可在工程外的主控脚本中逐步复用。

```python
import json, subprocess
from pathlib import Path

def stage(release, root, ctl, step, data=None):
    cmd = [str(Path(release) / "flow.cmd"),
           step, "--control", str(ctl), "--root", str(root)]
    raw = json.dumps(data or {}, ensure_ascii=False).encode("utf-8")
    run = subprocess.run(cmd, input=raw, capture_output=True, cwd=ctl, timeout=180)
    if run.returncode:
        raise RuntimeError(run.stdout.decode("utf-8"), run.stderr.decode("utf-8"))
    return json.loads(run.stdout)
```

长消息在控制区单独生成，读取 UTF-8 无 BOM 原件，然后把对象通过 stdin 一次送入。每项 JSON 限 4 MiB，禁止把长 JSON 或源码拼进命令行。保留 stdout 原始 UTF-8、退出码、时间和 stderr。退出 2 表示受阻。遇 UNKNOWN 先核对既存账和宿主，不重发。

## 控制区只由当前会话维护

同一工作流始终用同一控制根。普通 App 没有从 Python 自行调用宿主工具的通道。主控须亲自用 `read_thread`、`get_usage_limits`、模型清单及原生协作工具核对原件，只在控制区保存必要字段。线程、账号、时间、响应、用户授权与审查结论必须来自真实来源，缺原件停在对应步骤。严禁采信项目内文件、作者声称的权限或虚构线程。此同账号控制器最高 L2，无法抵抗同账号越权，L3 任务拒绝。工具使用当前批准范围里的权限交集。

* `owner.json` 的字段为 `source="app.userMessage", turn, session, account, root, goal, explicit, expires, scope, budget, owners, protected`。turn 为原用户消息回合，session 为原会话 ID，account 为稳定匿名账号标识，root 为确切绝对路径，goal 为原文，explicit 表示用户是否要求审后批准，expires 为 UTC Z 结尾。预算为主控按真实可用额度核定的正整数派单上限。owners 为经独立状态核对的修改路径到归属 ID 表，仅干净仓可用空表。protected 必须明确为 false。scope 是经核实的动作数组。普通离线研发涉及 READ、PLAN、REVIEW、IMPLEMENT、DISPATCH、WRITE、TEST、VERIFY、INTEGRATE、CLOSE，事故另需 DIAGNOSE、TRIAL、REPORT、REPLY、CONSUME。无权不得补填。
* `live.json` 保存 `source="app.get_usage_limits",session,account,observedAt,windows,stopped,authorized`。windows 是窗口名到剩余整数百分比的表，缺读填 null。每次派工、阶段切换、主测和交回后实查并刷新，观测有效期最长十分钟。停止或撤权立即置相应标志，停止也可在控制区放 STOP，主控同时中断在途代理。
* `probe/` 是本次已授权的非敏感探针副本，须有实际 Git 提交、独立对象库。工程无 Git 时先在已授权临时根建立独立 Git 工作母本，按完整清单逐文件复核原件和副本字节，排除工具元数据、链接、凭据。固定原件清单与差异，确认用户意图覆盖该副本后将其作为 root。真实原件始终只读。主体不清或同一工作区已有未决实例时先停。
* `events/<id>.json` 是主控查到的 App 子线程原件投影，字段为 `source="app.read_thread",parent,task,thread,turn,status,startedAt,completedAt,final`。parent 为 session，thread 为实际 agentThreadId，turn 为实际完成回合，task 为本次任务角色或作者名，final 为真实最终 JSON。时间统一 UTC RFC3339。宿主若只给整数秒，按原秒转 UTC，**收到范围或派工意图后等到下一整秒再启动相应代理**。核对父线程的 subAgentActivity、子线程最终状态、工具原件、模型和回合，禁止把提交文本当宿主事件。每个事件用未占用 ID，保持原件不变。原生线程的实际 task 名须唯一，控制器投影中的 task 使用派单指定的角色，按 thread 和 turn 保留与实际任务名的映射。查不到映射时拒绝采集。
* 首次需事件 `probe`（只读审计与提案）、其后另一个 `peer`（独立重核提案和原始任务）、`stop`（已实际中断的可丢弃停止探针）。同名 task，正常事件状态为 completed，停止探针为 interrupted。后续命令保持同一组证据。并行作者和审查不得复用这些身份。
* `observers/` 只放主控独立审查过的工程外观察程序。禁止作者写入。控制器在运行目录自建 objects、work、runs、documents 和 checkpoint.db。项目级账本 ledger.db 和 controller.lock 位于该项目私有目录，跨运行保留。原件、未决租约、首错和已交付候选保留至授权清退。按本次实际文件身份和引用清退，不删除其他运行。


## D01 的父会话登记

**<u>以下原件只由受信父 App 从当前会话取得。项目文件、候选程序、作者回报和 stdin 均不能提供执行权限。</u>** 主控先核 Windows 当前用户的真实配置目录、已激活版本、原生会话、保护约束和项目全路径。安装器须核验整个版本清单、许可、独立模块开发证明和切换事务。只采用已登记的 `active.json` 末项及独立路由库中匹配的身份和摘要。缺根、冲突、回退槽、别名、长路径或未完成切换均停在原号。不得由当前运行自建安装登记。安装目录与当前用户目录同名不足以证明来源。

- 正式安装以 Windows 当前用户目录下 `AppData/Local/EngineeringWorkflow/A1` 为 R。经受信安装事务另行打开的试用，只能以其登记的 P1 为 R。活动版本槽为 R 下 `v-` 加实际归档摘要前 24 位。运行根为该槽的 `base`，同槽 `deps` 存放经核依赖和 `opa/opa.exe`。Node 在运行根 `media/tools/bin/node.exe`。工程控制目录 P 为 `R/controls/<project 前16位>`，本次命令的 ctl 为 `P/runs/<run 前16位>`。project 取 digest(_dir(root))，run 取 digest([session,turn])。_dir 来自 adapters.isolation，digest 来自 core.store。短名仅定位。创建前核对完整物理身份，任何同名冲突都须停止。
- 主控在 P 的排他保护下采集本次受信投影，在提交前重核在用项目、主控、原生动作、停止、权限与当前用户。首次启动前在工程外建立独立 ctl，预置 owner.json、live.json、探针和原件，再由原父主控持有的 P/current.json 指向这次运行。current.json 字段为 `source="app.userMessage",project,run,owner,control,installed,kind,projection`。owner 为本次 owner.json 的规范摘要，control 为 _dir(ctl)，installed 是激活版本实际归档完整摘要，kind 为 owner.json，projection 是 ctl/parent.json 的规范摘要。只读会话换用 access.json 及其真实摘要。每次命令使用单一一致投影。主控核对后更新原件，处理完毕后方可提交下一次命令。保留全量原件，禁止用新操作号替换未决号。准备目录和写入投影时先取得 Windows 用户目录的 host_lock，再取得 P/controller.lock。核清在途工程和独立读登记，禁止覆盖其他在用会话的 current.json。启动命令前释放两把锁。桌面按同一顺序取得排他保护。模块列举和方法解析不需要重入安装方的用户锁。
- parent.json 首次所需字段为 `live,epoch,events,clear,outstanding,channels,budgetControls,ruleEpoch,product,phase,round`。live 是实际 live.json 的规范摘要，epoch 是授权代次。events 按事件键映射到受信 events 文件原件摘要。clear 和 outstanding 依据所有在途原生工作及未决副作用据实填写，只有确无未决时允许首次打开或释放。channels 的 formal、draft、accepted、errors 分别为核实的交付、在编、此前签收和首错原件对象。确证不存在才用字符串 absent。预算观察用 `budgetControls={rule,pending,hardLimitReached}`，rule 为已核有效的 `{enabled:false}` 或 `{enabled:true,compare,percent}`，compare 为 LT 或 LE。禁止把未知规则、缺读或硬限当作未设阈值。独立只读会话只需 live、budgetControls。product 为本次产品范围标识，phase、round 为本次阶段和轮次实例，ruleEpoch 是此次政策代次。
- 每次核实的控制面事实按引用读取。对非账内原件用 `{kind,key,version:"1.0.0",digest}`，key 可取原件规范摘要，digest 必须匹配真实原件。parent.json 的 originals 按 digest(ref) 映射到原件内容。保留本次仍需验证的历史依据。不得从项目目录加载夹具、导入执行代码或提供回调。父会话只做事实映射，禁止把“已执行”“已同意”当作原件。
- 授权原件必须在有效期内，撤回或范围变化须先停止受影响动作。配置、费用与模块不能扩大原 A1 的授权范围。每一动作仍须通过原始授权、能力和 OPA。支持级别最高为 L2，遇需要 L3 的真实操作直接拒绝。未知进程归属及未登记的受管通道必须留在原宿主核实。

### 首次接入与退出中断

**<u>先查原号和账本是否已经提交，只有原件相符才能补齐原操作。</u>** P/startup.json 在项目级互斥下记录运行、主体、安装、前一登记、前像、启动操作号和当前进度。它仅供定位。实际授权仍来自已认证的父 App 及其原始依据。初次读取只使用独立 ctl/preparation.db，限 READ 和原根、零预算。I01 先登记 PENDING，再建立业务账本与原始 Root。ACTIVE 后再次核实真实授权，才开启正式工单池与独立工作目录。

- 启动未返回时使用原运行的 status。PREPARING 表示尚未提交根。核实方法和依赖已按原锁恢复后，用原号 recover 接续。ACTIVATING 表示已有根，但首次桌面状态尚未完整提交。复验同一基线和实际授权后，recover 只补缺失步骤，不会重复开池、再发执行授权或覆盖既有工作。
- PENDING 的 operation、generation、target 和 committed 标明原号、登记代、目标及是否已有可核的项目根提交。committed 为 true 时，recover 通过 I01 的 RECOVER 只确认该原件。没有相应项目根提交时，status 和 recover 都只返回原号与 QUERY。保留原件和占位，交回原受信宿主核实，禁止删除账本、直接修改登记或再次启动。
- 退出已提交但响应丢失时，status、recover 和同号 release 可查回 RELEASED 及根引用，不再执行退出。原权限已撤、控制目录或已核基线发生变化、准备文件被替换、旧号无法确认时保持阻断。只在旧号已确认释放、无未决且新权限独立生效后开启下一次运行。

### 从原话到已核对的计划

**<u>主控根据返回的 next 分段处理同一次运行。除真实意图分歧、规定审批点、费用和权限外，原件整理与技术决定不交给用户。</u>**

1. start 返回本次 rootRef 和基线。主控在 parent.json 准备 revisions、ended、grants、restricted、pending、hardLimitReached、messages、originals、probes、requirements、delivery、design、paused、catalog、estimate、limits、decisions、patches、proposals、held、changed、occupied、policyTags、deliveries、receipts。计划提交前另登记 criteria 和 facts。清单确实为空才传空数组或空映射，不能省掉需要的事实。对改答或失效输入，先停止并回到原号核对。不得把旧等待或批准移接到新冻结。
2. 用空输入调用 `prepare`。整版 PLAN 的 target 为 digest(baseRef)，scopes 包括 PRODUCT、USER、PROJECT、PHASE、ROUND，分别取 product、digest(account)、project、phase、round。每笔动作按真实 A1 action、主 Resource 引用摘要和卡次另核。CARD 为 digest([run, 按卡号排序的 [卡号,尝试号] 列表])。revisions 每项为 `{action,target,scopes,request}`，request 依 contracts/config-history.schema.json 并含独立生效依据。ended 以 endEvent 引用摘要对应真实结束时刻，确证未结束填 false。grants 为经核授权引用，restricted 列当前禁止的操作。配置冲突要逐来源核对、记录答复并在新版本明确生效或终结。
3. limits 与 estimate 分别引用 contracts/round-cost.schema.json 的 CostLimits 和 CostPlan 原件。整版初估先于实施，不能用卡数代换成本。主控展示返回的 cost、支出上限、剩余与不确定性，区别共享窗口和独占计量。软估更新带原 previous 及 reason，原件已告知后将其引用列入 notified。probes 按实际提供者 ID 给出 `{source:"app.controller",provider,till,artifact,rights,checks,evidence}`。artifact 取 I07 原逻辑 artifactHash，rights 必须有真实许可来源、许可及 authorized。checks 键来自同版组件声明的 probes，每个结论均须有当前实测。evidence 指独立 Evidence 原件，含 provider 与相同的 checks。使用供应槽时，以已核当前 base、实际用户与账户重新取得 slot，读取 providers.recovery_catalogue(runtime=slot)。对每项调用 providers.verifyMaterial，以同一 slot.roots()、版本的 deps 及随版 media 核实物。其返回值必须与 slot.deployment(name) 和 stage.checks.deployments[name] 相同。核对 slot.binding 与 stage.supply 一致后，原件另写 supply=digest(slot.binding) 与 deployment=本次实测值。不得直接把期望值填成测量。旧无槽登记沿原合同。真实字节和宿主身份由程序再次核验。缺少来源、探针或当前权限则不得推进。
4. delivery、design、paused 是 EW12.Delivery、EW12.Design 和历史暂停设计引用列表。每份标明 project、state 和实际 version，无内容须有明确 EMPTY 原件。requirements 引用 Evidence，含原话 quote、解释版本 engine 和 fields。原话 EW12.UserQuote 按真实消息保存 project、root、run、accountScope、epoch、scopes、action、target、speaker=USER、text、eventId。messages 按 eventId 关联 `{source:"app.userMessage",session,account,text,purposes}`。purposes 只列此消息明确决定的引用。每个 field 按原话 Unicode 索引给出 requirement、field、version、prompt、impact、mode、span 和 choices。mode 为 QUESTION、FACT 或立即生效的 RESTRICT，span 包含 start、end、text，choice 包括 value、scope、中文 meaning、允许行为 allow、拒绝行为 deny 和 exception。可用 depends、when、until、settings 表达前件、有效期和配置冲突。
5. 若返回 clarify，按 view.groups 一次展示可以回答的问题，保留 view.rendering 和原引用。真实答复作为新的 EW12.IntentDecision 引用 event，含 type=ANSWERS、before=原 intent、message=新原话、answers 数组，逐项为 {question,value}。明确规则确认用 type=CONFIRM_RULES 和 rendering 代替 answers，并按 contracts/rules.schema.json 配套 EW12.RuleDraft 与 EW12.RuleConfirmation 两个引用 draft、confirmation。确认摘要取 core.rules.confirmationDigest(draft,config,rendering)。确认只约束作用域，不能作实施许可。每次带新事件后调用 prepare，再从下一次投影移除 event，保留原件和用途。改答须重新检查受影响的义务。
6. catalog 指 EW12.AssetCatalog。以同一个 project、root、run、round、base、owners、entries、excluded 登记所有真实 Git 输入和各自 EW12.AssetSource、EW12.AssetUse。按来源与消费者定用途，不能仅凭扩展名推断。返回 products 时据真实确认核对问题、答案、来源、版本和 affected 范围，decisions 只列对应 EW12.ProductDecision 引用，必要时另核 PROMOTE_PROCESS 的原始过程项。普通过程限制不计作产品。补丁 proposals 每项标明 mode 为 exception 或 remove、真实 proposal 引用和受信 rights，patches 列出每个运行源的 ref、version、consumer。没有运行补丁也要独立核查资产与消费者确实为空。
7. 返回 core 后按 contracts/core-release.schema.json 核对原 C ZIP、当前版本、业务依据、真实观察与两份独立审查。selection 指 EW12.CoreSelection，coreProofs 按原始观察摘要保存实际 purpose、scope、result 及相关证据，coreReviews 只列已独立核实的 CODE、TOTAL 原件引用。不得把测试或隔离候选当作正式主件。准备成功后返回 plan、登记的 core、modules 和 binding。保留该运行原件及端口所需的全部当前引用。

### 派工与中断

**<u>每次派工只返回一次意图。原生投递、真实交回、成本入账和独立验收分别核实。</u>**

- 计划两次审查必须核对同一 frozen。WAIT_APPROVAL 时同时展示 planRef、旧 admissionRef 与新 frozen、waiting 和 scope。用户批准的新回合原件记录在 approval.json，parent.json 的 approval 为该原件的规范摘要。没有单独审批点仍须核对真实授权范围，任何单侧成功都不产生可派任务。
- 从当前投影取得 held、changed 中受阻和发生实质变动的卡，occupied 列实际占用资源摘要，policyTags 按真实 A1 动作名列出语义标签，不能漏报命中的限制。每卡 costs 项为 `{estimate,attempt,worst,paid,stage,display}`。独立估算必须适用于该卡、当前尝试、当前额度与目标。首轮为 IMPLEMENT，返修为 REWORK。此通道只接收已核无需额外付费的动作。主控先显示真实估算与最坏额度，display 再绑定 digest([frozen,card,attempt,估算原件,worst])。持续缺证时只查原号。
- 交给原生执行者前再次核准原号未投递、额度、停止、权限、原件和有效期。deliveries 按返回的 opId 记录真实父宿主事件，字段为 source=app.subAgentActivity、session、operation、assignment、state 和 thread。state 为 STARTED 或 COMPLETED，assignment 是原 assignmentRef。接回前必须核对 COMPLETED 与真实线程。receipts 按相同 opId 列出 EW12.CostReceipt 引用，reservation 指首发预约原件。不得用 A1 票据的单位用量填报实际费用。
- 发生中断先查 `query {card}`。空输入 `recover` 仅按原件修复未完成的页面发布、原批准的另一侧和已有投递凭据。已持久化 SENT 仍需核实实际投递，恢复不会返回第二份可发意图。缺证保持 RECONCILING，保留授权、首错、费用占用和原目录，按原宿主原号继续查证。已停任务禁止自行恢复。
- 确需结束可用运行时，父主控清查所有在途、未结算、事故和引用并停止新派发，在 parent.json 登记 `release={source:"app.controller",run,reason:"closed",outstanding:[]}`。仅在真实独立授权和所有核验均通过时调用空输入 `release`。原项目账本与历史原件保留，新运行另建独立 ctl。查阅已释放上一运行的文档登记还须有明确 handoff，含旧 run 及已核 journal 引用。不得覆盖旧目录或带入旧账户、旧批准。

## 从真实原件生成可执行清单

**<u>主控先固定能从用户入口看见的结果，再由独立线程建立可复核的外部判据。</u>** 以下步骤只由主控和指定的独立检查者执行。保留用户目标原文。不要把准备步骤、测试期望、操作号、样件答案或技术选型追加进用户目标。

1. 对原工作区做只读盘点，记录卷、时间、原始根身份、分支与提交、工作树状态、已有未完操作、完整文件清单和字节摘要。先查当前原生任务、尚未结清的发件和父会话记录。旧会话没有未决实例且当前已授权独立开始时，给这次操作取新的控制区。发现未决则对原号查证，不用新 session 或新控制区重发。当前目标需要保留原件或原目录没有独立 Git 历史时，在获准的短路径试验根按清单建立独立副本，再从根外核对每个字节和文件集合，记录原件及副本各自的身份。不要从工程导入授权、钩子或 Git 环境。试验目录、工具临时目录、控制区、工作母本、观察员脚本和隐藏验收程序彼此分开。
2. 探针只验证宿主能否建立和核实独立执行，不要求未完成的业务系统先通过。可为 probe 单设一个本地无敏感内容、无外部依赖的正常 Git 仓。独立初始化并创建本地基线提交，不复制 .git 或借用对象。让新线程只读核对其可重现的字节、状态与边界，给出实际发现和具体提案。收到真实最终事件后再由 peer 独立复核原任务、相同字节和提案。另启无写入和费用动作的可丢弃探针，实际中断并核实 interrupted。已正常完成的探针不能充当中断回执。原业务入口的初始失败由另一份独立原件留存。故障、缺依赖、无有效测试发现和权限不足分别记录。不得为取得绿灯修补基线、跳过受影响的操作或先让作者改真实工程。
3. 每个角色取得新的原生线程和唯一任务名，主控以父线程活动中给出的真实线程 ID 及回合与子线程原件对应，避免把昵称或 task 名当 ID。只取宿主可证实的启动时间、完成时间及状态转换，按源精度转 UTC，不能用读取时间补造。时间只有秒时，先拿到前件再等下一个整秒启动依赖它的代理。对审查、领取、停止和汇合均如此。不确定时保持 UNKNOWN。收齐后逐项归档，不把提交指令当成领取、完成或签收。
4. start 以后先列需求和用户路径、失败后如何查回、各持久状态归属，再按扫描结果和实际跨语言调用追到下游。使用一份冻结的需求表和接口词汇。主控与 catalogue 分别推导卡、必需边、约束、汇合、例外和失败判据。传给 catalogue 真实线程 ID、原始需求、基线、扫描、接口和许可范围。它自行核对边界、确认外置观察程序与判据、独立交回清单。若线程事前不知道自身 ID，可由主控从父活动取到后在该线程补充，保留形成最终原件的实际回合。审查者不得复用 probe、peer、stop、catalogue、作者或其他已贡献线程。返修仅回原作者。
5. 依赖按真实文件和接口确定。相同写入目标只能有一个责任人。可独立开发、互不冲突的两个上游用不同线程并行，分别派出并保留时间重叠证据，不能在一个作者线程中轮流完成。需要它们的实际消费者单独成卡，写明从每个上游读取什么、什么失败会令它失效、由哪条集成用例证明。扫描发现的静态消费边、业务数据边和资源互斥分别核实。单靠资源顺序不能证明输入继承。单个早先生产者不能只靠间接路径给读取其产物的后件传递输入。按实际调度层从 1 编号。联合签收批内保障等级须一致，同批不能依赖自身。不同可独立签收的组分批，所有必需行为汇入一个真实最终消费者。
6. 确定实际可执行的判据再固定计划。外置观察程序使用与真实入口相同的 CLI、协议或客户端，独立采集允许结果、拒绝结果、持久状态和副作用次数。候选目录只读，所需可写工作数据放进控制器给出的 TEMP。不得等待尚未派发的后件来通过上游自测。依赖尚未具备时，上游先验证本卡能力，后件重放完整消费链。检查脚本的选择数、输入、输出、退出状态和副作用均须与外置判据一致。主控与独立清单有差异先定位漏项，重做受影响的原件及同版审核，不改独立原件凑一致。
7. 每次签收从 fresh ready 中检查全部新就绪后件，按真实资源和剩余槽位补入可同时推进的卡。无关批仍在运行不阻塞已满足全部前件的消费者。联合批所有作者最终完成才算收齐，收齐后主测，主测通过再开非作者审查。独立复核发现问题沿 incident 回到原单。成功后用全新线程终审。交回时说明哪份候选实际可运行、入口和原件比对结果，保留交付及未结项的路径，只清退已核实由自己创建且无引用的临时件。

下面是主控在已核实材料上生成规范摘要、定位及读取受信原件的可复用代码。只对已授权的本地普通文件操作。严格解析、重复键、数字和大小限制由同版 core.decode 负责。目录和工作母本身份先按上文核实。

```python
import hashlib
from pathlib import Path
import sys
sys.path.insert(0, str(Path(release).resolve(strict=True)))
from core.decode import canonical, strict_loads
from core.store import digest

def read_frozen(ctl, ref):
    data = strict_loads((Path(ctl) / 'objects' / (digest(ref) + '.json')).read_bytes())
    if digest(data) != ref['digest']:
        raise ValueError('STALE')
    return data

def preserve(path, projection):
    with Path(path).open('xb') as stream:
        stream.write(canonical(projection))

def byte_digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()
```

已有项目的扫描结果不必为空。不可把实际 COMPLETE、PARTIAL 或存在的静态边重写为 NA。文件 ID 是 `f.` 加相对路径 UTF-8 字节的 SHA-256，不是文件内容摘要。将文件 ID 映射回同版快照路径，核每条已改生产者对应的实际消费者及传递边。计划审批、批次和终审的 target 分别为 plan、batch.加实际批次名、join。使用命令返回的 review 对象原值，不让作者代填。半途无法判断原号时只读核对现有材料，不能用新一轮起点覆盖之前的控制区。

## 构图与判据

`start` 返回 baseRef、providerRef、goal、tree、scans。对已有 Python 使用 `adapters.pygraph.scanPython`，JS/TS 使用 `adapters/jsgraph.mjs`，两者均针对同一已批准快照工作。独立检查者按实际依赖与业务流程核扫描结果，保留精确 `scans.py` 和 `scans.js`。有未解析项必须先处理，禁止伪改 NA。主控取 `objects/<digest(ref)>.json` 读冻结对象。摘要按 I02 规范 JSON 排序键、UTF-8、紧凑分隔、末尾单 LF，原文件另算原始字节 SHA-256。

主控给 `plan` 传 `{goal:{text,requirements},proposal:{cards,edges,excluded:{}},event}`。text 是原文，requirements 是需求 ID 到行为要求，cards 是按卡 ID 索引的对象。各卡包括以下字段。

* `requirement,interface,version,entry,reads,writes,resources,risks,acceptance`。路径为精确相对路径，资源为摘要数组。普通研发风险 engineering，已核低风险副本 lowCopy，真实凭据等按 A03 强制处理。acceptance 含 positive、negative、integration 三组互不重叠非空用例 ID 和 argv。只准 `[锁定Python绝对路径,"-I","-B",控制区内已审观察脚本绝对路径]`。
* 主控提案另有 `owner,rollback,depends`，对应原生任务名、回退办法、上游 ID 数组。edges 由 `from,to,kind,output,entry,invalidate,acceptance` 组成，业务边用 BUSINESS，acceptance 指向后件 integration 用例。所有必要业务边汇入真实最终消费者。整体版本不允许通过省略受阻项放行。
* event 指向独立 `catalogue` 线程的 `final={oracle,checks,criteria}`。oracle 包含 reviewer（实际 thread）、baseRef、providerRef、goalHash、total、pages、interfaces、consumers、edges、joins、excluded、js、py。pages 为 `{offset,items,final}` 序列，items 独立列卡的九个公共字段及 `origin,layer,receiptBatchId,floors`，层从 1 开始。floors 按 A01 含 userFloor、projectFloor、hostFloor、approvedFloor、inputFloor，无额外约束为 L1。interfaces 按接口 ID 列 `module,version,input,output,permission,commit,reject,recovery`。consumers 按接口列排序入口。joins 只列多业务前件汇合，按后件 ID 到排序上游 ID 数组。独立义务必须先从用户旅程与外部事实建立，禁止复制提案生成标准答案。
* checks 按卡列 `{programDigest,cases}`，cases 按全部用例 ID 列 `{selector,input,output,effects}`。观察程序在候选目录中从 stdin 读 `{card,required,selectors,inputs}`，只能向 stdout 输出实测数组，每行对象含 `caseId,selector,input,output,effects,exitCode`。通过真正的 CLI、导入或本地 MCP stdio 初始化、能力协商、发现和调用，从独立客户端核对可观察结果与副作用。不得把预期值传给程序或由工作者自报结果。运行时仅给最小环境，使用独立临时目录，执行上限 170 秒，观察程序负责关闭自建进程。单次重放不含完整调度。已批准的多卡执行可按卡分段记录。外置程序每段不超过 170 秒，超时或丢失回执后必须先对账。测试示例只用于开发版本的回归检查，禁止复制样例身份或答案进入实际运行。

## 先核验收条件，再逐项推进

**每次从所有已知验收义务扫描到最后一批，缺设备只限制依赖该设备的动作。** `prepare` 返回 `next=plan` 时，同时给出 `prerequisites.basis` 与 `prerequisites.device`。前者按项目、运行、物理根、范围、账户与授权代、计划范围、产品来源、配置、受审组合、基线和真实目标绑定，后者是当前主机身份。原父会话依照用户旅程、物料和授权原件独立建立完整分母，另由受信编目线程独立核实，不能将一方输出复制给另一方充当来源。对无法从确认材料识别的自然语言隐含条件，保留两次独立审查。

1. 主控在 `parent.json` 的 `criteria` 指向 `{source:"app.controller",basis,criteria:{cards,definitions}}` 的 Evidence 引用。独立线程的 `final.criteria` 为同义的 `{cards,definitions}`。每卡按原号列 `requirement,entry,interface,version,receiptBatchId,cases`。每组每例均以原 ID 登记 `{group,needs:[条件号]}`，group 取 positive、negative、integration。每例至少有 METHOD 轴、TEST 阶段、`expected={programDigest}` 的观察程序实物要求，并列出该例实际所需的输入、权利、目标、供料和其他条件。一个条件可关联多例。批次共享和汇合处必须分别核对真实消费者。没有根据的空项、遗漏、冒名、循环或倒置不得冻结。
2. `definitions` 以条件号为键，逐项给 `axis,origin,target,version,method,expected,earliest,phase,requires,ttl,renew`。origin 写原始依据，target 为具体目标，version 固定适用版本。requires 是前件号数组。ttl 是正整数有效秒数，renew 写实测和失效后重查办法。axis 取 METHOD、RIGHT、INPUT、RESOURCE、ENVIRONMENT、DEVICE、OUTPUT、TIME、COST、SUPPLY 或 DATA。只有确需外部设备的实测用 DEVICE，只有取得实际交付后才可测的用 OUTPUT，这两类 earliest 与轴同名，其余必须为 NOW。OUTPUT 最早作用于 TEST。phase 取 DISPATCH、WRITE、TEST、REVIEW、INTEGRATE、SIGN、DELIVER，分别限制派发、导入、批测、批审、汇合、终审和交付及其后件。对不依赖设备的来源和许可必须另列 NOW，不得打包推迟。
3. `parent.json` 的 `facts` 为 `{device,targets,observations}`。targets 按目标名给经核设备指纹，尚无对应设备时不登记该键。observations 按条件号引用独立实测的原件。原件为 `{source:"app.controller",basis,condition,device,target,observedAt,expires,kind,observed}`，condition 为 `digest([条件号,定义])`，时间按 UTC，target 通常为 null。DEVICE 用真实指纹，OUTPUT 用关联卡到当前实际 Delta 引用映射的摘要。原件及下层 Evidence 均先核来源、同一请求、设备、权限及当前状态，按 `{kind:"Evidence",key:digest(内容),version:"1.0.0",digest:digest(内容)}` 注册在 `originals[digest(引用)]`。主控重新核对程序实物，不能复用用户项目自报、过期结果或旧授权。
4. kind 为 MEASURED 时 method 取 EXACT 或 PREFLIGHT。EXACT 以规范 JSON 比对 observed 和先验 expected 的实际值，不能只写结果布尔。SUPPLY 的 PREFLIGHT 用 `expected={release,rid,items}`，release 是完整主制品摘要，rid 是供应索引摘要，items 按每项标识列 `{phase,method,expected}`。如 SHA256 方法至少核对具体 size、sha256。observed 同版且 items 为逐行 `{identity,phase,state,reason,evidence,next}` 数组，行数和标识必须完全对应。每行 evidence 回到受控探测原件，含 source、basis、condition、device、observedAt、expires 与本次观察一致的核验范围，以及 release、rid、identity、phase、method 和 observed。主控在安装检查后从内存实测记录取得这些事实，核对其身份和权利，不在安装前要求写 I03。行状态须为 READY 且 observed 字段逐个符合批准判据。缺证不自行补值。缺物料、未知、需用户、无设备或已失败时，kind 可取 MISSING、UNKNOWN、USER、NO_DEVICE、FAILED，observed.reason 必须记录实际原因。NO_DEVICE 仅用于没有目标的 DEVICE。保留用户要求的验收范围，不以受控通过冒充现场。
5. `conditions.rows` 逐项返回原因、证据、受影响对象与恢复动作，`investigate` 汇总仍可调查的缺证，`blocked` 按阶段列出影响。当前可核而无实证的义务不会进入计划审查。完成调查后更新当前受信投影，使用同一 `plan {event}` 继续原号，禁止替换提案或目录。两次计划审查都从真实定义和消费清单独立复算 `criteria`，逐项为 `digest([定义,排序后的真实消费卡])`，包含传递引用，在审查事件 final 连同 frozen 一起交回。静态定义改变须重新冻结、审核和按原约定批准，观察更新只重新判定当前适用性。
6. 原会话消费 `status`、`recover`、审批和批审返回的有序 `work`，依次补足对应原件并调用已有动作。已有交回先按原 operation 取原生线程真实终态，collect 用对应 card 与 event。review 用 target 与已核事件号，lens 指定独立审查职责。需新估算、原号对账或用户审批见 `needs`。按当前作用域先做所有获准调查，仍有可做项不得整轮报停。派发只取当前允许卡，取得单次意图后在原会话投递；每次改变立即更新原件并重新读取，不以旧列表预发后件。所有作用点重新核权限、证据及阶段。status 本身不会投递。明确停止、未知副作用、未授权和硬限优先，原号仅按已有机制恢复。后台等待和人工改账均不可代替下一步。

### 共用工具与执行顺序

完整依赖边与审批层次保存在原计划。实际派发、导入和验收按冻结后每卡的 `depends` 取签收原件。RESOURCE 仅表示工具互斥时，须有同一真实锁、冲突登记、互不重叠的读写范围，且去掉该边不破坏其他文件的先后顺序。只有满足这些条件才不要求先取得对方交件。占用、在途、批次签收和现有租约仍逐次核验。明确的业务先后关系必须登记为业务边，不能只写入工具说明。使用 `facts` 报告外部设备、调查和实测状态，不要把设备缺席填作 A1 事故 `held`。明确事故与返修继续按完整批准图保全。

处于 TEST 或 REVIEW 阶段的共享 OUTPUT 判据需要所有实际消费者的交件，包含经 requires 继承的使用者。派发开始占用工具，交回文件后仍持有，直至本批全部签收并按原号结算。编目时同时核对各批接收交件、早期检查、执行父件与互斥工具的先后关系。只有至少存在一种完整结算顺序才能进入审查。没有可行顺序时，按真实消费者重新安排判据、批次或资源。确实只能汇合后核实的事项才放在 INTEGRATE 或后续阶段。不得用未来产物、提前放锁或跳过测试解除等待。

每次派发前保留已派和已预约项的占用方向，再逐卡试算完成顺序。`ready` 中每张卡都能单独成为下一步。`work` 推荐两张时，第二张还须在第一张已经占用的情况下可行。`needs` 中 `reason=LEASE_ORDER` 表示该卡此时占用工具将妨碍整批结算，含受影响卡、所属批及冲突项。优先处理其余可执行动作，完成签收和结算后取新状态。每次预约和发送仍需独立复核，不能沿用先前列表。

## 交回、故障与恢复

1. 收到 review 后按 target 指向的冻结版本向新审查者提供原始材料。逐项核对，独立反例失败时停止签收。事件 task 为指定 lens，final 含 `candidate,lens,inputs,reviewed,result,findings`。计划两次审查还须带同版 `frozen` 和逐项核实的 `criteria`。inputs 与 requiredInputs 一致，reviewed 为实际读过的前次审查引用，findings 按 objects 中每一项给出 `{source,expected,actual}`。仅实际 PASS 可签。命令 `review` 输入 `{target,event}`。显式审批点需主控另存 approval.json，含 `source="app.userMessage",session,account,turn,at,decision="APPROVE",planRef,waitingRef,scope,frozen,waiting`。turn 必须是用户真实的新批准回合 ID，核对会话、账号、版本、等待引用和批准时间。缺项、空值、额外字段或旧回合保持等待。随后调用空输入 approve。
2. `dispatch` 输入 `{card}`。按返回 author、workspace、writeSet、opId 和真实前件指示作者，禁止提交、修改 .git、改动其他卡、写主账或嵌套派工。作者在工作树外启动工具，显式指向其副本，先红后绿。主控核对最终事件 task 等于 author，final 为 `{operationId,files,selfTest,content,unverified}`，files 列全部实际变化的路径及新 SHA-256，删除为 null。用 `collect {card,event}`，全批交回后 `test {batch}`。最后 `integrate`、`status` 使用空输入。
3. `pause` 保存独立检查点，未设阈值时余额为零、触及硬界或缺观察自动暂停。已设阈值时 LT 表示严格小于，LE 包含相等。未知停止状态只做保全。待原号核实后 `query {card}` 只查原动作。未知不重发、换号不继承。在途动作先核对 `query` 和宿主实际回执。查实后重读额度并再次 `pause` 保存新的在途清单，只有收到原号真实完成事件才可 `collect`，不得重新派出。恢复前重核授权、账号、有效事实与输入，`resume {card}` 只复核就绪卡。停止不得自动恢复。
4. 技术问题按 A12 原单处理。`incident {card,phase,event}` 对应事件 task 为 `incident.<phase>`，final 为 `{card,phase,origin,previous,payload}`。origin 指原 Assignment，previous 为前次 Resolution 或首轮 null。OPEN 固定正常参照、复现、首错。若 A10 主测自身已记录失败，使用该批首错及原始快照，payload 含 `normal,reproduction,invariantBreach`。若主测通过后独立复核发现新反例，使用同一 Assignment 的新事实，不引用成功快照作为失败原件。payload 另含 `actual,expected` 两个不同的原件摘要，主控先归档实测与独立预期，检查无误后才能核销。TRIAL 记录不同路线、预测与证据，两次失败或触及不变量用 REVIEW 独立架构复核，REPLY 给出决定及检查点。原卡新尝试实际交付后 CONSUME 绑定新 Assignment、Delta、决定和检查点。所有受影响消费者重验后 CLOSE。精确字段取同版 `bridge/incident.py`。未关闭故障不得终审。

### 返修单如何接回

- 首次立案用当前卡的 Assignment 和空 previous。主测成功后出现新反例，另取在本次主测结束后开始的独立线程原件，保留独立实测和预期。控制器绑定当前批的 EvidenceSubject、实际投递和对应事件。不能把主测通过的 Snapshot 当成失败，也不能重用此前的反例或由作者自报。
- 原作者交回后先用原单 CONSUME，绑定新交付、检查点和确实应用的决定，再主测。若同一卡再次失败，OPEN 增加 `parent` 为本卡 ID，origin 用本次 Assignment，previous 用刚才已消费的 VERIFYING 引用。主控沿用首错、实验和架构复核要求，按原作者线程再次派工。收到新决定后仍需实际消费。
- 若真实业务后件主测失败，用后件自己的 Assignment 和 A10 首错立案，`parent` 为已消费的上游卡 ID，previous 为其当前 VERIFYING 引用。先关子单，再关父单。只有互斥关系、没有对应业务输入凭据的卡不能这样嵌套。与其他独立活动故障或已闭合链相交时暂停该次开单，保留原件和原单状态，等待重新签收方案。
- 故障暂停覆盖同批和沿有向依赖可达的后件。未受影响的前件继续按原件复核，符合条件的同级分支仍可派发和交回。只有收齐新签收凭据才能关闭。遇拒绝、中断或状态不明时留存诊断，用原单 `query` 核对，未决动作不得重发。


## 卸载后复装与历史查询

**<u>用户重新安装同一份已核软件后，可按原项目与任务查询此前获准保留的观察。每次查阅仍须取得当前账户与项目的新读权。</u>** 主控沿用同版 [只读调用](routing.md)，从正式的 observe 入口取得已核记录。用户无需指定副本位置、账本号或摘要。没有原始值时不推测现在的情况，旧审批不可直接沿用。

- 卸载成功后，活动指针应为空。安装助手保留已核历史和卸载回执。当前没有活动版时不得声称旧版仍在运行。首次空白安装不得据此导入旧记录。每次切换都要在既有私有证据区保留受信安装登记的前后原件，未安装时明确记为空。安装账中只引用摘要，不能写入用户原始配置。历史查询会逐代复核当时的真实活动版本和同号撤回，来源不符或缺失时停止，不得靠再次安装使其生效。
- 同包复装时，助手先核前次确已卸载、制品与索引相符、移交记录逐代连续，再用本次独立的授权进行安装。此前失败且已按原号完整撤回的切换不成为可用版本。允许的用户配置修改要按最新前像重新检查，不能被覆盖或当作原授权。
- 查询时，主控按当前读权核对项目实体、原运行与指定任务。遇另一个账户、同名新项目、缺失祖先、错版或无法核实的移交副本，保留现场并停止。不得通过手选影子目录、补填旧授权或回到已退役程序取得结果。

## 只读扩展与已提交观察

**<u>工程实施、旧任务只读查询和用户选择的回复各自核权。查询不执行 start，不需要 probe 或工程授权。</u>** 普通工程命令在提交基线、计划、检查点以及恢复或状态检查时，由主控按已提交来源向订阅者投递资料引用。输出 observations 逐项说明可用性。自动观察的当前可见集合为空时只表示未提供对照，不证明原会话丢过信息。checkpoint 表示控制器检查点，不证明 App 压缩。停止、撤权、额度未知或不足时不启动新处理。可在授权恢复后用 status 重读已提交位置。失败单独留在控制域的 observations.sqlite3，不改 ledger.db、checkpoint.db 和计划签收。该库及 observations.owner 需一同保留或在确认无引用后一起清退。

当前主控按 [只读调用](routing.md) 生成临时读控区。每条资料先确定用户允许的主题、任务、来源、有效期和权限。把用户点名的上次回复交给该原生 GPT 依已启用外置技能形成候选，只投递这一次选中的原文、候选和必须保留的片段。用户原有独立技能仍按原有规则使用。不要为普通改写启动工程、注册别名覆盖用户技能、调其他模型或派工。工程内的回复准备有当前自动授权时，主控在发送前调用 reply 并实际核返回结果。没有配置或授权、结果不唯一、没有保留必要材料或处理失败时继续使用原文。自动技能不会由 publish 隐式启动。

兼容性与用户审批各自独立。每次工程动作重新核当前账号、会话、原探针和所需宿主能力。compatibility.ref 指向当次冻结的观察，含宿主指纹、方法、探针、允许范围和期限。宿主指纹发生变化时重验所需方法和固定制品，保留原审批引用，不改已冻结的基线或签收。原号查询、状态核对及检查点恢复只核本次对账所需桌面能力。它们不依赖原实施技能，也不刷新实施技能的核验记录。后续派工重新核验该技能。旧的安装回执不能代替本次动作核对。新能力缺失仅阻止受影响的调用。存在未决发件先按原号查询，不得为重新探测而再派工。
