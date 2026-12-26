# 1.2 D01 方法和授权

普通目标与 `$engineering-workflow` 只进入一次 [当前 App 原生流程](WORKFLOW.md)。主控选择方法，用户无需指定版本、文件、账号标识、测试答案或组件。方法本身不授权修改。只读目标不进实施流程。单一方法在原会话直接使用，无需新建工程或启动第二套主控。

## 核实路径

**<u>正式入口只取已激活槽。安装试用通过独立、限时、只对获准样本生效的 P1 片段运行。</u>** 两者都先核实当前可用性和来源。主控确认本次宿主、账号、工程与唯一加载，试用只运行已批准的命令和方法。不得用指定路径、临时环境变量、旧授权或启动第二个控制器补救缺少登记的情况。

从已验证发行根之外使用登记的 flow.cmd。它先复核同版 Node 和独立运行目录的解释器，再以隔离模式启动，不读取开发机环境。参数中含美元符号时使用单引号。

```
<已核版本根>/flow.cmd route --method '$tdd' --method '$ew-tdd'
<已核版本根>/flow.cmd route --method '$ew-architecture' --method '$ew-plan' --method '$ew-review'
```

只读路由用同一份 release.lock.json 核实实际组件、依赖和入口。一次传多个方法时返回按参数顺序排列的 methods。单个方法直接返回 providerRef、provider、route、skill、sha256。带供应槽的原生方法还返回实际 deployment。核对本次部署与登记后，BMAD、Spec Kit、OMX 和 gstack 使用同版 tool.argv，并核对 tool.supply。浏览时分别核对 tool.browse 与 tool.server，另查签名有效的 Edge、独占工作目录和本次浏览许可。只授权本地页时使用隔离的回环拒绝代理，未授权不得接入网络。禁止沿用用户日常浏览配置。必须读取并执行实际 skill 指向的步骤，核对版本和真实行为，分别保留请求、方式、选定版本、授权范围、命令、原件、结果与跳过原因。成功解析不等同于执行过方法。专属入口缺失、哈希漂移、同名冲突或政策拒绝时停在受影响范围，按原锁修复或回退后再验。

|请求|使用方式|
|---|---|
|auto 或 `$engineering-workflow`|以工程总目标在当前会话启动；由主控先审计再分卡。|
|`$ew-audit`|只读查目标、版本、断点与实际消费者。|
|`$ew-architecture`、`$ew-research`|BMAD 的架构或 deep-recon。|
|`$ew-plan`、`$speckit-*`|Spec Kit 计划、任务与追溯。|
|`$superpowers:test-driven-development`、`$superpowers-tdd`、`$ew-tdd`|固定 Superpowers。|
|`$tdd`|固定 OMX。|
|`$ew-debug`、`$ew-verify`|Superpowers 根因调试或完成前验证。|
|`$ew-review`|BMAD 非作者代码复核。|
|`$ew-recover`、`$ew-integrate`|原号对账、按同一冻结计划合入。|
|gstack 专项|在授权范围执行选中入口，保留真实安全钩子。|
|`$team`、`$windows-omx-team`|仅显式、另批且合法附着时在独立 Team 路由执行。当前桌面命令只产生 NATIVE 派工，禁止把同一操作再次送往其他路由。|

两个 TDD 提供者都要在隔离测试副本写出可证伪用例，先运行见预期失败，再最小实现、实跑通过和回归。两条入口分别保留红绿原件。方法组合按上游产物顺序执行，同一工程主控只有一个。不能让任何方法自动发起外部模型、越过授权或注册另一套调度。

## 现有受管通道

只有旧受信宿主已预建并仍持有活动通道时使用原 C 入口，按原版状态、提交及停止契约操作。仅凭项目文件、目录名、复制的授权或自报状态无法认证。普通桌面命令遇到疑似受管通道会停下核实。不得把旧通道状态迁为普通会话许可。

## 只读调用

**<u>主控从已核发行物发现扩展。普通用户只提出请求，所有临时数据、授权核对和调用均由当前主控负责。</u>**

- `<已核版本根>/flow.cmd modules` 在已安装槽返回 EW.Ext/2.0 运行索引，处理器与事件保留 EW.Ext/1.0，包括别名、提供操作、权限、订阅与默认配置。`route --method '$bro' --method '/bro'` 从同一索引定位同一模块，核 AppX 的 skills/list 中唯一启用的用户级名称、原路径、文件头和摘要。外置技能缺失、重复、禁用或字节不符，停止该项。不改用户技能，不宣称有宿主斜杠菜单。
- `observe --method '$bro'`、`observe --method '/bro'` 核对显式要求的改写。`observe --method '$ew-context'` 和 `observe --method '/ew-context'` 只核实当前可见信息。`publish` 投递订阅事件。`reply` 在回复准备阶段只调用已配置且本次获准自动运行的技能。以上均在 flow.cmd 后使用，另带 `--root <已准项目绝对路径> --control <项目外主控私有绝对路径>`，stdin 传 `{"record":"本次原件键"}`。observe 可附 operation，多个操作时必须按索引指明。observe 与 publish 可用 topics 数组进一步收窄。不能用 stdin 传授权、插件路径、任意记录路径或替换原件。
- 返回 status 为 OK 时读取 result 和 evidence。DENY 或 ERROR 表示对应扩展未成功。publish、reply 按 results 中的模块逐项确认。没有适用技能时 reply 的 results 为空。安全回退使用原文。只读操作不签发授权、恢复任务、发消息或更新任何已签收材料。

### 私有读控区

**<u>只认可主控从当前受信会话采集的事实。用户无需编写以下文件。</u>** 主控按 WORKFLOW 的短目录和完整身份核对，在受保护的读控运行目录用 UTF-8 无 BOM 保存 live.json、access.json 和 parent.json。current.json 的 kind 为 access.json，owner 为该文件规范摘要。文件均为普通本地文件，禁止链接。无需写 owner.json、业务账或执行 start。读控区不得位于项目、作者副本或其他不受信目录中。

1. 用本次用户原始授权形成 access.json。字段为 source 固定 app.userMessage，session、account、turn、root、expires 对应当前主体、匿名账号、原回合、项目绝对路径、UTC 到期时间。epoch 为从 0 开始的当前授权代次。scope 含 READ，上下文和历史另需 QUERY。topics 是获准主题数组，限 goal、constraints、decisions、rejected、baseline、pending、interfaces、failures、attempts、approval、checkpoint、tasks。modules 只列获准 ID，各值为 permissions 数组所在的对象，可另有严格布尔 auto。上下文需 context.read、events.read，回复需 reply.read。records 按键列出获准的 task 和原始文件字节 sha256。无任务用 JSON null。账号变化时必须重新绑定、重新核范围及原件、使用新授权代次与事件 ID。停止、撤权、缺期限、过期和低额度均不能读取旧缓存。
2. 主控把选定原件保存为 reads/加键名和 .json，键只用字母、数字、点、下划线或短横线。对象字段为 eventId 等于该键、task 与登记一致、stream、seq、source、type、data。发布按同一流的原始位置从 1 逐一提交，含没有订阅者的位置。重放须保持原件与权限，错误或缺口先核原号。显式 observe 是单独查询。source 可为 manual、simulation、unavailable、controller 或 host，禁止把模拟、人工检查点或未证实的消息标成真实压缩。
3. 手动精简使用 type 为 reply.prepare，data 含 original、candidate 和 required 字符串数组。只处理用户指定回复。当前原生 GPT 依据真实技能给出候选，不能调用其他模型。上下文 data 含 facts 数组与 current 对象。facts 项为 id、topic、value、ref、verified。ref 是可定位的获准原件，verified 只在主控核过原件后为 true。current 仅含实际可观察的 id 到值映射。缺失、冲突、未知与核实分别显示，不把令牌数量当丢失证据。历史审批一律只作待核事实。
4. 真实压缩使用 context.before 或 context.after，另提供 host 原件，含 thread、turn、id、at、item 为 contextCompaction，event 分别为 item/started 或 item/completed。当前事件必须属于当前线程。历史回放另在 records 对应项中登记 history 对象，含 session 为获准原线程、evidence 为 host 对象的 I02 规范摘要。返回 historical 为 true，禁止把历史线程充当当前会话。未获得主控可核的真实通知时按实际选择 manual、simulation 或 unavailable。
5. 查看同一项目的另一已准任务时，只允许当前主控在 records 对应项另登记 archive 对象，含 control 为其控制区绝对路径，owner 为其已核 owner.json 的 I02 规范摘要。task 须是确切卡号。只用当前用户重新授予的 READ 和 QUERY，以只读方式核对该任务对应运行的桌面记录、已签收材料、失败与检查点。旧控制区不恢复、不迁移。权限和源代次重核，未变化的比较使用已核结果。修订输入、更换账号或变更授权时由主控登记新原件。模块只看主题交集，禁止把其他卡、账号或未获准字段放进投影。

### 读取移交的观察结果

**<u>用户说“查上次任务的观察结果”时，由当前父会话核实所指项目、原任务与可见范围，无需用户填写目录或摘要。</u>** 历史观察只能从正式已激活的新槽发起，回退到 1.1 后由已经独立验证的安装助手读取逆迁记录。两者均需本次 READ 和 QUERY 权限、有效账号、未过期的新事件、实际来源、可见主题及 ew.context 的 events.read、context.read 权限。单有安装权限不能查询。

- 现行读协议不变。父会话为此次请求建立新的读控区，使用 observe 和明确的 $ew-context 或 /ew-context。records 的对应项另带 migrated，其 module 为 ew.context，sourceRun 指向已授权的原运行，task 与本次授权指定的原任务一致。任务无卡时用 null。只在已经核实精确原号时再带 operation 或 generation。请求的 data 用空对象，不能传历史值或库路径。migrated 与 history、archive 互斥，不允许通过发布、自动回复或试用查询旧资料。
- 桌面按已提交的安装移交代定位并只读校验旧事件和独立副本。若有多条相符事件，先按用户可辨认的任务和时间澄清。只返回获准主题中的原状态及引用，summary 为本次可见小计。旧审批统一标明 UNKNOWN，当前事实的判断也保持 UNKNOWN。原件缺少值时不能从历史状态推测当前结果。授权变化、错项目、错旧号、缺代、改库或过期时不得回传旧内容。
- 正常 observe、publish、reply 在同一用户锁和项目锁下先核验受信来源、命令、别名、动作、权限、主题和输入类型，再登记原操作。可明确判定的调用前拒绝只留 NOT_STARTED 来源凭据，不调用处理器、不写观察库。此记录仅供维护核清目录，不属于成功读取。已经开始后中断的 OPEN 继续阻断，必须按原号核实。成功后保留可独立核实的关闭记录。只读不建立业务账本、工作目录或工程检查点。权限改动须使用新授权和新运行。未收口或身份不明的记录只能按原号核实和保全，不得删除控制目录或伪造关闭。主控准备下一次读或启动工程之前，核实当前没有冲突操作并保留前次所有原件。维护时将所有读记录与工程清单一同核对。

### 配置与包

**<u>安装版按独立的安装登记核对版本根 modules/index.json、实际成员和运行摘要。缺件或漂移不使用开发目录补齐。</u>** 索引采用 I02 规范字节，摘要是 64 位小写 ASCII，无换行。用户覆盖位于版本根的上两层 extensions.json，独立于发行物。开发运行仅取主控私有目录的同名文件。覆盖是模块 ID 到声明内同类型键的 JSON 对象。例如 `{"local.bro":{"enabled":true,"auto":false}}`。默认不自动改写。只有用户明确授权自动使用时，主控才核对配置中 auto 为 true 且本次 access.json 对同一模块也有 auto 为 true，再以 reply 处理用户已选资料。整数和字符串均不能代替布尔值。启用和授权均不通过发布事件、更改项目内文件或恢复旧会话取得。
