# EW.Ext/1.0 模块接口与 EW.Ext/2.0 运行清单

**<u>在受审源码根的 modules 下增加一个目录即可声明模块。构建器从磁盘生成索引，控制器只执行同一受信发行物中已验过的代码。</u>**

## 开发目录和入口

以 `modules/demo.echo/` 为例。仅允许四个普通文件，全部用 UTF-8，无 BOM。单文件和生成的索引分别不得超过 I02 的 4 MiB。随包的 Python 3.12 处理器不得带编码声明。开发测试用 `python -I -B`，避免产生未登记的缓存。

`module.json` 的最小示例

```json
{
  "id": "demo.echo",
  "version": "1.0.0",
  "api": "EW.Ext/1.0",
  "kind": "tool",
  "name": "Echo",
  "summary": "返回调用者获准提供的文本",
  "provides": ["demo.echo.text"],
  "source": "local",
  "license": "LicenseRef-Local"
}
```

`handler.py`

```python
def run(request):
    if request["operation"] != "demo.echo.text":
        raise ValueError("INCOMPATIBLE")
    return {"text": request["data"]["text"]}
```

`test_module.py`

```python
def test_echo(run):
    request = {"operation": "demo.echo.text", "config": {"enabled": True}, "data": {"text": "ok"}}
    assert run(request) == {"text": "ok"}
```

`README.md` 说明来源、许可、各操作输入输出、权限、事件、错误、示例和停用影响。声明只使用公开的来源和许可标识，不能代替许可审查。外置内容不获得再分发权。

## 声明

- 示例中九个键必填。id 必须与目录名完全相同，由至少两段小写 ASCII 标识组成，点号分隔。每段以字母开头，后续可含数字、下划线或连字符。version 使用 SemVer 2.0.0，支持预发行和构建标识。api 是模块要求的最低已知接口，当前编译器只实现 EW.Ext/1.0。kind 取 tool、observer 或 skill。name、summary、source、license 都是非空字符串。
- provides 是非空的操作名数组，语法同 id，全局每个操作只允许一个提供者。aliases 是额外调用名数组，可用单段名，也可加一个 `$` 或 `/` 前缀。别名不得与其他别名或任何模块 ID 重名。操作由控制器按 capabilities 定位，ID 和别名由 resolve 精确解析。
- requires、optional、conflicts 均为模块 ID 数组，互斥。缺必须模块、已装冲突模块和包含在场可选依赖的环会阻止编译。optional 缺项不能触发隐式安装或代发。所有数组元素唯一，未列出的可选数组默认为空，artifacts 例外。
- entry 固定为 `handler.py:run`，runtime 为 `python`，docs 为 `README.md`，test 为 `test_module.py`，artifacts 为 `["handler.py","README.md","test_module.py"]`。五项可省略。文件摘要由构建器从实际字节生成，无须手填自身摘要。
- permissions 仅允许 `reply.read`、`context.read`、`events.read`。每项是申请，调用前仍要与当次授权和用户指定范围取交集。缺权限不得投递相关数据。事件订阅写入 events，非空时须有 events.read。主题限定为下表中的完整名称。无写库、网络、路径、命令执行、派发、签收和否决端口。
- config 是公开的默认值对象。键为 ASCII 字母开头，后续可含字母、数字、下划线或连字符。值为字符串、布尔或 I02 安全整数。默认含 `enabled: true`，skill 另有 `auto: false`，禁止在声明中自动开启技能。控制器按模块 ID 取独立覆盖，逐键核对已声明及精确类型，拒绝未知键、整数冒充布尔和越权切换。停用后不再调用该模块，缺依赖只影响相关调用。外置技能可声明 `external` 对象，仅有 `name` 和 `sha256`，分别为小写单段标识和 64 位小写十六进制摘要。控制器从获准技能根核对名称、来源、启用状态和字节。模块不能传入路径。
- stateVersion 是正整数，默认 1。控制器只读写模块自己的同版本状态，缺迁移依据时拒绝异版。升级失败保留上版索引、配置和数据，回退只读对应兼容状态，禁止运行中替换代码。接口升级可增加可选字段，旧字段至少跨一个次版本且迁移复验后才可移除。未知主版本、超出当前实现的接口或未知行为字段拒绝。以 `x-` 开头的可选 I02 注释原样保留，不赋予行为、权限或新端口。

| 事件来源 | 可订阅主题 |
|---|---|
| 会话与目标 | session.start、session.resume、goal.add、goal.change、decision.correct、reply.prepare、delivery.final |
| 压缩 | context.before、context.after |
| 授权与计划 | grant.approved、grant.revoked、baseline.created、baseline.changed、plan.frozen、approval.completed、approval.invalidated |
| 任务和结果 | task.created、task.dispatched、task.claimed、task.returned、task.accepted、task.blocked、task.repair、incident.open、incident.closed、integration.completed、candidate.created、test.completed、review.completed |
| 运行环境 | quota.low、account.changed、user.stop |

## 纯计算端口

**<u>run(request) 只消费当前获准的副本，返回公开 I02 对象。控制器独占证据、状态、授权与实际副作用。</u>**

请求恰含 operation、config、data。operation 是已声明的操作名，事件由适配器按模块约定投递给相应操作。config 是核准的合并配置，data 为只读投影对象。不可改写输入，即使要排序也先复制。列表和字典的只读实现可能不同于原生 list 或 dict。使用 `list(values)`、`dict(row)` 取得可修改的局部副本。结果只含公开数据，不含批准、执行指示或敏感原文。控制器在外层生成 module、version、status、result、evidence，单独记录失败类型、来源、耗时与影响。停止、撤权或额度未知时不再投递。

仅支持顶层普通函数和文档字符串。处理器须定义 `def run(request)`，测试文件至少定义一个 `def test_名称(run)`。独立测试把经过核验的 handler.run 传给每个测试。可定义顶层辅助函数，仅普通位置或关键字参数，无默认值、类型注解、装饰器、导入、类、嵌套函数、lambda、生成器函数、上下文管理器或全局状态。允许局部变量、条件、循环、推导式、生成器表达式和按名称调用辅助函数。

可用内建名由 `catalog.SAFE_BUILTINS` 给出

```text
abs all any bool dict enumerate filter int isinstance len list map max min
next range reversed round set sorted str sum tuple zip ValueError TypeError
KeyError IndexError
```

属性仅可用于直接调用以下方法

```text
get items keys values copy append extend update add discard remove pop
setdefault count index sort reverse union intersection difference issubset
startswith endswith strip lstrip rstrip lower upper casefold isdigit isalpha
isalnum isspace split rsplit splitlines join replace find rfind partition
removeprefix removesuffix
```

## 旧版构建、核验与解析

```python
from core.decode import canonical, strict_loads
from extension_api.catalog import compile_catalog, validate_index, resolve

index = compile_catalog(root)
encoded = canonical(index)
checked = validate_index(root, strict_loads(encoded))
module = resolve(checked, "demo.echo")
```

- root 是可信调用者明确提供的稳定工程根，包含 modules 子目录。构建器需先核对受审 Git 文件白名单，固定输入以防并发改写。编译拒绝链接、重解析点、额外文件、重复键、浮点和不安全整数。只静态检查声明和两份 Python 源码，不导入或执行。模块测试和真实契约验收另行运行。
- 返回索引含 api、modules（ID 到展开声明）、aliases（别名到 ID）、capabilities（操作名到 ID）、subscriptions（主题到 ID 数组）、dependencies（ID 到实际依赖 ID 数组）、order（依赖优先）和 files（相对 root 的正斜线路径到原始 SHA256）。构建器负责把 canonical 字节作为 `modules/index.json` 随受信发行物提交。这个派生文件不进入自身摘要，也不参与发现。
- 控制器先核发行信任和索引摘要，再用 I02 strict_loads 解析原始字节。validate_index 对同一目录复编并比较规范字节，返回全新索引。resolve 仅用于已核索引，按 ID 或别名返回声明副本。编译、核验和未知名称失败均抛 ValueError。任何摘要漂移均拒绝旧索引，不能自动信任重建结果。
- 执行前复核处理器的实际字节与 files 摘要相同，将同一批字节按 UTF-8 解码后编译，显式传入仅含 SAFE_BUILTINS 对应项的内建表，不从环境发现代码。控制器另行限制时长、数据与授权。静态检查适用于同账号已审 L2 代码，不能对恶意代码提供进程级隔离保证。

## D01 开发、打包与独立核验

**<u>声明、处理器和事件继续使用 EW.Ext/1.0。EW.Ext/2.0 只标识精简运行索引，旧校验入口拒绝这一索引。</u>**

`manifest.schema.json` 描述开发者提交的原始 `module.json`，供编辑器预检。I02 严格解码、实际目录和文件名、脚本子集、冲突、依赖、权限、来源及安装清单仍由相应端口核实。旧版声明无须改写。开发侧仍保留四件原件，声明中的 test 与 artifacts 只描述开发要求。

```python
from core.store import digest
from extension_api.catalog import compile_catalog, validate_index, verify_proof, module_body
from extension_api.public import Runtime, migrate_state

dev_pin = digest(compile_catalog(reviewed_root))
index, proof = compile_catalog(build_root, runtime=True, expected=dev_pin)
runtime_pin = digest(index)
```

1. 独立审核者先冻结经核准的 Git 提交、逐文件清单和构建工具。从复核方的干净来源 reviewed_root 取得 dev_pin，向受信构建器提供相同来源的稳定独立副本 build_root。构建器先重编开发索引并核承诺，再按 I07 核既有模块声明及外置来源。在隔离的 Python 子进程中运行已核字节，每模块限 10 秒。每个 test_ 函数需要包含断言、实际调用处理器且正常返回 None。处理器只收到冻结的 I02 请求。空用例、无处理器调用、断言失败、异常、超时或复读漂移均拒绝。旧单参 compile_catalog 只做静态检查。
2. proof 恰含 index 与 tests。前者为完整开发索引，后者按模块、用例记录成功执行的处理器调用次数。index 的 development 绑定 digest(proof)，运行 modules 的 test 已去掉，artifacts 和 files 只含实际运行件。每个模块目录精确包含 module.json、handler.py、README.md，后两项列入 artifacts，三项原始字节摘要都列入 files。modules 下另有 canonical(index) 形式的 index.json，不计自身摘要。运行构建不改模块原件。
3. 在另一份受信同源副本复编、复测并对比两份规范结果。审核者将 dev_pin、runtime_pin、proof 和对应 Git 树、工具锁、产品组合与实际制品一起保存在受保护的包外记录。D104 按 files 逐件取材，核对 I07 derived 产出的索引。不得将开发测试、证明、验收器或私人配置放进运行树。安装器使用已签原件获取 expected，禁止用待验树现场自报的摘要替代。
4. 受信安装器对已签制品和独立原件执行 `verify_proof(index, proof, expected=runtime_pin)`，返回开发索引副本。随后用 `validate_index(base, index, expected=runtime_pin)` 复编运行投影并检查原始索引、目录和全部成员。运行态只需受信 pin 和已安装文件。未知、漏件、多件、测试占位、链接、非规范索引或版本漂移均拒绝。模式由调用者显式选择，不以目录缺测试自动降级。

## 控制器接入与停止

**<u>每次投递都重核当前权限、处理器与实际运行清单，撤权和停止优先于事件重放。</u>**

```python
checked = validate_index(base, index, expected=runtime_pin)
rt = Runtime(base, checked, private_directory, expected=runtime_pin,
             authorize=authorize, external=external, config=config)
body = module_body(base, checked, mid, expected=runtime_pin, core=core_body)
```

- 账户、来源修订、合法范围、额度、停止与权限由授权控制器实时查证。上下文读取仅接收有效主题交集。运行索引下直接读取回复需要 reply.prepare 且来源可用，自动方式还需配置 auto 为真和本次授权 auto 为真。publish 永不启动 skill。停用与外置技能检查各自独立，处理器失败不把异常或原文回传给其他模块。授权函数和外置技能函数的完整约定见 public.py。原开发入口保持公开调用约定，桌面控制器仍需核实每个业务事件和动作的适用范围。
- core_body 来自桥接控制器在当前事务中通过 I32 validateCore 的唯一 capture，必须是冻结 C 的 RELEASE、VERIFIED、ew/1 及 dataVersion 1。试验候选不可用。每模块的 body 只有 runtime，对应原声明字节摘要、已核模块依赖引用数组、运行索引摘要、包外开发证明摘要、处理器 API 和状态版本。存在依赖时按模块 ID 提供 dependencies 映射，值为已验证的 Module 引用，按索引依赖顺序输出。发生真实迁移时另传 migration 为已登记的 Evidence 引用。控制器在同一作用域验证引用的原件、适用范围与时效，用 I01 验载荷和登记信封。此函数只核数据兼容性，无授权或登记能力。

## 私有观察库升级和回退

**<u>只转换同一开发索引对应的状态表示，保留事件键、游标、证据、首错、配置和回退前新增记录。</u>**

```python
change = migrate_state(private_directory, project=project, run=run, operation=op,
                       root=base, index=index, proof=proof, previous=dev_pin,
                       expected=runtime_pin, config=old_config, authorize=authorize_move)
```

- 新空库按运行索引首次写入。非空旧库要先停派、清点未决、核实归属和前像，由安装控制器持有排他锁和写前日志，再执行迁移。private_directory 位于制品外，只允许本项目已有 observations.sqlite3 及匹配的 observations.owner。旧索引必须有独立签收且精确等于 proof.index。逐模块检查声明和覆盖类型，对旧配置逐键校验，再按新声明合并并比较。返回 config 为验证过的原覆盖副本，切换仅由安装控制器完成。
- authorize_move(query) 从控制器原件核当前停机、项目、运行号、操作号、授权期限、源和目标索引、配置、精确根与目录、设备及读写范围。成功仅返回 dict(query=query, evidence=ref)，ref 是稳定的有效 Evidence 引用。缺证或撤权应拒绝。调用方每次都核真实授权，不能回传布尔开关。核权、设置、状态或复读不一致时事务回滚。只有已登记且匹配原号与输入的迁移可查回既有回执。未知结果先对账。
- 模块状态从旧整数转换为带运行索引 API 和原 stateVersion 的记录。数据版本不变。不同版本或不同开发来源须另行设计并签收转换。停机回退以同一已核双清单、当时配置和新的原号传 reverse=True，返回原整数表示。控制器核回执、切换前像再恢复旧入口。全程不接触核心业务账本，不加载外部迁移代码。
