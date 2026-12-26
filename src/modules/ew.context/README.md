# ew.context

本地 EW.Ext/1.0 观察模块，许可标识 LicenseRef-Local。默认启用，可用 `$ew-context` 或 `/ew-context` 对获准材料调用 `context.check`。只申请 context.read 与 events.read。事件名称以 module.json 为准，包含 context.before 和 context.after。禁用后停止本模块的检查，不改变工程审批、调度或停止。

输入 data 示例

```json
{"event":{"type":"context.after","source":"simulation"},"facts":[{"id":"g","topic":"goal","value":"导入","verified":true,"ref":"record/1"}],"current":{},"restricted":true}
```

仅控制器可为当前项目、账号、任务、授权代次及输入版本提供已裁剪的事实和引用。无权项连同标识全部省略，可选 restricted 仅表示覆盖不全。topic 可取 goal、constraints、decisions、rejected、baseline、pending、interfaces、failures、attempts、approval、checkpoint、tasks。id 在本次投影内唯一，ref 是非空公开定位符。value 为 I02 数据，current 以 id 为键。来源保留 controller、host、checkpoint、setup、manual、simulation 或 unavailable，人工和模拟检查不能证明发生过真实压缩。

返回 event、restricted、summary 四态计数和 items。示例中的 g 为 MISSING，建议按 ref 重查。每项含 id、topic、ref、status 和 suggestion，不返回原值。未传 verified 或为假、空值或来源不可用时标 UNKNOWN。已核原件在当前记录缺项为 MISSING，值不一致为 CONFLICT，相符为 VERIFIED。后者仅指材料一致，不授予执行权。换号、撤权、审批失效或基线等改变时旧审批须重核，后续事件中的过期审批由控制器剔除或标为未核。无权项及 current 多余键不参与比较。空清单不证明信息完整。

越界调用报 SCOPE，数据格式错误报 INCOMPATIBLE，重复标识报 CONFLICT。控制器负责投递前授权、停止、增量缓存和证据，处理器不读文件，不更新检查点或恢复审批。
