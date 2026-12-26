"""Reproducible Windows x64 package. The controller retains the detached digest."""
import argparse
import io
import os
from pathlib import Path
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from bridge.providers import release_lock
from core.decode import canonical, strict_loads
from core.snapshot import safe_relative
from core.store import digest, require
from pack.build import RUNTIME, sha, trusted_lock
from pack.host_lock import directory, plain_read
from pack.restore import _verified
from distribution.materials import DOCS, INDEX, derived
from distribution.transaction import aliases
from bridge import providers, supply
from distribution import manifest, materials, preview
from distribution.manifest import FILES, tree_hash
from extension_api.catalog import compile_catalog, validate_index, verify_proof

LIMIT = 200 << 20
MANIFEST = "release.json"
# One schema for pre-Python approval and the authoritative Setup adapter.
OWNER_FIELDS = "source turn session account home artifactDigest expires scope review approved".split()
LIVE_FIELDS = "source session account observedAt windows stopped authorized leases".split()
INSTALL_SCOPES = ("INSTALL", "RESTORE", "PYTHON_HTTPS", "OPA_HTTPS", "SAMPLES", "TRIAL", "RESTAGE",
                  "READ", "QUERY")
STEPS = ("preflight", "withdraw", "samples", "stage", "trial-open", "trial-bind", "trial-close", "trial-cancel",
         "restage", "activate", "check", "recover", "rollback", "rollback-observe", "uninstall")
BOOT = plain_read(ROOT / "distribution/bootstrap.ps1").decode("utf-8")
BOOT = (BOOT.replace("@STEPS@", "','".join(STEPS))
            .replace("@OWNER_FIELDS@", " ".join(OWNER_FIELDS))
            .replace("@LIVE_FIELDS@", " ".join(LIVE_FIELDS))
            .replace("@INSTALL_SCOPES@", " ".join(INSTALL_SCOPES)))
HELP = """# Engineering Workflow D01 · Windows x64 · 统一发行候选

未经独立材料、设备及现场批准，不得安装或外发。产品版本按 distribution/defaults.toml 和 release.json 的 product 读取，原 1.1.0 仅为物料基底。本次获准发行的自有 OMX 改动与 bro 不绑定原设备。目标用户须独立核验安装与工具使用权限。发行批准、现场准入和执行许可分别核对。


请把同版主 ZIP 和 EW-Dependencies（supply.json、supply.bin）一起交给已登录的 Codex，说明“为当前用户安装 Engineering Workflow”。安装助手负责核验、准备、连接和恢复。只在需要账号、联网或安装许可时请用户处理。禁止修改现有信任和其他钩子。

## 安装前的许可与下载范围

**请先展示[完整许可与第三方公告](docs/许可.md)并确认本机使用条件。** 本版配套供料含 Windows x64 专用 CPython 3.12.10 原版文件和所附 Microsoft 运行库。未经用户确认适用条款，不得建立许可凭证或开始安装。不得拆售运行库、移除标识、暗示微软背书、移作不获许可的平台或用于恶意、欺骗及违法用途。再分发者与外部最终用户须同意保护程度不低于微软要求的条款。账号、信任、插件启用和实际动作均在目标设备分别确认。

默认离线使用获准的官方归档缓存。需联网时，由主控展示[外部原档清单](docs/接口与迁移.md#外部原档清单)并核对范围。完整取件去重后最多涉及 370 份不同原档，原始共 650,547,372 字节，不含重试、单独预检、宿主及浏览器。不要让用户逐项填写来源或复制原机工具树。若全部来源都已获准，主控可在审定的 EW.Acquire/1 中使用以下 https 数组，否则只填实际批准的子集。

~~~json
["portable","npm.bmad","npm.omx","npm.bunWindows","npm.codex","npm.codexWindows","git.reader","git.archive","git.sdk","opa"]
~~~

portable 对应供应索引中规定的固定 HTTPS 目标。与旧来源重合的原件按实际用到的每个键独立核权。Git 归档读取器的执行还需独立批准 reader。只读预检不保存下载缓存，随后执行安装可能重新取件。已核完整槽优先复用。损坏来源不降级。中断或期限失效时先查原供料操作号、目标与剩余权限，按原号继续或在无引用和具备完整证明时归档撤回。应用、插件、联网与本地浏览权限不足时分别报告，不自动授信。

## 给当前 Codex 会话的操作说明

独立核实发行清单与 ZIP 的 SHA256。先比对原件再展开到空目录，禁止使用项目提供的授权。用当前用户已登录的 Codex App、锁定的外置工具与独立控制区。默认控制目录为 %LOCALAPPDATA%/EngineeringWorkflow/Setup。新版输入在该目录的 d1 子目录中，使用 d1/owner.json、d1/live.json 和 d1/connections.json。保留 1.1 根下的同名原件、两仓、events 和原有 setup.db。STOP 在根和 d1 均生效。独立证据留在根的 proofs，历史转换仍在根的 history。只允许主控填入以下 UTF-8 JSON 原件，无 BOM。不可核实的内容应明确报告。

* owner.json 包含 source 为 app.userMessage、turn、session、account、home（用户根绝对路径）、artifactDigest（独立核实的 ZIP 摘要）、expires（UTC Z）、scope 按当前用途给 INSTALL 或 RESTORE，准备样件另需 SAMPLES，试用另需 TRIAL，重新准备另需 RESTAGE，逆迁查询仅用 READ 与 QUERY，review（独立审查原件 SHA256）、approved 为 true。预算策略由父会话核实，显式策略另列 budgetControls，含 rule、pending、hardLimitReached。独立审查原件须符合 docs/接口与迁移.md，并绑定本次主机、授权和独立构建来源。本次许可、主包、目标和供应索引绑定在 review.supply 指向的 EW.Acquire/1。授权的固定外部来源仅由该原件选择，不以旧下载权限代替。审查和行为原件均放 proofs/ 下，以小写 SHA256 命名，不加扩展名。
* live.json 包含 source 为 app.get_usage_limits、session、account、observedAt（UTC Z，十分钟内）、windows（各有效窗口到整数剩余百分比）、stopped、authorized、leases（实际活动任务和引用，切换时须为空）。停止时写 STOP。每次操作重新核对原件。
* 需要单独的只读检查时运行 Install.cmd -Action preflight，当前 owner.scope 须有 READ。正常安装从 samples 开始，程序内置同样的准入检查。确认权利和完整来源后，随包 Node 在用户专属的 R 槽内恢复必要的运行环境。遇 WAIT_SKILLS 请等待 App 刷新技能清单，复查唯一启用的用户级 bro 后同号继续。安装助手在 d1 内按真实制品和本次准备号生成两个独立的 Git 样本，返回身份及该代专属事件目录。收到 WAIT_EVENTS 才开始采集真实事件。通过原生宿主取得独立提案、复核、停止三项回执，依次写入返回的 events 目录下的 probe.json、peer.json、stop.json，不能借用上代事件。首次准备中断时，以 recover 明确原号和当前受信准备日志摘要，未完成的部分保留并用全新授权另建。字段依 desktop/WORKFLOW.md 的 events 格式。不得使用模拟结果。不得要求用户填写 JSON。
* 原始 ZIP 在解压目录旁时运行 Install.cmd。助手也可从解压目录运行 Install.ps1 -Action samples -Control $ctl -Archive $zip -Digest $sha。默认离线，按供料索引、权利文档和此次批准选择确切来源，保留预检原件。缺少受限来源时逐项报告，不改用户独立工具。已知未决按原操作号对账。需要撤回无引用的供应时，在审查原始归属和引用后按原供应操作号使用 withdraw。
* 收到事件和对应新授权后运行 stage。1.1 直接升级时，主控在首次准备旧物料的审核原件中以 baseArchive 绑定已核旧介质的绝对路径，由程序读取并保留原发行清单，不需要用户提前复制文件。正式片段 pendingRegistration 暂不可用。经宿主确认短路径全新项目、用户信任和单一加载能力后使用 trial-open。只把返回的 P1 试用片段定向加载到该样本。取得真实新会话身份后运行 trial-bind，由宿主临用刷新 trial-live.json。从该入口实测 modules、route、普通工程目标、恢复和全部列出的行为。不要替换个人配置。验证两个独立 TDD 提供者、gstack 保护、OMX 角色及独立附着的 Team、psmux 收发和清退，保留原始记录。主控逐项核验。connections.json 包含 source 为 app.read_thread、stageDigest、artifactDigest、session（新会话）、account、turn、status 为 completed、fingerprint（本次试用时由 stage 返回的宿主观测摘要）、components（组件 ID 到探针名到逐项 JSON 回执摘要的两层映射）。逐项回执和实际原件都按原始字节 SHA256 保存到 proofs/，每份不超过 4 MiB。主控在可信宿主核对行为、产物和结果后导入，不接受工作者自报。
* 每项回执须为 UTF-8 JSON，字段为 source、session、account、turn、stageDigest、artifactDigest（连同 fingerprint 均与 connections.json 一致）、component、version、probe（对应发行锁的组件 ID、版本及探针名）、result（须为 PASS）、observed（从实际证据逐字摘取的非空观察文本）、evidenceDigest（对应真实原件的 SHA256）。每项须有独立回执。联合测试可引用同一份完整原件，各项须摘取对应的不同实测内容。禁止将安装审查件、无关文件或空结果充作探针。
* 完成实际 release、封存接线并经宿主撤回定向加载后以 trial-close 撤回 P1。只有闭合后的同一接线与独立新批准才能 activate。正式提交后立即用 check 冷查。仅同制品已激活时可用独立新会话实测兼容的宿主变化，沿用已关闭试用证据并以 port.previous 和 port.refresh 分别核旧、新连接。不得用新指纹替换首次激活。试用失败用 trial-cancel 安全退出，不取得激活资格。正式激活前用户改动了配置或自有文字时，先撤回原试用，按新授权 restage 并重做同包试用。详见 docs/接口与迁移.md。旧实测只保留作历史，不可冒充新证据。回退用当前已激活制品运行 rollback，先复核目标代接线，如观测已变，则按返回的目标代指纹用原目标代核对并更新控制区 connections-<目标代制品摘要>.json。用户可在 A1/extensions.json 按模块 ID 设置声明内的配置键。已有外置技能保持原位。失败或中断先用 recover 对账，不能盲重发。保留 setup.db 及同一控制区内的 physical-<操作号>.json。重启后核对原操作的前后像，已完成的切换按原号结清，未完成的切换恢复原绑定，遇外部修改则保留待核。rollback 恢复上一次已核程序，uninstall 还原原有片段。既有第三方工具、回执、未决内容及用户修改保留。不要自动授权、发布或把本机接线等同于全部业务验收。"""


def media():
    return {"media/" + a["root"] + "/" + safe_relative(a["path"]): a
            for row in release_lock()["components"] for a in row["artifacts"] if a["mode"] == "bundle"}


def core_payload(path):
    row = next(x for x in release_lock()["components"] if x["id"] == "engineering-workflow")
    core = row["core"]
    candidate = dict(manifest=core["manifestSHA256"], edition="C", platform="win32-x64",
                     sbom=dict(kind="SBOM", key="core.spdx", version="1.0.0",
                               digest="43e4ec83c4f5fc19154ed3b2750fa4369c31c719e5e21bae7da66082c8a7b610"))
    payload = _verified(path, row["artifacts"][0]["sha256"], candidate)
    require(sha(payload[core["lockMember"]]) == core["lockSHA256"], "STALE")
    trusted_lock(payload)
    return payload, candidate


def generated():
    cmd = ('@echo off\r\n"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" '
           '-NoProfile -File "%~dp0Install.ps1" %*\r\nexit /b %errorlevel%\r\n')
    return {"Install.cmd": cmd.encode(), "Install.ps1": BOOT.encode(), "INSTALL.md": HELP.encode()}


def _materials(approval, expected):
    product = manifest.approved(approval, expected)
    files = manifest.source(ROOT, approval)
    index, proof = compile_catalog(ROOT, runtime=True, expected=approval["development"])
    require(canonical(proof) == canonical(approval["proof"]), "EVIDENCE")
    verify_proof(index, proof, expected=approval["runtime"])
    aliases(ROOT, index)
    runtime = {k: files[k] for k in FILES | DOCS | index["files"].keys()}
    manifest.check_runtime(runtime, index, approval)
    return product, runtime, index


def _assemble(files, product, index, approval, supplied):
    runtime = manifest.check_runtime(files, index, approval)
    source = product["source"]
    scripts = generated()
    lock = release_lock()
    payload = dict(files)
    payload.update(derived(index, lock, source["created"], product=product, expected=approval["productPin"]))
    payload.update(scripts)
    require(supplied.keys() == media().keys(), "MISSING")
    for name, row in media().items():
        data = supplied[name]
        require([len(data), sha(data)] == [row["size"], row["sha256"]], "STALE")
        payload[name] = data
    supply_id = supply.read_id(ROOT)
    require(canonical(supply_id) == files["distribution/supply-id.json"] and
            supply_id["rights"] == sha(files["distribution/supply-rights.json"])
            and preview.FLOW == supply.flow_bytes(supply_id["rid"]), "STALE")
    doc = dict(schema="EW12/I21", scope="RELEASE_CANDIDATE", supply=supply_id, source=source, product=product,
               lock=digest(lock), tree=tree_hash(approval["files"]), runtime=runtime,
               scripts=tree_hash({**{k: sha(v) for k, v in scripts.items()}, "flow.cmd": sha(preview.FLOW)}),
               index=digest(index),
               entries={k: [len(v), sha(v)] for k, v in payload.items()})
    return doc, payload


def _check_core(files, parent):
    row = next(c for c in release_lock()["components"] if c["id"] == "engineering-workflow")
    part, = row["artifacts"]
    raw = files["media/" + part["root"] + "/" + part["path"]]
    with tempfile.TemporaryDirectory(dir=parent, prefix="ew-core-") as folder:
        path = Path(folder) / "core.zip"
        with path.open("xb") as out:
            out.write(raw)
        checked, _ = core_payload(path)
        require(all(checked[name] == files[name] for name in RUNTIME - {"skill/SKILL.md"}), "STALE")


def _write_zip(out, payload):
    with zipfile.ZipFile(out, "w", allowZip64=False) as archive:
        for name, data in sorted(payload.items()):
            info = zipfile.ZipInfo(safe_relative(name))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)


def buildCandidate(output, *, base, approval, expected, authorize):
    """受信父控制器独立签收 R、构建号与两次输出位置。只产出统一发行候选。"""
    directory(output.parent)
    receipt = output.with_suffix(".release.json")
    require(output.suffix.lower() == ".zip" and not output.is_relative_to(ROOT)
            and not os.path.lexists(output) and not os.path.lexists(receipt), "SCOPE")
    approval = strict_loads(canonical(approval))
    product, files, index = _materials(approval, expected)
    supplied = materials.read_base_media(base, authorize=authorize)
    doc, payload = _assemble(files, product, index, approval, supplied)
    _check_core(payload, output.parent)
    manifest.source(ROOT, approval)
    with output.open("xb") as sink:
        _write_zip(sink, dict(payload, **{MANIFEST: canonical(doc)}))
        sink.flush()
        os.fsync(sink.fileno())
    manifest.source(ROOT, approval)
    report = dict(source=doc["source"], artifactDigest=sha(plain_read(output, LIMIT)),
                  manifest=digest(doc), lock=doc["lock"], scope=doc["scope"], version=product["version"],
                  tree=approval["tree"], approval=expected, runtime=doc["runtime"], supply=doc["supply"])
    with receipt.open("xb") as sink:
        sink.write(canonical(report))
        sink.flush()
        os.fsync(sink.fileno())
    return report


def _read_zip(archive, expected):
    raw = plain_read(archive, LIMIT)
    require(sha(raw) == expected, "STALE")
    bundled = media()
    with zipfile.ZipFile(io.BytesIO(raw)) as src:
        members = src.infolist()
        require(not src.comment and len(members) <= 6000 and
                len({m.orig_filename.casefold() for m in members}) == len(members), "SCOPE")
        for m in members:
            require(safe_relative(m.orig_filename) == m.filename and m.compress_type == zipfile.ZIP_STORED
                    and not m.comment and not m.extra and m.external_attr == 0o100644 << 16
                    and m.compress_size == m.file_size and m.file_size <=
                    bundled.get(m.filename, {}).get("size", 4 << 20), "SCOPE")
        payload = {m.filename: src.read(m) for m in members}
    require(MANIFEST in payload, "MISSING")
    data = payload.pop(MANIFEST)
    doc = strict_loads(data)
    require(data == canonical(doc) and doc["lock"] == digest(release_lock()) and
            doc["entries"] == {k: [len(v), sha(v)] for k, v in payload.items()}, "STALE")
    return doc, payload


def verified(archive, expected, *, approval=None, pin=None, expanded=None):
    """1.1 只用于前像。D01 校验不访问开发树，所有预期摘要由受信控制器提供。"""
    doc, payload = _read_zip(archive, expected)
    if expanded is not None:
        require(manifest.paths(expanded) == payload.keys() | {MANIFEST} and
                plain_read(expanded / MANIFEST) == canonical(doc), "STALE")
        for name, data in payload.items():
            require(plain_read(expanded / name, len(data)) == data, "STALE")
    if expected == providers.BASE_ARCHIVE:
        require(approval is None and pin is None and doc["schema"] == "EW/A1", "SCOPE")
        return doc, payload
    product = manifest.approved(approval, pin)
    index = strict_loads(payload[INDEX])
    verify_proof(index, approval["proof"], expected=approval["runtime"])
    required = FILES | DOCS | index["files"].keys()
    require(required | media().keys() <= payload.keys(), "MISSING")
    rebuilt, files = _assemble({k: payload[k] for k in required}, product, index, approval,
                               {k: payload[k] for k in media()})
    require(canonical(rebuilt) == canonical(doc) and files == payload, "STALE")
    if expanded is not None:
        validate_index(expanded, index, expected=approval["runtime"])
        aliases(expanded, index)
    # The inner archive is fixed by I07. Reopen its exact bytes and verify its
    # self-contained C contract independently of the D01 source manifest.
    if expanded is not None:
        row = next(c for c in release_lock()["components"] if c["id"] == "engineering-workflow")
        part, = row["artifacts"]
        checked, _ = core_payload(expanded / "media" / part["root"] / part["path"])
        require(all(checked[name] == payload[name] for name in RUNTIME - {"skill/SKILL.md"}), "STALE")
    else:
        _check_core(payload, directory(Path(tempfile.gettempdir())))
    return doc, payload


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify", type=Path)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--pin", required=True)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--grant", type=Path)
    parser.add_argument("--grant-pin")
    parser.add_argument("--expanded", type=Path)
    parser.add_argument("--digest")
    args = parser.parse_args()
    approval = strict_loads(plain_read(args.approval))
    if args.verify:
        require(args.expanded is not None and args.digest != providers.BASE_ARCHIVE, "SCOPE")
        doc, _ = verified(args.verify, args.digest, approval=approval, pin=args.pin, expanded=args.expanded)
        return dict(scope=doc["scope"], manifest=digest(doc), runtime=doc["runtime"], source=doc["source"])
    require(args.base and args.grant and args.grant_pin, "MISSING")

    def authorize(query):
        grant = strict_loads(plain_read(args.grant))
        require(digest(grant) == args.grant_pin and grant["approval"] == args.pin
                and grant["output"] == str(args.output) and grant["permit"]["query"] == query, "SCOPE")
        return grant["permit"]

    return buildCandidate(args.output, base=args.base, approval=approval, expected=args.pin, authorize=authorize)


if __name__ == "__main__":
    sys.stdout.buffer.write(canonical(main()))
