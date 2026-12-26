"""I12 static Python scan of files bound to a read-authorized I08 snapshot."""

import ast
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
import keyword
import os
import stat
import sys
from threading import Lock
import tokenize
import unicodedata

from adapters.discovery import _absolute, _plain_directory
from core.decode import canonical, validate_typed
from core.snapshot import _identity, _probe, safe_relative
from core.store import digest, require


_ANALYZER_LOCK = Lock()
_DYNAMIC_MODULES = {"importlib", "importlib.metadata", "pkgutil", "pkg_resources", "builtins",
                    "runpy", "ctypes", "zipimport"}
_DYNAMIC_MEMBERS = {"import_module", "__import__", "entry_points", "iter_entry_points",
                    "find_spec", "load_module", "load_entry_point", "resolve_name",
                    "module_from_spec", "exec_module",
                    "spec_from_file_location", "run_module", "run_path", "CDLL", "PyDLL",
                    "zipimporter", "exec", "eval"}
_DYNAMIC_NAMES = {"__import__", "exec", "eval"}


def _file_id(path):
    return "f." + sha256(path.encode("utf-8")).hexdigest()


def _module_name(name):
    return type(name) is str and all(
        part.isidentifier() and not keyword.iskeyword(part) for part in name.split(".")
    )


def _options(value):
    if value is None:
        value = {}
    require(type(value) is dict and set(value) <= {"source_roots", "layers", "forbidden"},
            "INCOMPATIBLE")
    roots = value.get("source_roots", ["."])
    layers = value.get("layers", [])
    forbidden = value.get("forbidden", [])
    require(type(roots) is list and roots and all(type(item) is str for item in roots)
            and len(set(roots)) == len(roots), "INCOMPATIBLE")
    require(type(layers) is list and all(_module_name(item) for item in layers)
            and (not layers or len(layers) >= 2), "INCOMPATIBLE")
    require(type(forbidden) is list and all(
        type(item) is dict and set(item) == {"source", "target"}
        and _module_name(item["source"]) and _module_name(item["target"])
        and item["source"] != item["target"] for item in forbidden
    ), "INCOMPATIBLE")
    return [PurePosixPath("." if item == "." else safe_relative(item))
            for item in roots], layers, forbidden


def _bound_source(root, row):
    # Reuse the exact I08 physical identity calculation, including the open handle.
    path = root / row["path"]
    within_root = lambda candidate: candidate.is_relative_to(root)
    try:
        for parent in reversed(path.parents):
            if within_root(parent):
                require(stat.S_ISDIR(_probe(parent, within_root).st_mode), "IDENTITY")
        before = _probe(path, within_root)
        require(stat.S_ISREG(before.st_mode), "IDENTITY")
        expected = _identity(before)
        identity = digest({"path": row["path"], "identity": [str(value) for value in expected]})
        require(row["identityRef"] == {"kind": "Identity", "key": identity,
                                      "version": "1.0.0", "digest": identity}
                and row["bytes"] == before.st_size, "STALE")
        with path.open("rb") as handle:
            require(_identity(os.fstat(handle.fileno())) == expected, "IDENTITY")
            raw = handle.read(before.st_size + 1)
            require(_identity(os.fstat(handle.fileno())) == expected, "STALE")
        require(_identity(_probe(path, within_root)) == expected
                and len(raw) == before.st_size and sha256(raw).hexdigest() == row["digest"],
                "STALE")
        return raw
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError("STALE") from exc
    except OSError as exc:
        raise ValueError("UNAVAILABLE") from exc


def _map_sources(rows, roots):
    modules = {}
    unresolved = set()
    for row in rows:
        path = PurePosixPath(row["path"])
        candidates = [path.relative_to(base) for base in roots if path.is_relative_to(base)]
        if len(candidates) != 1:
            require(not candidates, "CONFLICT")
            unresolved.add(_file_id(row["path"]))
            continue
        relative = candidates[0]
        parts = relative.parts[:-1]
        if relative.name != "__init__.py":
            parts += (relative.stem,)
        module = ".".join(parts)
        if (not parts or not all(part.isidentifier() and not keyword.iskeyword(part)
                                 for part in parts)
                or relative.suffix != ".py" or module != unicodedata.normalize("NFKC", module)):
            unresolved.add(_file_id(row["path"]))
            continue
        require(module not in modules, "CONFLICT")
        modules[module] = (row, relative)
    return modules, unresolved


def _expression_root(value):
    while isinstance(value, (ast.Attribute, ast.Call)):
        value = value.value if isinstance(value, ast.Attribute) else value.func
    return value.id if isinstance(value, ast.Name) else None


def _has_unknown_import(tree, module, is_package, known):
    dynamic_names = set(_DYNAMIC_NAMES)
    dynamic_roots = set()
    aliases = defaultdict(set)
    top_level = {name.split(".", 1)[0] for name in known}
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if alias.name in _DYNAMIC_MODULES or top in _DYNAMIC_MODULES:
                    dynamic_roots.add(alias.asname or top)
                if top in top_level and alias.name not in known:
                    return True
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parents = module.split(".")
                if not is_package:
                    parents.pop()
                if node.level > len(parents):
                    return True
                base = ".".join(parents[:len(parents) - node.level + 1] + ([base] if base else []))
            if base.split(".", 1)[0] in top_level and base not in known:
                return True
            if not node.level and base.split(".", 1)[0] in _DYNAMIC_MODULES:
                for alias in node.names:
                    if alias.name == "*":
                        return True
                    if alias.name in _DYNAMIC_MEMBERS:
                        dynamic_names.add(alias.asname or alias.name)
                    else:
                        dynamic_roots.add(alias.asname or alias.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            owner = _expression_root(node.value)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if owner is not None:
                aliases[owner].update(target.id for target in targets if isinstance(target, ast.Name))

    # Propagate roots through local aliases without evaluating scopes or branches.
    pending = list(dynamic_roots)
    while pending:
        fresh = aliases.get(pending.pop(), set()) - dynamic_roots
        dynamic_roots.update(fresh)
        pending.extend(fresh)

    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in dynamic_names:
                return True
        if (isinstance(node, ast.Attribute) and node.attr in _DYNAMIC_MEMBERS
                and _expression_root(node.value) in dynamic_roots):
            return True
    return False


def _dependency_site():
    configured = os.environ.get("EW_DEPS")
    require(configured, "UNAVAILABLE")
    site = _absolute(configured) / "py-site"
    require(_plain_directory(site), "UNAVAILABLE")
    for name in ("grimp", "importlinter"):
        entry = site / name / "__init__.py"
        require(_plain_directory(entry.parent) and entry.is_file() and not entry.is_symlink(),
                "UNAVAILABLE")
        loaded = sys.modules.get(name)
        if loaded is not None:
            require(getattr(loaded, "__file__", None) == str(entry), "UNAVAILABLE")
    return site


def _make_graph(sources, modules, namespaces, layers, forbidden):
    # Both analyzers are pinned offline. Grimp's regular finder can consult
    # importlib and walk beyond the manifest. Use its pinned in-memory scanner.
    from grimp import ImportGraph, Module, _rustgrimp
    from grimp.application.ports.modulefinder import FoundPackage, ModuleFile
    from grimp.exceptions import GrimpException
    from importlinter.configuration import configure
    from importlinter.contracts.forbidden import ForbiddenContract
    from importlinter.contracts.layers import LayersContract
    from importlinter.domain.contract import InvalidContractOptions

    filesystem = _rustgrimp.FakeBasicFileSystem()
    for name, source in sources.items():
        filesystem.write("/source/" + modules[name][1].as_posix(), source)
    packages = defaultdict(set)
    for name in sources:
        packages[name.split(".", 1)[0]].add(ModuleFile(Module(name), 0.0))
    found = {
        FoundPackage(top, "/source/" + (top + ".py" if top in sources
                     and modules[top][1].as_posix() == top + ".py" else top),
                     frozenset(files),
                     frozenset(name for name in namespaces if name.split(".", 1)[0] == top))
        for top, files in packages.items()
    }
    graph = ImportGraph()
    for name in sorted(set(sources) | namespaces):
        graph.add_module(name)
    try:
        imports = _rustgrimp.scan_for_imports(
            module_files=tuple(sorted(file for package in found for file in package.module_files)),
            found_packages=found, file_system=filesystem, include_external_packages=True,
            exclude_type_checking_imports=False,
        ) if found else {}
        for statements in imports.values():
            for statement in statements:
                graph.add_import(importer=statement.importer.name, imported=statement.imported.name,
                                 line_number=statement.line_number,
                                 line_contents=statement.line_contents)
        if not (layers or forbidden):
            return graph
        configure()
        session = {"root_packages": sorted(packages), "include_external_packages": True}
        checks = []
        if layers:
            checks.append(LayersContract("I12 layers", session, {"layers": layers}))
        for rule in forbidden:
            checks.append(ForbiddenContract("I12 forbidden", session,
                          {"source_modules": [rule["source"]],
                           "forbidden_modules": [rule["target"]]}))
        for check in checks:
            require(check.check(graph, verbose=False).kept, "CONFLICT")
    except (InvalidContractOptions, GrimpException) as exc:
        raise ValueError("INCOMPATIBLE") from exc
    return graph


def scanPython(root, baseline, options=None):
    """Return PyEdges from the controller's isolated I08 root and typed baseline.

    options may specify relative source_roots, ordered higher-to-lower layers,
    and forbidden importing-source/imported-target module pairs. Only these
    controller-verified values are consumed. Dynamic analysis is conservative.
    """
    roots, layers, forbidden = _options(options)
    validate_typed(canonical(baseline), "Baseline")
    root = _absolute(root)
    require(_plain_directory(root), "IDENTITY")
    seen = set()
    rows = []
    for row in baseline["files"]:
        name = safe_relative(row["path"])
        folded = name.upper()
        require(folded not in seen and folded.split("/", 1)[0] != ".GIT", "CONFLICT")
        seen.add(folded)
        if name.lower().endswith(".py"):
            rows.append(row)
    if not rows:
        require(not (layers or forbidden), "INCOMPATIBLE")
        return {"edges": [], "unresolved": [], "coverage": "NA"}

    modules, unresolved = _map_sources(rows, roots)
    raw_sources = {row["path"]: _bound_source(root, row) for row in rows}
    sources = {}
    trees = {}
    for module, (row, relative) in modules.items():
        raw = raw_sources[row["path"]]
        try:
            encoding, _ = tokenize.detect_encoding(BytesIO(raw).readline)
            source = raw.decode(encoding)
            tree = ast.parse(source)
        except (SyntaxError, UnicodeError, LookupError, RecursionError):
            unresolved.add(_file_id(row["path"]))
            continue
        sources[module] = source
        trees[module] = tree
    namespaces = set()
    for name in sources:
        parts = name.split(".")
        namespaces.update(".".join(parts[:i]) for i in range(1, len(parts)))
    require(all(name not in modules or modules[name][1].name == "__init__.py"
                for name in namespaces), "CONFLICT")
    namespaces.difference_update(sources)
    known = set(sources) | namespaces
    for name, tree in trees.items():
        row, relative = modules[name]
        if _has_unknown_import(tree, name, relative.name == "__init__.py", known):
            unresolved.add(_file_id(row["path"]))

    with _ANALYZER_LOCK:
        site = _dependency_site()
        sys.path.insert(0, str(site))
        try:
            graph = _make_graph(sources, modules, namespaces, layers, forbidden)
        except (ImportError, OSError) as exc:
            raise ValueError("UNAVAILABLE") from exc
        finally:
            sys.path.remove(str(site))

    edges = []
    for consumer_module in sources:
        consumer = modules[consumer_module][0]
        consumer_id = _file_id(consumer["path"])
        for producer_module in graph.find_modules_directly_imported_by(consumer_module):
            if producer_module in sources and producer_module != consumer_module:
                edges.append({"from": _file_id(modules[producer_module][0]["path"]),
                              "to": consumer_id, "consumer": consumer_id, "kind": "STATIC",
                              "condition": "SOURCE_CHANGED", "evidenceRef": consumer["identityRef"]})
    edges.sort(key=lambda edge: (edge["from"], edge["to"]))
    result = {"edges": edges, "unresolved": sorted(unresolved),
              "coverage": "PARTIAL" if unresolved else "COMPLETE"}
    return validate_typed(canonical(result), "PyEdges")
