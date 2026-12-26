"""I26. Deterministic, closed-set core archive. No dependency execution or fetching."""
import hashlib
import io
import os
from pathlib import Path
import re
import zipfile

from core.decode import canonical, strict_loads, validate_typed
from core.profile_verifier import BASE, pinnedPolicies
from core.store import require
from core.snapshot import safe_relative
from pack.host_lock import directory, plain_read

# Reviewed I01 and I24 production closure. Compare normalized EOL only at the
# source gate (Git checkout settings); the actual archive binds every raw byte.
LOCK = '8d958f90dc8a4024bb336a845578f8953ebaadc2f6bc6aeb0efefeb31cb2cc70'
SOURCE = '8b9e0b84c150abde28a6ea4814707671014d1bf28c13f58d031786f8bc319850'
RUNTIME = frozenset("""
adapters/codex.py adapters/discovery.py adapters/isolation.py adapters/jsgraph.mjs
adapters/pygraph.py adapters/research.py adapters/schema.mjs adapters/writer.py
cli/main.py cli/stop.py contracts/v1/index.json core/authority.py core/blockers.py
core/cards.py core/clarify.py core/contracts.py core/decode.py core/dispatch.py
core/escalation.py core/evidence.py core/experiments.py core/graph.py core/impact.py
core/incidents.py core/intake.py core/integrate.py core/lessons.py core/policy.py
core/prejoin.py core/profile_verifier.py core/recall.py core/reconcile.py
core/resolution.py core/review.py core/snapshot.py core/store.py core/tickets.py
core/trace.py policy/dispatch.rego policy/egress.rego release/core.lock.json
skill/SKILL.md skill/references/technical.md
""".split())
MAX_ARCHIVE = 32 << 20
MANIFEST = 'manifest.json'
SBOM = 'sbom.spdx.json'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def trusted_lock(files):
    lock = strict_loads(files['release/core.lock.json'])
    require(sha(canonical(lock)) == LOCK, 'INCOMPATIBLE')
    normalized = {name: sha(files[name].replace(b'\r\n', b'\n')) for name in RUNTIME}
    require(sha(canonical(normalized)) == SOURCE, 'IDENTITY')
    return lock


def dependencies(lock):
    refs = {item['path']: item['digest'] for item in lock['manifests']}
    for item in lock['artifacts']:
        require(item['notices'] and item['license'] and item['licenseRef'] in item['notices'], 'LICENSE')
        for notice in item['notices']:
            refs['notices/' + notice['key'] + '.txt'] = notice['digest']
        if item['source'] in ('pypi', 'npm'):
            require(not item.get('redistribution'), 'LICENSE')
            refs[item['path']] = item['digest']
        else:
            require(item['name'] == 'opa' and item['redistribution'] == 'external-only', 'LICENSE')
    return refs


def _sbom(lock, version):
    packages, relationships = [], []
    for i, item in enumerate(lock['artifacts']):
        spdx_id = 'SPDXRef-Package-' + str(i)
        # The two "see LICENSE" records in reviewed T001 contain MIT notices.
        license_id = {'BSD 2-Clause License':'BSD-2-Clause', 'see LICENSE':'MIT'}.get(
            item['license'], item['license'])
        packages.append(dict(SPDXID=spdx_id, name=item['name'], versionInfo=item['version'],
            downloadLocation=item['url'], filesAnalyzed=False, licenseDeclared=license_id,
            licenseConcluded='NOASSERTION', copyrightText='NOASSERTION',
            checksums=[dict(algorithm='SHA256', checksumValue=item['digest'])],
            comment=item.get('redistribution', 'offline') + ' notices ' +
                    ' '.join(n['digest'] for n in item['notices'])))
        relationships.append(dict(spdxElementId='SPDXRef-DOCUMENT',
            relationshipType='DESCRIBES', relatedSpdxElement=spdx_id))
    return canonical(dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
        name='engineering-workflow-C-' + version, documentNamespace='https://spdx.org/spdxdocs/ew-' +
        version + '-' + LOCK, creationInfo=dict(creators=['Tool: engineering-workflow-I26'],
        created='2026-12-20T00:00:00Z'), packages=packages, relationships=relationships))


def assemble(files, version, pins):
    require(type(version) is str and re.fullmatch(r'(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}', version),
            'INCOMPATIBLE')
    lock = trusted_lock(files)
    rules = {name:sha(files['policy/'+name+'.rego']) for name in ('dispatch','egress')}
    require(pins == rules, 'IDENTITY')
    refs = dependencies(lock)
    require(files.keys() == RUNTIME | {'offline/'+n for n in refs}, 'SCOPE')
    for name, digest in refs.items():
        require(sha(files['offline/'+name]) == digest, 'IDENTITY')
    files[SBOM] = _sbom(lock, version)
    entries = [dict(path=name, bytes=len(data), digest=sha(data))
               for name, data in sorted(files.items())]
    files[MANIFEST] = canonical(dict(schema='ew/1', edition='C', version=version,
        platform=lock['platform'], rules=rules, entries=entries,
        entry=sha(files['skill/SKILL.md']), cli=sha(files['cli/main.py']),
        lock=sha(files['release/core.lock.json'])))
    return dict(manifest=sha(files[MANIFEST]), edition='C', platform=lock['platform'],
                sbom=dict(kind='SBOM', key='core.spdx', version='1.0.0', digest=sha(files[SBOM])))


def encode(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', allowZip64=False) as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(safe_relative(name))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    require(buf.tell() <= MAX_ARCHIVE, 'SCOPE')
    return buf.getvalue()


def buildCandidate(output, *, version, pins, deps=None):
    """Trusted controller operation. Never infer policy approvals from the source."""
    output = Path(output)
    directory(output.parent)
    safe_relative(output.name)
    require(output.suffix == '.zip' and not output.is_relative_to(BASE), 'SCOPE')
    source = directory(deps if deps is not None else os.environ['EW_DEPS'])
    require(not output.is_relative_to(source), 'SCOPE')
    files = {name:plain_read(BASE/name) for name in RUNTIME}
    lock = trusted_lock(files)
    pinnedPolicies(pins)
    for name in dependencies(lock):
        files['offline/'+name] = plain_read(source/name, 8 << 20)
    candidate = validate_typed(canonical(assemble(files, version, pins)), 'Candidate')
    payload = encode(files)
    with output.open('xb') as sink:
        sink.write(payload)
        sink.flush()
        os.fsync(sink.fileno())
    return candidate
